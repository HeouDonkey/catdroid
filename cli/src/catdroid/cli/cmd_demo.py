"""`catdroid demo` commands: native ADB screen recording and declarative JSON UI automation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import typer

demo_app = typer.Typer(
    help=(
        "ADB screen recording and declarative JSON UI demo automation. "
        "See `catdroid demo schema`, `catdroid demo init`, and examples/demo_scenario.json."
    )
)


def _emit_result(result: dict[str, Any], *, json_out: bool, success: bool) -> None:
    from catdroid.cli.main import _emit_json, console

    if json_out:
        _emit_json(result)
        raise typer.Exit(code=0 if success else 1)

    data = result.get("data") or {}
    if success:
        status = data.get("status", "passed")
        raw_steps = data.get("steps")
        if isinstance(raw_steps, int) and not isinstance(raw_steps, bool):
            steps_fallback = raw_steps
        elif isinstance(raw_steps, (list, tuple, dict, set)):
            steps_fallback = len(raw_steps)
        else:
            steps_fallback = 0
        steps = data.get("steps_planned", steps_fallback)
        warnings = data.get("warnings") or []
        if status == "passed_with_warnings" or warnings:
            console.print(f"[yellow]{status}[/yellow]  steps={steps}  warnings={len(warnings)}")
            for warn in warnings:
                console.print(f"  [yellow]![/yellow] {warn}")
        else:
            console.print(f"[green]{status}[/green]  steps={steps}")
        if data.get("video"):
            console.print_json(data=data["video"])
    else:
        err = result.get("error") or {}
        console.print(
            f"[red]Error[/red] ({err.get('code', result.get('outcome', 'error'))}): "
            f"{err.get('message', result)}"
        )
    raise typer.Exit(code=0 if success else 1)


@demo_app.command("schema")
def demo_schema(
    ctx: typer.Context,
    json_out: bool = typer.Option(False, "--json", help="Emit full machine-readable JSON schema"),
) -> None:
    """Print supported demo scenario ops, selectors, and top-level options (offline)."""
    from catdroid.cli.main import _ctx_opts, _emit_json, console
    from catdroid.demo.scenario import get_demo_schema

    opts = _ctx_opts(ctx, json_out=json_out)
    schema = get_demo_schema()
    if opts["json"]:
        _emit_json({"ok": True, "outcome": "allowed", "data": schema, "error": None})
        return

    console.print("[bold]Top-level options:[/bold]")
    for key, spec in schema["top_level"].items():
        if spec.get("required"):
            req = "required"
        elif "default" in spec:
            req = f"default={spec.get('default')!r}"
        else:
            req = "optional"
        console.print(f"  {key} ({req}): {spec.get('description', '')}")
    console.print("\n[bold]Selector fields:[/bold] " + ", ".join(schema["selectors"]["keys"]))
    console.print("\n[bold]Step ops:[/bold]")
    for op_name, spec in schema["ops"].items():
        req_str = ", ".join(spec.get("required") or []) or "-"
        opt_str = ", ".join((spec.get("optional") or {}).keys()) or "-"
        console.print(f"  {op_name}: {spec.get('description', '')}")
        console.print(f"    required: {req_str}")
        console.print(f"    optional: {opt_str}")
    console.print("\nTip: pass [cyan]--json[/cyan] for the full schema with defaults and examples.")


@demo_app.command("init")
def demo_init(
    ctx: typer.Context,
    out: Path | None = typer.Option(
        None, "-o", "--out", help="Write starter scenario JSON to this file (default: stdout)"
    ),
    force: bool = typer.Option(False, "--force", help="Overwrite --out if it already exists"),
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON envelope"),
) -> None:
    """Emit a starter demo scenario JSON skeleton (to stdout or --out)."""
    import json

    from catdroid.cli.main import _ctx_opts, _emit_json, console
    from catdroid.demo.scenario import default_demo_template

    opts = _ctx_opts(ctx, json_out=json_out)
    as_json = bool(opts["json"])
    template = default_demo_template()

    if out is not None:
        if out.exists() and not force:
            payload = {
                "ok": False,
                "outcome": "denied",
                "data": {"path": str(out)},
                "error": {
                    "code": "ERR_FILE_EXISTS",
                    "message": f"File already exists: {out} (pass --force to overwrite)",
                },
            }
            if as_json:
                _emit_json(payload)
            else:
                console.print(f"[red]Error[/red] (ERR_FILE_EXISTS): {payload['error']['message']}")
            raise typer.Exit(code=1)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(template, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if as_json:
            _emit_json(
                {
                    "ok": True,
                    "outcome": "allowed",
                    "data": {"path": str(out), "steps": len(template["steps"]), "scenario": template},
                    "error": None,
                }
            )
        else:
            console.print(f"Wrote starter demo scenario to {out} ({len(template['steps'])} steps)")
        return

    if as_json:
        _emit_json({"ok": True, "outcome": "allowed", "data": {"scenario": template}, "error": None})
    else:
        typer.echo(json.dumps(template, indent=2, ensure_ascii=False))


@demo_app.command("validate")
def demo_validate(
    ctx: typer.Context,
    scenario: Path = typer.Option(..., "--scenario", help="Path to the demo scenario JSON file"),
    var: list[str] = typer.Option([], "--var", metavar="KEY=VALUE", help="Template variable override (repeatable)"),
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
) -> None:
    """Validate a demo scenario offline (no device access)."""
    from catdroid.cli.main import _ctx_opts
    from catdroid.demo.runner import validate_demo_scenario

    opts = _ctx_opts(ctx, json_out=json_out)
    result = validate_demo_scenario(scenario, var_overrides=list(var))
    _emit_result(result, json_out=opts["json"], success=bool(result["ok"]))


@demo_app.command("run")
def demo_run(
    ctx: typer.Context,
    scenario: Path = typer.Option(..., "--scenario", help="Path to the demo scenario JSON file"),
    serial: str | None = typer.Option(None, "-s", "--serial", help="ADB device serial (or CATDROID_SERIAL)"),
    output_dir: str | None = typer.Option(None, "--output-dir", help="Directory for evidence (MP4, trace, PNG/XML)"),
    video: Path | None = typer.Option(None, "--video", help="Explicit output MP4 path"),
    var: list[str] = typer.Option([], "--var", metavar="KEY=VALUE", help="Template variable override (repeatable)"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Resolve and plan the scenario without touching a device"),
    no_record: bool = typer.Option(False, "--no-record", help="Skip screen recording (still run steps + evidence)"),
    max_size_mb: int = typer.Option(18, "--max-size-mb", help="Maximum acceptable recorded MP4 size in MiB"),
    unlock_pin_file: str | None = typer.Option(
        None,
        "--unlock-pin-file",
        help="Optional PIN file ('-' = stdin) for unlocking a secure lockscreen",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Fail on launcher fallbacks, missing permission entries, black screens, or other step warnings",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
) -> None:
    """Execute a demo scenario on a device and record screen video + evidence.

    Run `catdroid demo schema` or `catdroid demo init` (or see examples/demo_scenario.json) for scenario syntax.
    """
    from catdroid.adb import AdbClient, AdbError
    from catdroid.cli.main import _ctx_opts
    from catdroid.demo.runner import (
        _resolve_and_validate,
        _resolve_output_dir,
        run_demo_scenario,
    )
    from catdroid.protocol import format_tool_error

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out)
    target_serial = opts["serial"]
    as_json = bool(opts["json"])

    try:
        resolved, variables, unresolved, errors = _resolve_and_validate(scenario, list(var))
    except ValueError as exc:
        _emit_result(
            {"ok": False, "outcome": "denied", "data": {"status": "invalid_scenario", "errors": [str(exc)]}, "error": {"code": "ERR_INVALID_SCENARIO", "message": str(exc)}},
            json_out=as_json,
            success=False,
        )
        return

    if unresolved or errors:
        _emit_result(
            {
                "ok": False,
                "outcome": "denied",
                "data": {
                    "status": "invalid_variables" if unresolved else "invalid_scenario",
                    "variables": variables,
                    "errors": (
                        [f"unresolved placeholder(s): {', '.join(unresolved)}"]
                        if unresolved
                        else errors
                    ),
                },
                "error": {
                    "code": "ERR_INVALID_VARIABLES" if unresolved else "ERR_INVALID_SCENARIO",
                    "message": "; ".join(
                        [f"unresolved placeholder(s): {', '.join(unresolved)}"] if unresolved else errors
                    ),
                },
            },
            json_out=as_json,
            success=False,
        )
        return

    out_dir = _resolve_output_dir(output_dir)

    if dry_run:
        plan = [
            {"index": i, "op": step.get("op"), "step": step}
            for i, step in enumerate(resolved.get("steps", []))
        ]
        _emit_result(
            {
                "ok": True,
                "outcome": "allowed",
                "serial": target_serial,
                "duration_ms": 0,
                "data": {
                    "passed": True,
                    "status": "dry_run",
                    "strict": bool(strict or resolved.get("strict", False)),
                    "serial": target_serial,
                    "output_dir": str(out_dir),
                    "steps_planned": len(plan),
                    "plan": plan,
                    "variables": variables,
                },
                "error": None,
            },
            json_out=as_json,
            success=True,
        )
        return

    try:
        adb = AdbClient(serial=target_serial)
    except AdbError as exc:
        _emit_result(format_tool_error(exc), json_out=as_json, success=False)
        return

    result = run_demo_scenario(
        adb,
        scenario,
        output_dir=out_dir,
        video_path=str(video) if video else None,
        var_overrides=list(var),
        no_record=no_record,
        max_size_mb=max_size_mb,
        unlock_pin_file=unlock_pin_file,
        strict=strict,
    )
    success = bool((result.get("data") or {}).get("passed"))
    _emit_result(result, json_out=as_json, success=success)
