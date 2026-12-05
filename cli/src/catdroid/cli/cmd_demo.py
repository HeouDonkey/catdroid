"""`catdroid demo` commands: native ADB screen recording and declarative JSON UI automation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import typer

demo_app = typer.Typer(
    help="ADB screen recording and declarative JSON UI demo automation."
)


def _emit_result(result: dict[str, Any], *, json_out: bool, success: bool) -> None:
    from catdroid.cli.main import _emit_json, console

    if json_out:
        _emit_json(result)
        raise typer.Exit(code=0 if success else 1)

    data = result.get("data") or {}
    if success:
        status = data.get("status", "passed")
        steps = data.get("steps_planned", len(data.get("steps") or []))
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
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
) -> None:
    """Execute a demo scenario on a device and record screen video + evidence."""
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
    )
    success = bool((result.get("data") or {}).get("passed"))
    _emit_result(result, json_out=as_json, success=success)
