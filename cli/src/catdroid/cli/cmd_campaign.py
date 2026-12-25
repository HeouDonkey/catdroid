"""Campaign CLI surfaces: bounded surface sweeps, cross-persona diffs, and evidence reports."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import typer

from catdroid.cli._common import (
    AliasOpt,
    JsonOpt,
    ObserveOpt,
    PkgOpt,
    SerialOpt,
    TimeoutOpt,
    UserOpt,
)
from catdroid.protocol import format_tool_error, parse_json_object

DEFAULT_KINDS = "activities,services,receivers,providers"


def _kinds_option(kinds: list[str]) -> list[str] | None:
    values = [str(k) for k in kinds if str(k).strip()]
    return values or None


def _session_opts(
    base: dict[str, Any],
    *,
    serial: str | None = None,
    pkg: str | None = None,
    alias: str | None = None,
    user: int | None = None,
) -> dict[str, Any]:
    opts = dict(base)
    for key, value in (("serial", serial), ("pkg", pkg), ("alias", alias), ("user", user)):
        if value is not None:
            opts[key] = value
    return opts


def sweep_cmd(
    ctx: typer.Context,
    target_pkg: str = typer.Argument(..., help="Target package whose exported components to sweep"),
    kinds: list[str] = typer.Option(
        [],
        "--kinds",
        help=f"Component kinds to probe (repeatable or comma-separated; default {DEFAULT_KINDS})",
    ),
    limit: int = typer.Option(30, "--limit", help="Maximum total probes across all kinds"),
    active: bool = typer.Option(
        False, "--active", help="Actively bind services and send broadcasts (handles are always released)"
    ),
    launch_activities: bool = typer.Option(
        False, "--launch-activities", help="Launch activities through the trampoline instead of only resolving"
    ),
    include_protected: bool = typer.Option(
        False, "--include-protected", help="Also probe components that declare a permission"
    ),
    out_dir: Path | None = typer.Option(
        None, "--out-dir", help="Also export evidence.json + report.md into this directory"
    ),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    user: UserOpt = None,
    observe: ObserveOpt = False,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Sweep the exported attack surface of a package with bounded, low-risk probes."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        user=user,
        observe=observe,
        timeout=timeout,
        json_out=json_out,
    )

    def _run() -> dict[str, Any]:
        session = _main._session_from(opts)
        result = session.sweep(
            target_pkg,
            kinds=_kinds_option(kinds),
            limit=limit,
            active=active,
            launch_activities=launch_activities,
            include_protected=include_protected,
            observe=opts["observe"],
        )
        if out_dir is not None:
            payload = {
                "target": target_pkg,
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "probe": {
                    "serial": getattr(session, "serial", opts.get("serial")),
                    "pkg": getattr(session, "pkg", opts.get("pkg")),
                    "alias": getattr(session, "alias", opts.get("alias")),
                    "user_id": getattr(session, "user_id", opts.get("user")),
                },
                "sweep": result,
            }
            report = session.export_report(payload, out_dir, title=f"CatDroid Surface Sweep: {target_pkg}")
            if isinstance(result, dict):
                result = {**result, "report": report.get("data"), "report_error": report.get("error")}
        return result

    _main._run_with_errors(_run, as_json=opts["json"], title=f"Surface Sweep: {target_pkg}")


def diff_cmd(
    ctx: typer.Context,
    target_pkg: str = typer.Argument(..., help="Target package to compare across both sessions"),
    left_alias: str | None = typer.Option(None, "--left-alias", help="Left probe alias"),
    right_alias: str | None = typer.Option(None, "--right-alias", help="Right probe alias"),
    left_serial: str | None = typer.Option(None, "--left-serial", help="Left device serial"),
    right_serial: str | None = typer.Option(None, "--right-serial", help="Right device serial"),
    left_pkg: str | None = typer.Option(None, "--left-pkg", help="Left probe package name"),
    right_pkg: str | None = typer.Option(None, "--right-pkg", help="Right probe package name"),
    left_user: int | None = typer.Option(None, "--left-user", help="Left Android user id"),
    right_user: int | None = typer.Option(None, "--right-user", help="Right Android user id"),
    mode: str = typer.Option("surface", "--mode", help="surface | sweep | op"),
    op: str = typer.Option("", "--op", help="Agent operation to replay for --mode op"),
    params_json: str = typer.Option("", "--params-json", help="JSON object of params for --mode op"),
    kinds: list[str] = typer.Option([], "--kinds", help="Component kinds to compare (repeatable)"),
    limit: int = typer.Option(30, "--limit", help="Maximum probes per side in --mode sweep"),
    active: bool = typer.Option(False, "--active", help="Use active probes in --mode sweep"),
    observe: ObserveOpt = False,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Compare a target package across two probe sessions (visibility, sweep outcomes, or one op)."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(ctx, observe=observe, timeout=timeout, json_out=json_out)

    def _run() -> dict[str, Any]:
        left_opts = _session_opts(
            opts, serial=left_serial, pkg=left_pkg, alias=left_alias, user=left_user
        )
        right_opts = _session_opts(
            opts, serial=right_serial, pkg=right_pkg, alias=right_alias, user=right_user
        )
        left_session = _main._session_from(left_opts)
        right_session = _main._session_from(right_opts)
        return left_session.diff_with(
            right_session,
            target_pkg,
            mode=mode,
            op=op or None,
            params=parse_json_object(params_json, what="--params-json"),
            kinds=_kinds_option(kinds),
            limit=limit,
            active=active,
        )

    _main._run_with_errors(_run, as_json=opts["json"], title=f"Differential Analysis: {target_pkg}")


def report_cmd(
    ctx: typer.Context,
    target: str = typer.Option("", "--target", help="Target package to audit (defaults to the probe package)"),
    out: Path = typer.Option(
        Path("catdroid-evidence"), "--out", help="Directory for evidence.json and report.md"
    ),
    include_sweep: bool = typer.Option(
        False, "--include-sweep/--no-include-sweep", help="Include a bounded surface sweep in the report"
    ),
    kinds: list[str] = typer.Option(
        [],
        "--kinds",
        help=f"Component kinds to sweep when --include-sweep is set (default {DEFAULT_KINDS})",
    ),
    limit: int = typer.Option(30, "--limit", help="Maximum total sweep probes when --include-sweep is set"),
    active: bool = typer.Option(
        False, "--active", help="Actively bind services and send broadcasts during --include-sweep"
    ),
    launch_activities: bool = typer.Option(
        False, "--launch-activities", help="Launch activities during --include-sweep"
    ),
    include_protected: bool = typer.Option(
        False, "--include-protected", help="Include permission-protected components during --include-sweep"
    ),
    title: str | None = typer.Option(None, "--title", help="Custom report title"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    user: UserOpt = None,
    observe: ObserveOpt = False,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Collect env/surface/sweep/sink evidence and export a defensive audit report."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, user=user, observe=observe, timeout=timeout, json_out=json_out
    )

    def _collect(label: str, fn: Any) -> dict[str, Any]:
        try:
            result = fn()
            return result if isinstance(result, dict) else {"ok": True, "outcome": "allowed", "data": result}
        except Exception as exc:  # a single unavailable section must not lose the whole report
            error = format_tool_error(exc)
            return {"ok": False, "outcome": error.get("outcome", "error"), "data": None, "error": error.get("error")}

    def _run() -> dict[str, Any]:
        session = _main._session_from(opts)
        audit_target = target or opts.get("pkg") or ""
        payload: dict[str, Any] = {
            "target": audit_target,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "probe": {
                "serial": getattr(session, "serial", opts.get("serial")),
                "pkg": getattr(session, "pkg", opts.get("pkg")),
                "alias": getattr(session, "alias", opts.get("alias")),
                "user_id": getattr(session, "user_id", opts.get("user")),
            },
            "env": _collect("env", lambda: session.env(observe=opts["observe"])),
        }
        if audit_target:
            payload["surface"] = _collect(
                "surface", lambda: session.surface(audit_target, with_agent=True, with_manifest=True)
            )
        payload["sink"] = _collect("sink", lambda: session.sink_events())
        if include_sweep and audit_target:
            from catdroid.campaign import sweep_surface
            from catdroid.sdk import CatDroidSession

            surf_sec = payload.get("surface")
            surf_data = (
                surf_sec.get("data")
                if isinstance(surf_sec, dict)
                and surf_sec.get("ok")
                and isinstance(surf_sec.get("data"), dict)
                else None
            )
            sweep_fn = getattr(session, "sweep", None)
            uses_real_sweep = getattr(sweep_fn, "__func__", None) is CatDroidSession.sweep
            if surf_data is not None and uses_real_sweep:
                payload["sweep"] = _collect(
                    "sweep",
                    lambda: sweep_surface(
                        session,
                        audit_target,
                        kinds=_kinds_option(kinds),
                        limit=limit,
                        active=active,
                        launch_activities=launch_activities,
                        include_protected=include_protected,
                        observe=opts["observe"],
                        surface_data=surf_data,
                    ),
                )
            else:
                payload["sweep"] = _collect(
                    "sweep",
                    lambda: session.sweep(
                        audit_target,
                        kinds=_kinds_option(kinds),
                        limit=limit,
                        active=active,
                        launch_activities=launch_activities,
                        include_protected=include_protected,
                        observe=opts["observe"],
                    ),
                )
        return session.export_report(payload, out, title=title)

    _main._run_with_errors(_run, as_json=opts["json"], title="Evidence Report")


def register_campaign_commands(app: typer.Typer) -> None:
    """Attach the top-level ``sweep``, ``diff``, and ``report`` commands to the root Typer app."""
    app.command("sweep")(sweep_cmd)
    app.command("diff")(diff_cmd)
    app.command("report")(report_cmd)
