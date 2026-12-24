"""Dynamic composable permission CLI commands (`catdroid perm ...`)."""

from __future__ import annotations

from typing import Any

import typer

from catdroid.cli._common import ObserveDelayOpt, ObserveFilterOpt

perm_app = typer.Typer(
    help="Dynamically inspect, combine, grant, revoke, and request permissions."
)


@perm_app.command("presets")
def perm_presets(
    ctx: typer.Context,
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
) -> None:
    """List built-in composable permission presets and special AppOps mappings."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors
    from catdroid.sdk import CatDroidSession

    opts = _ctx_opts(ctx, json_out=json_out)
    _run_with_errors(
        CatDroidSession.perm_presets,
        as_json=opts["json"],
        title="Permission Presets",
    )


@perm_app.command("status")
def perm_status(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Show live Manifest-declared, granted, denied, and AppOps permissions of the probe."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(
        lambda: _session_from(opts).perm_status(),
        as_json=opts["json"],
        title="Permission Status",
    )


@perm_app.command("grant")
def perm_grant(
    ctx: typer.Context,
    perms: list[str] | None = typer.Argument(None, help="Permissions or shorthands (e.g. CAMERA, INTERNET)"),
    preset: list[str] = typer.Option([], "--preset", help="Composable permission preset (repeatable, comma-separated)"),
    auto_morph: bool = typer.Option(True, "--auto-morph/--no-auto-morph", help="Auto-morph Manifest and reinstall if undeclared"),
    auto_confirm: bool = typer.Option(True, "--auto-confirm/--no-auto-confirm", help="Auto-tap safe OEM/Play Protect install dialogs when morphing"),
    install_timeout: float = typer.Option(35.0, "--install-timeout", help="Install timeout when morphing"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Grant one or more permissions/presets (hot grant if declared, else morph Manifest)."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).perm_grant(
            perms=list(perms or []),
            presets=list(preset),
            auto_morph=auto_morph,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )

    _run_with_errors(_run, as_json=opts["json"], title="Permission Grant")


@perm_app.command("revoke")
def perm_revoke(
    ctx: typer.Context,
    perms: list[str] | None = typer.Argument(None, help="Permissions or shorthands to revoke"),
    preset: list[str] = typer.Option([], "--preset", help="Composable preset to revoke (repeatable)"),
    revoke_all: bool = typer.Option(False, "--all", help="Revoke all currently granted permissions and AppOps"),
    auto_morph: bool = typer.Option(True, "--auto-morph/--no-auto-morph", help="Strip install-time permissions via Manifest morph if pm revoke fails"),
    auto_confirm: bool = typer.Option(True, "--auto-confirm/--no-auto-confirm", help="Auto-tap safe OEM/Play Protect install dialogs when morphing"),
    install_timeout: float = typer.Option(35.0, "--install-timeout", help="Install timeout when morphing"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Revoke runtime/AppOps permissions or strip normal permissions via Manifest morph."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).perm_revoke(
            perms=list(perms or []),
            presets=list(preset),
            revoke_all=revoke_all,
            auto_morph=auto_morph,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )

    _run_with_errors(_run, as_json=opts["json"], title="Permission Revoke")


@perm_app.command("set")
def perm_set(
    ctx: typer.Context,
    perms: list[str] | None = typer.Argument(None, help="Exact permission set (combine with --preset; use --preset zero for none)"),
    preset: list[str] = typer.Option([], "--preset", help="Composable preset(s) defining target permission set"),
    grant: bool = typer.Option(True, "--grant/--no-grant", help="Grant all permissions in the target set"),
    auto_morph: bool = typer.Option(True, "--auto-morph/--no-auto-morph", help="Allow auto-morphing Manifest when target set differs"),
    auto_confirm: bool = typer.Option(True, "--auto-confirm/--no-auto-confirm", help="Auto-tap safe OEM/Play Protect install dialogs when morphing"),
    install_timeout: float = typer.Option(35.0, "--install-timeout", help="Install timeout when morphing"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Declaratively converge the probe onto an exact combination of permissions/presets."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).perm_set(
            perms=list(perms) if perms is not None else ([] if preset else None),
            presets=list(preset),
            grant=grant,
            auto_morph=auto_morph,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )

    _run_with_errors(_run, as_json=opts["json"], title="Permission Set")


@perm_app.command("scan-normal")
def perm_scan_normal(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Scan the device generically for all protectionLevel=normal permissions."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(
        lambda: _session_from(opts).list_normal_permissions(),
        as_json=opts["json"],
        title="Device Normal Permissions",
    )


@perm_app.command("request")
def perm_request(
    ctx: typer.Context,
    perms: list[str] | None = typer.Argument(None, help="Runtime permissions or shorthands to request interactively"),
    preset: list[str] = typer.Option([], "--preset", help="Composable preset(s) to request via Activity.requestPermissions"),
    auto_morph: bool = typer.Option(True, "--auto-morph/--no-auto-morph", help="Auto-morph Manifest first if undeclared"),
    auto_confirm: bool = typer.Option(True, "--auto-confirm/--no-auto-confirm", help="Auto-tap runtime GrantPermissionsActivity allow prompts"),
    install_timeout: float = typer.Option(35.0, "--install-timeout", help="Install timeout when morphing"),
    observe: bool = typer.Option(False, "--observe"),
    observe_pkg: str | None = typer.Option(None, "--observe-pkg"),
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Trigger real on-device Activity.requestPermissions() via TrampolineActivity."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).perm_request(
            perms=list(perms or []),
            presets=list(preset),
            auto_morph=auto_morph,
            auto_confirm=auto_confirm,
            timeout_s=opts["timeout"],
            install_timeout=install_timeout,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Permission Request")
