"""Dynamic composable permission CLI commands (`catdroid perm ...`)."""

from __future__ import annotations

from typing import Any

import typer

from catdroid.cli._common import ObserveDelayOpt, ObserveFilterOpt

perm_app = typer.Typer(
    help="Dynamically inspect, combine, grant, revoke, request, reset, and lease permissions."
)
lease_app = typer.Typer(
    help="Acquire, renew, inspect, reap, and release TTL-backed zero-reinstall permission leases."
)
perm_app.add_typer(lease_app, name="lease")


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


@perm_app.command("scan-dangerous")
def perm_scan_dangerous(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Scan the device generically for all protectionLevel=dangerous permissions."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(
        lambda: _session_from(opts).list_dangerous_permissions(),
        as_json=opts["json"],
        title="Device Dangerous Permissions",
    )


@perm_app.command("reset")
def perm_reset(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Zero-reinstall reset of all granted dangerous and special AppOps permissions."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(
        lambda: _session_from(opts).perm_reset(),
        as_json=opts["json"],
        title="Permission Reset",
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


@lease_app.command("acquire")
def perm_lease_acquire(
    ctx: typer.Context,
    perms: list[str] | None = typer.Argument(
        None, help="Permissions or shorthands to lease (e.g. CAMERA, SYSTEM_ALERT_WINDOW)"
    ),
    preset: list[str] = typer.Option(
        [], "--preset", help="Composable permission preset to lease (repeatable, comma-separated)"
    ),
    ttl: float = typer.Option(
        120.0, "--ttl", min=1.0, max=3600.0, help="Lease TTL in seconds (1.0..3600.0)"
    ),
    owner: str | None = typer.Option(None, "--owner", help="Optional caller/task owner label"),
    reason: str | None = typer.Option(None, "--reason", help="Optional reason for acquiring the lease"),
    auto_confirm: bool = typer.Option(
        True,
        "--auto-confirm/--no-auto-confirm",
        help="Auto-tap safe runtime permission prompts if pm grant is denied",
    ),
    auto_morph: bool = typer.Option(
        False,
        "--auto-morph/--no-auto-morph",
        help="Allow Manifest morph/reinstall if permissions are undeclared (disabled by default)",
    ),
    install_timeout: float = typer.Option(
        35.0, "--install-timeout", help="Install timeout when --auto-morph is enabled"
    ),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Acquire a TTL-backed zero-reinstall permission lease on the installed probe."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).perm_lease_acquire(
            perms=list(perms or []),
            presets=list(preset),
            ttl_s=ttl,
            owner=owner,
            reason=reason,
            auto_confirm=auto_confirm,
            auto_morph=auto_morph,
            install_timeout=install_timeout,
        )

    _run_with_errors(_run, as_json=opts["json"], title="Permission Lease Acquire")


@lease_app.command("release")
def perm_lease_release(
    ctx: typer.Context,
    lease_id: str | None = typer.Argument(None, help="Lease ID to release"),
    release_all: bool = typer.Option(
        False, "--all", help="Release all active leases for this probe"
    ),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Release one active lease (or all leases with --all) and revoke orphaned permissions."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        if not release_all and not (lease_id or "").strip():
            raise ValueError("Specify a lease_id or pass --all")
        return _session_from(opts).perm_lease_release(
            lease_id,
            release_all=release_all,
        )

    _run_with_errors(_run, as_json=opts["json"], title="Permission Lease Release")


@lease_app.command("renew")
def perm_lease_renew(
    ctx: typer.Context,
    lease_id: str = typer.Argument(..., help="Active lease ID to renew"),
    ttl: float = typer.Option(
        120.0,
        "--ttl",
        min=1.0,
        max=3600.0,
        help="New lease TTL in seconds from now (1.0..3600.0)",
    ),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Extend the expiration TTL of an active permission lease."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).perm_lease_renew(lease_id, ttl_s=ttl)

    _run_with_errors(_run, as_json=opts["json"], title="Permission Lease Renew")


@lease_app.command("list")
def perm_lease_list(
    ctx: typer.Context,
    include_expired: bool = typer.Option(
        False, "--include-expired", help="Include expired and released lease records"
    ),
    reap: bool = typer.Option(
        True, "--reap/--no-reap", help="Reap expired leases before listing"
    ),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """List permission leases for the target probe (reaping expired leases by default)."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).perm_lease_list(
            include_expired=include_expired,
            reap=reap,
        )

    _run_with_errors(_run, as_json=opts["json"], title="Permission Leases")


@lease_app.command("reap")
def perm_lease_reap(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Reap expired leases and revoke any orphaned permissions without reinstalling."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(
        lambda: _session_from(opts).perm_lease_reap(),
        as_json=opts["json"],
        title="Permission Lease Reap",
    )
