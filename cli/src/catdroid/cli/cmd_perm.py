"""Dynamic composable permission CLI commands (`catdroid perm ...`)."""

from __future__ import annotations

from pathlib import Path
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
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )

    _run_with_errors(_run, as_json=opts["json"], title="Permission Set")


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


ui_app = typer.Typer(
    help="ADB UI inspection and interaction helpers (confirm dialogs, dump, tap, wait, swipe, key, text)."
)


@ui_app.command("confirm")
def ui_confirm(
    ctx: typer.Context,
    kind: str = typer.Option("auto", "--kind", help="auto | install | permission"),
    timeout_s: float = typer.Option(8.0, "--timeout", help="Seconds to watch/tap confirmation dialogs"),
    max_taps: int = typer.Option(10, "--max-taps", help="Maximum confirmation taps to perform"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Wake display/non-secure keyguard and auto-tap visible install/permission prompts."""
    from catdroid.cli.main import CatDroidSession, _ctx_opts, _run_with_errors

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out, timeout=timeout_s)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], timeout_s=opts["timeout"])
        return session.ui_confirm(kind=kind, timeout_s=opts["timeout"], max_taps=max_taps)

    _run_with_errors(_run, as_json=opts["json"], title="UI Auto-Confirm")


@ui_app.command("dump")
def ui_dump_cmd(
    ctx: typer.Context,
    clickable_only: bool = typer.Option(False, "--clickable-only", help="Only return clickable nodes"),
    text_contains: str | None = typer.Option(None, "--text-contains", help="Case-insensitive text/content-desc substring filter"),
    resource_id: str | None = typer.Option(None, "--resource-id", help="Filter by full or short resource-id"),
    package: str | None = typer.Option(None, "--package", help="Filter by node package name"),
    limit: int = typer.Option(80, "--limit", help="Maximum nodes returned"),
    include_xml: bool = typer.Option(False, "--xml", help="Include raw UIAutomator XML in output"),
    include_empty: bool = typer.Option(False, "--include-empty", help="Include empty non-clickable layout containers"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Dump and normalize the current foreground UI hierarchy via ADB UIAutomator."""
    from catdroid.cli.main import CatDroidSession, _ctx_opts, _run_with_errors

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], timeout_s=opts["timeout"])
        return session.ui_dump(
            clickable_only=clickable_only,
            text_contains=text_contains,
            resource_id=resource_id,
            package=package,
            limit=limit,
            include_xml=include_xml,
            include_empty=include_empty,
        )

    _run_with_errors(_run, as_json=opts["json"], title="UI Hierarchy Dump")


@ui_app.command("tap")
def ui_tap_cmd(
    ctx: typer.Context,
    text: str | None = typer.Option(None, "--text", help="Exact case-insensitive text or content-desc"),
    text_contains: str | None = typer.Option(None, "--text-contains", help="Case-insensitive text/content-desc substring"),
    desc: str | None = typer.Option(None, "--desc", help="Case-insensitive content-desc substring"),
    resource_id: str | None = typer.Option(None, "--resource-id", help="Full or short resource-id (e.g. button1)"),
    class_name: str | None = typer.Option(None, "--class", help="Widget class name (exact or suffix, e.g. Button)"),
    package: str | None = typer.Option(None, "--package", help="Filter by node package name"),
    index: int = typer.Option(0, "--index", help="Match index when multiple nodes match"),
    x: int | None = typer.Option(None, "--x", help="Explicit tap X coordinate"),
    y: int | None = typer.Option(None, "--y", help="Explicit tap Y coordinate"),
    wait: float = typer.Option(0.0, "--wait", help="Poll up to this many seconds for a matching node"),
    scroll: bool = typer.Option(False, "--scroll/--no-scroll", help="Scroll vertically to locate off-screen nodes"),
    max_scrolls: int = typer.Option(3, "--max-scrolls", help="Maximum vertical swipes when --scroll is set"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Tap a UI element matched by selector or explicit screen coordinates."""
    from catdroid.cli.main import CatDroidSession, _ctx_opts, _run_with_errors

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], timeout_s=opts["timeout"])
        return session.ui_tap(
            text=text,
            text_contains=text_contains,
            desc=desc,
            resource_id=resource_id,
            class_name=class_name,
            package=package,
            index=index,
            x=x,
            y=y,
            wait_timeout_s=wait,
            scroll_if_needed=scroll,
            max_scrolls=max_scrolls,
        )

    _run_with_errors(_run, as_json=opts["json"], title="UI Tap")


@ui_app.command("wait")
def ui_wait_cmd(
    ctx: typer.Context,
    text: str | None = typer.Option(None, "--text", help="Exact case-insensitive text or content-desc"),
    text_contains: str | None = typer.Option(None, "--text-contains", help="Case-insensitive text/content-desc substring"),
    desc: str | None = typer.Option(None, "--desc", help="Case-insensitive content-desc substring"),
    resource_id: str | None = typer.Option(None, "--resource-id", help="Full or short resource-id"),
    class_name: str | None = typer.Option(None, "--class", help="Widget class name"),
    package: str | None = typer.Option(None, "--package", help="Node package name"),
    activity: str | None = typer.Option(None, "--activity", help="Substring expected in foreground top activity"),
    timeout_s: float = typer.Option(8.0, "--timeout", help="Maximum seconds to wait"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Wait until a matching UI node and/or foreground Activity appears."""
    from catdroid.cli.main import CatDroidSession, _ctx_opts, _run_with_errors

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out, timeout=timeout_s)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], timeout_s=opts["timeout"])
        return session.ui_wait(
            text=text,
            text_contains=text_contains,
            desc=desc,
            resource_id=resource_id,
            class_name=class_name,
            package=package,
            activity=activity,
            timeout_s=opts["timeout"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="UI Wait")


@ui_app.command("swipe")
def ui_swipe_cmd(
    ctx: typer.Context,
    direction: str | None = typer.Option(None, "--direction", help="up | down | left | right"),
    x1: int | None = typer.Option(None, "--x1"),
    y1: int | None = typer.Option(None, "--y1"),
    x2: int | None = typer.Option(None, "--x2"),
    y2: int | None = typer.Option(None, "--y2"),
    duration_ms: int = typer.Option(300, "--duration-ms", help="Swipe duration in ms"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Swipe in a direction or between explicit coordinates."""
    from catdroid.cli.main import CatDroidSession, _ctx_opts, _run_with_errors

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], timeout_s=opts["timeout"])
        return session.ui_swipe(
            direction=direction,
            x1=x1,
            y1=y1,
            x2=x2,
            y2=y2,
            duration_ms=duration_ms,
        )

    _run_with_errors(_run, as_json=opts["json"], title="UI Swipe")


@ui_app.command("key")
def ui_key_cmd(
    ctx: typer.Context,
    key: str = typer.Argument(..., help="Android key name or numeric keycode (e.g. BACK, HOME, ENTER, 4)"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Send an Android keyevent via ADB."""
    from catdroid.cli.main import CatDroidSession, _ctx_opts, _run_with_errors

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], timeout_s=opts["timeout"])
        return session.ui_key(key)

    _run_with_errors(_run, as_json=opts["json"], title="UI Key")


@ui_app.command("text")
def ui_text_cmd(
    ctx: typer.Context,
    text: str = typer.Argument(..., help="Text to type into the focused UI field"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Type text into the currently focused Android UI input field."""
    from catdroid.cli.main import CatDroidSession, _ctx_opts, _run_with_errors

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], timeout_s=opts["timeout"])
        return session.ui_text(text)

    _run_with_errors(_run, as_json=opts["json"], title="UI Text")


@ui_app.command("screenshot")
def ui_screenshot_cmd(
    ctx: typer.Context,
    out_path: Path = typer.Argument(..., help="Local PNG path to write the screenshot to"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Capture the current screen as a PNG via ADB screencap."""
    from catdroid.cli.main import CatDroidSession, _ctx_opts, _run_with_errors

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], timeout_s=opts["timeout"])
        return session.ui_screenshot(out_path)

    _run_with_errors(_run, as_json=opts["json"], title="UI Screenshot")
