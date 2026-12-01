"""CLI entrypoint for CatDroid (supports both human Rich output and AI-friendly --json)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from catdroid.adb import AdbClient, AdbError, list_devices
from catdroid.cli.cmd_m3 import binder_app, dex_app, socket_app
from catdroid.cli.cmd_perm import perm_app, ui_app
from catdroid.dex import DexCompileError
from catdroid.protocol import (
    ProtocolError,
    build_intent_spec,
    format_tool_error,
    parse_extras,
    parse_json_array,
    parse_json_object,
)
from catdroid.sdk import CatDroidSession
from catdroid.spawn import (
    ManifestSpec,
    parse_custom_permission_spec,
    parse_intent_filter_spec,
    parse_meta_data_spec,
    resolve_permissions,
)
from catdroid.spawn.apk_builder import load_agent_dex
from catdroid.toolchain import inspect_toolchain

app = typer.Typer(
    name="catdroid",
    help="Modern, CLI & AI-Agent-native zero-permission dynamic Android security probe.",
    no_args_is_help=True,
)
vis_app = typer.Typer(help="Inspect packages and Intent resolution from the zero-permission sandbox.")
spike_app = typer.Typer(help="Diagnostic capability spikes for target Android ART versions.")
activity_app = typer.Typer(help="Launch Activities directly or through the BAL-bypass trampoline.")
broadcast_app = typer.Typer(help="Send broadcasts and capture broadcast deliveries in probes.")
provider_app = typer.Typer(help="Query, mutate, call, and open files on ContentProviders.")
service_app = typer.Typer(help="Start, stop, bind, and message Android Services.")
handle_app = typer.Typer(help="Inspect and release live binder/service-connection handles.")
sink_app = typer.Typer(help="Read or clear the in-probe interception sink event log.")
bait_app = typer.Typer(help="Configure the exported bait provider/activity used as attack surface.")
app.add_typer(vis_app, name="vis")
app.add_typer(spike_app, name="spike")
app.add_typer(activity_app, name="activity")
app.add_typer(broadcast_app, name="broadcast")
app.add_typer(provider_app, name="provider")
app.add_typer(service_app, name="service")
app.add_typer(handle_app, name="handle")
app.add_typer(sink_app, name="sink")
app.add_typer(bait_app, name="bait")
app.add_typer(binder_app, name="binder")
app.add_typer(socket_app, name="socket")
app.add_typer(dex_app, name="dex")
app.add_typer(perm_app, name="perm")
app.add_typer(ui_app, name="ui")

SerialOpt = Annotated[str | None, typer.Option("-s", "--serial", help="ADB device serial")]
PkgOpt = Annotated[str | None, typer.Option("-p", "--pkg", help="CatDroid probe package name")]
AliasOpt = Annotated[str | None, typer.Option("-a", "--alias", help="Spawned probe alias")]
JsonOpt = Annotated[bool, typer.Option("--json", help="Emit structured JSON output")]
ObserveOpt = Annotated[bool, typer.Option("--observe", help="Capture host-side logcat/AVC/activity window")]
ObservePkgOpt = Annotated[str | None, typer.Option("--observe-pkg", help="Package PID to monitor for crashes")]
TimeoutOpt = Annotated[float | None, typer.Option("--timeout", help="Request timeout in seconds")]

console = Console()
err_console = Console(stderr=True)


def _ctx_opts(
    ctx: typer.Context,
    *,
    serial: str | None = None,
    pkg: str | None = None,
    alias: str | None = None,
    json_out: bool = False,
    observe: bool = False,
    observe_pkg: str | None = None,
    timeout: float | None = None,
) -> dict[str, Any]:
    base = ctx.obj if isinstance(ctx.obj, dict) else {}
    return {
        "serial": serial if serial is not None else base.get("serial"),
        "pkg": pkg if pkg is not None else base.get("pkg"),
        "alias": alias if alias is not None else base.get("alias"),
        "json": json_out or bool(base.get("json", False)),
        "observe": observe or bool(base.get("observe", False)),
        "observe_pkg": observe_pkg if observe_pkg is not None else base.get("observe_pkg"),
        "timeout": timeout if timeout is not None else float(base.get("timeout", 10.0)),
    }


def _emit_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _handle_result(payload: dict[str, Any], *, as_json: bool, title: str = "Result") -> None:
    ok = bool(payload.get("ok", True))
    if as_json:
        _emit_json(payload)
        raise typer.Exit(code=0 if ok else 1)

    outcome = payload.get("outcome", "unknown")
    if not ok:
        err = payload.get("error") or {}
        err_console.print(f"[red]Error[/red] ({err.get('code', outcome)}): {err.get('message', payload)}")
        raise typer.Exit(code=1)

    console.print(f"[bold cyan]{title}[/bold cyan]  outcome=[green]{outcome}[/green]")
    data = payload.get("data") if "data" in payload else payload
    console.print_json(data=data)
    if payload.get("observation"):
        console.print("[bold yellow]Observation[/bold yellow]")
        console.print_json(data=payload["observation"])


def _run_with_errors(fn: Any, *, as_json: bool, title: str) -> None:
    try:
        res = fn()
        _handle_result(res, as_json=as_json, title=title)
    except DexCompileError as exc:
        err_payload = {"ok": False, "outcome": "error", "error": exc.to_dict()}
        if as_json:
            _emit_json(err_payload)
        else:
            err_console.print(f"[red]{exc.code}[/red]: {exc.message}")
            if exc.diagnostics:
                err_console.print(exc.diagnostics)
        raise typer.Exit(code=1)
    except (AdbError, ProtocolError, KeyError, ValueError) as exc:
        err_payload = format_tool_error(exc)
        if as_json:
            _emit_json(err_payload)
        else:
            err_console.print(f"[red]{err_payload['error']['code']}[/red]: {err_payload['error']['message']}")
        raise typer.Exit(code=1)


@app.callback()
def main_callback(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial", help="ADB device serial (or CATDROID_SERIAL)"),
    pkg: str | None = typer.Option(None, "-p", "--pkg", help="Target CatDroid probe package name"),
    alias: str | None = typer.Option(None, "-a", "--alias", help="Target spawned probe alias"),
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
    observe: bool = typer.Option(False, "--observe", help="Capture host-side logcat/AVC/activity window"),
    observe_pkg: str | None = typer.Option(None, "--observe-pkg", help="Target package PID to monitor for crashes"),
    timeout: float = typer.Option(10.0, "--timeout", help="Request timeout in seconds"),
) -> None:
    ctx.obj = {
        "serial": serial,
        "pkg": pkg,
        "alias": alias,
        "json": json_out,
        "observe": observe,
        "observe_pkg": observe_pkg,
        "timeout": timeout,
    }


@app.command()
def doctor(
    ctx: typer.Context,
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
) -> None:
    """Check host SDK toolchain, bundled agent DEX, and connected devices."""
    opts = _ctx_opts(ctx, json_out=json_out)
    tc = inspect_toolchain()
    dex_size = len(load_agent_dex())
    try:
        devs = [d.to_dict() for d in list_devices(tc.adb)] if tc.adb else []
    except AdbError as exc:
        devs = [{"error": exc.to_dict()}]

    payload: dict[str, Any] = {
        "ok": tc.adb is not None and dex_size > 0,
        "outcome": "allowed" if tc.adb else "error",
        "toolchain": tc.to_dict(),
        "agent_dex_bytes": dex_size,
        "devices": devs,
    }
    if opts["json"]:
        _emit_json(payload)
        raise typer.Exit(code=0 if payload["ok"] else 1)

    table = Table(title="CatDroid Doctor")
    table.add_column("Check", style="cyan")
    table.add_column("Status / Path")
    for k, v in tc.to_dict().items():
        if k == "android_jars":
            val = ", ".join(f"API {j['api']} ({j['path']})" for j in v) or "[yellow]none[/yellow]"
        elif isinstance(v, list):
            val = ", ".join(v) or "[yellow]none[/yellow]"
        else:
            val = v or "[yellow]missing[/yellow]"
        table.add_row(k, val)
    table.add_row("agent-classes.dex", f"{dex_size} bytes")
    console.print(table)
    if devs:
        console.print(f"\nConnected devices ({len(devs)}):")
        for d in devs:
            console.print(
                f"  • {d.get('serial')}  model={d.get('model')}  Android {d.get('release')} "
                f"(SDK {d.get('sdk')}, {d.get('build_type')})  probes={len(d.get('probes', []))}"
            )


@app.command()
def devices(
    ctx: typer.Context,
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
) -> None:
    """List online Android devices and installed CatDroid probe instances."""
    opts = _ctx_opts(ctx, json_out=json_out)

    def _run() -> dict[str, Any]:
        devs = [d.to_dict() for d in list_devices()]
        return {"ok": True, "outcome": "allowed", "count": len(devs), "data": {"devices": devs}}

    _run_with_errors(_run, as_json=opts["json"], title="Connected Devices")


@app.command()
def spawn(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    alias: str = typer.Option("default", "-a", "--alias", help="Persona alias for multi-probe coexistence"),
    pkg: str = typer.Option("dev.catdroid.agent", "--pkg", help="Custom Android package name"),
    min_sdk: int = typer.Option(29, "--min-sdk"),
    target_sdk: int = typer.Option(35, "--target-sdk"),
    version_code: int = typer.Option(1, "--version-code"),
    version_name: str = typer.Option("0.1.0", "--version-name"),
    label: str = typer.Option("CatDroid", "--label"),
    debuggable: bool = typer.Option(False, "--debuggable"),
    shared_user_id: str | None = typer.Option(None, "--shared-user-id"),
    perm: list[str] = typer.Option([], "--perm", help="Add <uses-permission> (supports shorthand like CAMERA; repeatable)"),
    perm_preset: list[str] = typer.Option([], "--perm-preset", help="Add composable permission preset (e.g. network,contacts; repeatable)"),
    custom_perm: list[str] = typer.Option([], "--custom-perm", help="Add <permission name[:level]> (repeatable)"),
    grant: bool = typer.Option(False, "--grant/--no-grant", help="Auto-grant declared runtime and AppOps permissions after install"),
    auto_confirm: bool = typer.Option(True, "--auto-confirm/--no-auto-confirm", help="Auto-tap safe OEM/Play Protect confirmation dialogs during install"),
    reinstall_on_conflict: bool = typer.Option(True, "--reinstall-on-conflict/--no-reinstall-on-conflict", help="Uninstall conflicting existing package and retry on signature/downgrade mismatch"),
    queries_pkg: list[str] = typer.Option([], "--queries-pkg", help="Add <queries><package> (repeatable)"),
    queries_action: list[str] = typer.Option([], "--queries-action", help="Add <queries><intent><action>"),
    queries_authority: list[str] = typer.Option([], "--queries-authority", help="Add <queries><provider>"),
    meta: list[str] = typer.Option([], "--meta", help="Add <meta-data name=value> (repeatable)"),
    activity_filter: list[str] = typer.Option([], "--activity-filter", help="Inject <intent-filter> into ProbeActivity"),
    receiver_filter: list[str] = typer.Option([], "--receiver-filter", help="Inject <intent-filter> into ProbeReceiver"),
    service_filter: list[str] = typer.Option([], "--service-filter", help="Inject <intent-filter> into ProbeService"),
    authority: str | None = typer.Option(None, "--authority", help="Override ProbeProvider authority"),
    fresh_key: bool = typer.Option(False, "--fresh-key", help="Sign with an ephemeral fresh RSA keypair"),
    install_timeout: float = typer.Option(
        35.0,
        "--install-timeout",
        help="Seconds to wait for adb install (auto-confirm handles safe installer prompts automatically)",
    ),
    bypass_low_target_sdk: bool | None = typer.Option(None, "--bypass-low-target-sdk/--no-bypass-low-target-sdk"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Synthesize a custom-manifest CatDroid probe APK in pure Python, sign v2, install, and verify ping."""
    opts = _ctx_opts(ctx, serial=serial, json_out=json_out)

    def _run() -> dict[str, Any]:
        resolved_perms = resolve_permissions(perm, perm_preset)
        spec = ManifestSpec(
            package_name=pkg,
            version_code=version_code,
            version_name=version_name,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            label=label,
            debuggable=debuggable,
            shared_user_id=shared_user_id,
            permissions=resolved_perms,
            custom_permissions=[parse_custom_permission_spec(p) for p in custom_perm],
            queries_packages=list(queries_pkg),
            queries_actions=list(queries_action),
            queries_authorities=list(queries_authority),
            meta_data=[parse_meta_data_spec(m) for m in meta],
            activity_filters=[parse_intent_filter_spec(f, default_category=True) for f in activity_filter],
            receiver_filters=[parse_intent_filter_spec(f, default_category=False) for f in receiver_filter],
            service_filters=[parse_intent_filter_spec(f, default_category=False) for f in service_filter],
            sink_authority=authority,
        )
        session = CatDroidSession(serial=opts["serial"], pkg=spec.package_name, timeout_s=opts["timeout"])
        return session.spawn(
            spec,
            alias=alias,
            fresh_key=fresh_key,
            bypass_low_target_sdk=bypass_low_target_sdk,
            grant_permissions=grant,
            auto_confirm=auto_confirm,
            reinstall_on_conflict=reinstall_on_conflict,
            install_timeout=install_timeout,
        )

    _run_with_errors(_run, as_json=opts["json"], title=f"Spawned {pkg} (alias={alias})")


@app.command("install")
def install_apk_cmd(
    ctx: typer.Context,
    apk_path: Path = typer.Argument(..., help="Path to local APK file to install"),
    pkg: str | None = typer.Option(None, "-p", "--pkg", help="Expected package name for conflict recovery"),
    grant: bool = typer.Option(False, "--grant/--no-grant", help="Grant runtime permissions during install (-g)"),
    auto_confirm: bool = typer.Option(True, "--auto-confirm/--no-auto-confirm", help="Auto-tap safe OEM/Play Protect confirmation dialogs"),
    reinstall_on_conflict: bool = typer.Option(False, "--reinstall-on-conflict/--no-reinstall-on-conflict", help="Uninstall conflicting existing package and retry"),
    bypass_low_target_sdk: bool | None = typer.Option(None, "--bypass-low-target-sdk/--no-bypass-low-target-sdk"),
    install_timeout: float = typer.Option(35.0, "--install-timeout", help="Seconds to wait for adb install"),
    serial: SerialOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Install a local APK onto the device with optional UI auto-confirmation and conflict recovery."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, json_out=json_out, timeout=timeout)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], timeout_s=opts["timeout"])
        return session.install_apk(
            apk_path,
            package_name=opts["pkg"],
            bypass_low_target_sdk=bypass_low_target_sdk,
            grant_permissions=grant,
            reinstall_on_conflict=reinstall_on_conflict,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )

    _run_with_errors(_run, as_json=opts["json"], title=f"Installed {apk_path.name}")


@app.command()
def despawn(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Uninstall a spawned CatDroid probe and clean up adb forwards and local state."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(serial=opts["serial"], pkg=opts["pkg"], alias=opts["alias"])
        return session.despawn(alias=opts["alias"], pkg=opts["pkg"])

    _run_with_errors(_run, as_json=opts["json"], title="Despawn")


@app.command()
def env(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    observe: bool = typer.Option(False, "--observe"),
    observe_pkg: str | None = typer.Option(None, "--observe-pkg"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Inspect UID/PID/SELinux context, granted permissions, and sandbox dirs from the probe."""
    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe, observe_pkg=observe_pkg
    )

    def _run() -> dict[str, Any]:
        session = CatDroidSession(
            serial=opts["serial"], pkg=opts["pkg"], alias=opts["alias"], timeout_s=opts["timeout"]
        )
        return session.env(observe=opts["observe"], observe_pkg=opts["observe_pkg"])

    _run_with_errors(_run, as_json=opts["json"], title="Sandbox Environment")


@vis_app.command("packages")
def vis_packages(
    ctx: typer.Context,
    filter_str: str = typer.Option("", "--filter", help="Substring filter on package name"),
    third_party: bool = typer.Option(False, "--third-party", help="Exclude system apps"),
    limit: int = typer.Option(200, "--limit", help="Maximum returned packages"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    observe: bool = typer.Option(False, "--observe"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Enumerate packages visible from the zero-permission sandbox."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(
            serial=opts["serial"], pkg=opts["pkg"], alias=opts["alias"], timeout_s=opts["timeout"]
        )
        return session.vis_packages(
            filter_str=filter_str, third_party_only=third_party, limit=limit, observe=opts["observe"]
        )

    _run_with_errors(_run, as_json=opts["json"], title="Visible Packages")


@vis_app.command("package")
def vis_package(
    ctx: typer.Context,
    target_pkg: str = typer.Argument(..., help="Target package name to inspect from sandbox"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    observe: bool = typer.Option(False, "--observe"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Inspect exported components and permissions of a package from the sandbox."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(
            serial=opts["serial"], pkg=opts["pkg"], alias=opts["alias"], timeout_s=opts["timeout"]
        )
        return session.vis_package(target_pkg, observe=opts["observe"], observe_pkg=opts["observe_pkg"])

    _run_with_errors(_run, as_json=opts["json"], title=f"Sandbox Package View: {target_pkg}")


@vis_app.command("resolve")
def vis_resolve(
    ctx: typer.Context,
    kind: str = typer.Option("activity", "--kind", help="activity | service | receiver | provider"),
    action: str = typer.Option("", "--action"),
    data_uri: str = typer.Option("", "--data-uri"),
    mime_type: str = typer.Option("", "--mime-type"),
    category: list[str] = typer.Option([], "--category"),
    target_pkg: str = typer.Option("", "--target-pkg"),
    component: str = typer.Option("", "--component"),
    default_only: bool = typer.Option(False, "--default-only"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    observe: bool = typer.Option(False, "--observe"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Resolve an Intent from the zero-permission sandbox."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(
            serial=opts["serial"], pkg=opts["pkg"], alias=opts["alias"], timeout_s=opts["timeout"]
        )
        return session.vis_resolve(
            kind=kind,
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            categories=list(category),
            target_pkg=target_pkg,
            component=component,
            match_default_only=default_only,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title=f"Resolve ({kind})")


@app.command()
def fs(
    ctx: typer.Context,
    paths: list[str] = typer.Argument(..., help="One or more device paths to probe from the sandbox"),
    read_bytes: int = typer.Option(0, "--read-bytes", help="Preview up to N bytes (max 65536)"),
    list_dir: bool = typer.Option(False, "--list-dir", help="List up to 100 entries for directories"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    observe: bool = typer.Option(False, "--observe"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Probe filesystem existence, mode, symlinks, access, and content preview from the sandbox."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(
            serial=opts["serial"], pkg=opts["pkg"], alias=opts["alias"], timeout_s=opts["timeout"]
        )
        return session.fs_check(
            list(paths), read_bytes=read_bytes, list_dir=list_dir, observe=opts["observe"]
        )

    _run_with_errors(_run, as_json=opts["json"], title="Sandbox Filesystem Probe")


@app.command()
def surface(
    ctx: typer.Context,
    target_pkg: str = typer.Argument(..., help="Target package name to inspect"),
    no_agent: bool = typer.Option(False, "--no-agent", help="Skip sandbox vis.package comparison"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Dual-perspective attack surface overview (ADB dumpsys metadata + sandbox visibility diff)."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(
            serial=opts["serial"], pkg=opts["pkg"], alias=opts["alias"], timeout_s=opts["timeout"]
        )
        return session.surface(target_pkg, with_agent=not no_agent)

    _run_with_errors(_run, as_json=opts["json"], title=f"Attack Surface: {target_pkg}")


@spike_app.command("hidden-api")
def spike_hidden_api(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    observe: bool = typer.Option(False, "--observe"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Run the Android ART HiddenApiBypass + ServiceManager diagnostic spike."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe)

    def _run() -> dict[str, Any]:
        session = CatDroidSession(
            serial=opts["serial"], pkg=opts["pkg"], alias=opts["alias"], timeout_s=opts["timeout"]
        )
        return session.spike_hidden_api(observe=opts["observe"])

    _run_with_errors(_run, as_json=opts["json"], title="HiddenApiBypass Spike")



# ---------------------------------------------------------------------------
# M2: Activity / Broadcast / Provider / Service / Handle / Sink / Bait
# ---------------------------------------------------------------------------


def _session_from(opts: dict[str, Any]) -> CatDroidSession:
    return CatDroidSession(
        serial=opts["serial"], pkg=opts["pkg"], alias=opts["alias"], timeout_s=opts["timeout"]
    )


def _intent_from(
    *,
    action: str,
    data_uri: str,
    mime_type: str,
    category: list[str],
    target_pkg: str,
    component: str,
    flag: list[str],
    extra: list[str],
    clip_uri: list[str],
    selector_json: str,
) -> dict[str, Any]:
    return build_intent_spec(
        action=action,
        data_uri=data_uri,
        mime_type=mime_type,
        categories=list(category),
        target_pkg=target_pkg,
        component=component,
        flags=list(flag),
        extras=list(extra),
        clip_uris=list(clip_uri),
        selector=parse_json_object(selector_json, what="--selector-json"),
    )


@activity_app.command("start")
def activity_start(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    flag: list[str] = typer.Option([], "--flag", help="Intent flag name, e.g. GRANT_READ_URI_PERMISSION"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    clip_uri: list[str] = typer.Option([], "--clip-uri", help="ClipData URI to attach (repeatable)"),
    selector_json: str = typer.Option("", "--selector-json", help="Intent selector as JSON"),
    mode: str = typer.Option("trampoline", "--mode", help="trampoline | direct"),
    for_result: bool = typer.Option(False, "--for-result", help="Await and return startActivityForResult data"),
    auto_read_uri: bool = typer.Option(False, "--auto-read-uri", help="Auto-open and hash Intent data URIs"),
    max_uri_bytes: int = typer.Option(0, "--max-uri-bytes", help="Per-URI read cap (0 = default)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Start an Activity with a typed Intent, optionally through the two-phase trampoline."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _intent_from(
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            category=category,
            target_pkg=target_pkg,
            component=component,
            flag=flag,
            extra=extra,
            clip_uri=clip_uri,
            selector_json=selector_json,
        )
        return _session_from(opts).activity_start(
            spec,
            mode=mode,
            for_result=for_result,
            auto_read_uri=auto_read_uri,
            max_uri_bytes=max_uri_bytes,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Activity Launch")


@broadcast_app.command("send")
def broadcast_send(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    flag: list[str] = typer.Option([], "--flag", help="Intent flag name (repeatable)"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    clip_uri: list[str] = typer.Option([], "--clip-uri", help="ClipData URI to attach (repeatable)"),
    selector_json: str = typer.Option("", "--selector-json", help="Intent selector as JSON"),
    ordered: bool = typer.Option(False, "--ordered", help="Send as an ordered broadcast and capture result"),
    receiver_permission: str = typer.Option("", "--receiver-permission", help="Required receiver permission"),
    timeout_ms: int = typer.Option(5000, "--timeout-ms", help="Ordered broadcast result timeout"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Send a normal or ordered broadcast from the probe."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _intent_from(
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            category=category,
            target_pkg=target_pkg,
            component=component,
            flag=flag,
            extra=extra,
            clip_uri=clip_uri,
            selector_json=selector_json,
        )
        return _session_from(opts).broadcast_send(
            spec,
            ordered=ordered,
            receiver_permission=receiver_permission,
            timeout_ms=timeout_ms,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Broadcast Send")


@broadcast_app.command("listen")
def broadcast_listen(
    ctx: typer.Context,
    action: list[str] = typer.Option(..., "--action", "-A", help="Action to listen for (repeatable)"),
    scheme: list[str] = typer.Option([], "--scheme", help="Data scheme to listen for (repeatable)"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    priority: int | None = typer.Option(None, "--priority", help="Dynamic receiver filter priority"),
    exported: bool = typer.Option(True, "--exported/--not-exported", help="Register receiver exported"),
    duration_ms: int = typer.Option(5000, "--duration-ms", help="Capture window duration"),
    max_events: int = typer.Option(20, "--max-events", help="Stop after N captured broadcasts"),
    auto_read_uri: bool = typer.Option(False, "--auto-read-uri", help="Auto-open and hash delivered data URIs"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Register a dynamic receiver in the probe and stream captured broadcasts."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).broadcast_listen(
            actions=list(action),
            schemes=list(scheme),
            categories=list(category),
            priority=priority,
            exported=exported,
            duration_ms=duration_ms,
            max_events=max_events,
            auto_read_uri=auto_read_uri,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Broadcast Listen")


def _values_from(values: list[str], values_json: str) -> dict[str, Any]:
    if values_json:
        parsed = parse_json_object(values_json, what="--values-json")
        return dict(parsed or {})
    return parse_extras(values)


@provider_app.command("query")
def provider_query(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to query"),
    projection: list[str] = typer.Option([], "--projection", help="Column projection (repeatable)"),
    selection: str = typer.Option("", "--selection", help="SQL WHERE selection"),
    selection_arg: list[str] = typer.Option([], "--selection-arg", help="Selection argument (repeatable)"),
    sort_order: str = typer.Option("", "--sort-order", help="SQL ORDER BY clause"),
    limit: int = typer.Option(50, "--limit", help="Maximum rows returned"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Query a ContentProvider from the zero-permission sandbox."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).provider_query(
            uri,
            projection=list(projection),
            selection=selection,
            selection_args=list(selection_arg),
            sort_order=sort_order,
            limit=limit,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Provider Query")


@provider_app.command("insert")
def provider_insert(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to insert into"),
    values: list[str] = typer.Option([], "--values", "-v", help="Typed column=value (repeatable)"),
    values_json: str = typer.Option("", "--values-json", help="ContentValues as a JSON object"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Insert a row through a ContentProvider."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).provider_insert(
            uri, _values_from(values, values_json), observe=opts["observe"], observe_pkg=opts["observe_pkg"]
        )

    _run_with_errors(_run, as_json=opts["json"], title="Provider Insert")


@provider_app.command("update")
def provider_update(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to update"),
    values: list[str] = typer.Option([], "--values", "-v", help="Typed column=value (repeatable)"),
    values_json: str = typer.Option("", "--values-json", help="ContentValues as a JSON object"),
    selection: str = typer.Option("", "--selection", help="SQL WHERE selection"),
    selection_arg: list[str] = typer.Option([], "--selection-arg", help="Selection argument (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Update rows through a ContentProvider."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).provider_update(
            uri,
            _values_from(values, values_json),
            selection=selection,
            selection_args=list(selection_arg),
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Provider Update")


@provider_app.command("delete")
def provider_delete(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to delete from"),
    selection: str = typer.Option("", "--selection", help="SQL WHERE selection"),
    selection_arg: list[str] = typer.Option([], "--selection-arg", help="Selection argument (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Delete rows through a ContentProvider."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).provider_delete(
            uri,
            selection=selection,
            selection_args=list(selection_arg),
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Provider Delete")


@provider_app.command("call")
def provider_call(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI (authority) to call"),
    method: str = typer.Option(..., "--method", "-m", help="Provider-defined method name"),
    arg: str = typer.Option("", "--arg", help="String argument"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed Bundle extra key=value (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Invoke ContentProvider.call() with a typed extras Bundle."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).provider_call(
            uri,
            method,
            arg=arg,
            extras=parse_extras(extra),
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Provider Call")


@provider_app.command("read")
def provider_read(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to open for reading"),
    mode: str = typer.Option("r", "--mode", help="ParcelFileDescriptor open mode"),
    max_bytes: int = typer.Option(65536, "--max-bytes", help="Maximum bytes to capture"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Open a provider file descriptor and capture bytes/hash."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).provider_read(
            uri, mode=mode, max_bytes=max_bytes, observe=opts["observe"], observe_pkg=opts["observe_pkg"]
        )

    _run_with_errors(_run, as_json=opts["json"], title="Provider Read")


@provider_app.command("write")
def provider_write(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to open for writing"),
    text: str = typer.Option(None, "--text", help="UTF-8 text payload to write"),
    data_b64: str = typer.Option(None, "--data-b64", help="Base64 payload to write"),
    mode: str = typer.Option("w", "--mode", help="ParcelFileDescriptor open mode"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Open a provider file descriptor for writing and push a payload."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).provider_write(
            uri,
            text=text,
            data_b64=data_b64,
            mode=mode,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Provider Write")


def _service_intent(
    action: str,
    data_uri: str,
    mime_type: str,
    category: list[str],
    target_pkg: str,
    component: str,
    extra: list[str],
) -> dict[str, Any]:
    return build_intent_spec(
        action=action,
        data_uri=data_uri,
        mime_type=mime_type,
        categories=list(category),
        target_pkg=target_pkg,
        component=component,
        extras=list(extra),
    )


@service_app.command("start")
def service_start(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Start a Service from the probe."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _service_intent(action, data_uri, mime_type, category, target_pkg, component, extra)
        return _session_from(opts).service_start(
            spec, observe=opts["observe"], observe_pkg=opts["observe_pkg"]
        )

    _run_with_errors(_run, as_json=opts["json"], title="Service Start")


@service_app.command("stop")
def service_stop(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Stop a Service from the probe."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _service_intent(action, data_uri, mime_type, category, target_pkg, component, extra)
        return _session_from(opts).service_stop(
            spec, observe=opts["observe"], observe_pkg=opts["observe_pkg"]
        )

    _run_with_errors(_run, as_json=opts["json"], title="Service Stop")


@service_app.command("bind")
def service_bind(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    flag: list[str] = typer.Option([], "--flag", help="bindService flag name (repeatable)"),
    timeout_ms: int = typer.Option(5000, "--timeout-ms", help="Connection timeout"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Bind a Service and retain its IBinder as a typed handle."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _service_intent(action, data_uri, mime_type, category, target_pkg, component, extra)
        return _session_from(opts).service_bind(
            spec,
            flags=list(flag) or None,
            timeout_ms=timeout_ms,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Service Bind")


@service_app.command("msg")
def service_msg(
    ctx: typer.Context,
    handle_id: str = typer.Option("", "--handle-id", "-H", help="Existing sc_ handle from service bind"),
    action: str = typer.Option("", "--action", "-A", help="Intent action for one-shot bind"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    what: int = typer.Option(0, "--what", help="Message.what"),
    arg1: int = typer.Option(0, "--arg1", help="Message.arg1"),
    arg2: int = typer.Option(0, "--arg2", help="Message.arg2"),
    data: list[str] = typer.Option([], "--data", "-e", help="Typed Bundle data key=value (repeatable)"),
    expect_reply: bool = typer.Option(False, "--expect-reply", help="Await a reply Message from replyTo"),
    timeout_ms: int = typer.Option(5000, "--timeout-ms", help="Bind/reply timeout"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Send a Messenger Message to a bound remote Service and optionally capture its reply."""
    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = (
            build_intent_spec(action=action, target_pkg=target_pkg, component=component)
            if (action or target_pkg or component)
            else None
        )
        return _session_from(opts).service_msg(
            handle_id=handle_id,
            intent_spec=spec,
            what=what,
            arg1=arg1,
            arg2=arg2,
            data=parse_extras(data),
            expect_reply=expect_reply,
            timeout_ms=timeout_ms,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Service Message")


@handle_app.command("list")
def handle_list(
    ctx: typer.Context,
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """List live binder and service-connection handles held by the probe."""
    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(lambda: _session_from(opts).handle_list(), as_json=opts["json"], title="Live Handles")


@handle_app.command("release")
def handle_release(
    ctx: typer.Context,
    handle_id: str = typer.Argument("", help="Handle id (b_### or sc_###) to release"),
    all_handles: bool = typer.Option(False, "--all", "--all-handles", help="Release every live handle in the probe"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Release one live handle, or every handle with --all."""
    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        if all_handles:
            return _session_from(opts).handle_release(handle_id=handle_id, release_all=True)
        if not handle_id:
            raise ValueError("Provide a handle id or pass --all")
        return _session_from(opts).handle_release(handle_id)

    _run_with_errors(_run, as_json=opts["json"], title="Handle Release")


@sink_app.command("events")
def sink_events(
    ctx: typer.Context,
    limit: int = typer.Option(50, "--limit", help="Maximum events returned"),
    since_seq: int = typer.Option(0, "--since-seq", help="Only return events after this sequence number"),
    component: str = typer.Option("", "--component", help="Filter: provider | service | receiver | activity"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Read the probe's interception sink event log."""
    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(
        lambda: _session_from(opts).sink_events(limit=limit, since_seq=since_seq, component=component),
        as_json=opts["json"],
        title="Sink Events",
    )


@sink_app.command("clear")
def sink_clear(
    ctx: typer.Context,
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Clear the probe's interception sink event log."""
    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(lambda: _session_from(opts).sink_clear(), as_json=opts["json"], title="Sink Clear")


@bait_app.command("provider")
def bait_provider(
    ctx: typer.Context,
    path: str = typer.Option("*", "--path", help="Route path prefix, or * for all"),
    column: list[str] = typer.Option([], "--column", help="MatrixCursor column (repeatable)"),
    rows_json: str = typer.Option("", "--rows-json", help="Rows as a JSON array of objects"),
    display_name: str = typer.Option(None, "--display-name", help="OpenableColumns.DISPLAY_NAME"),
    size: int = typer.Option(None, "--size", help="OpenableColumns.SIZE"),
    text: str = typer.Option(None, "--text", help="Text payload served by openFile"),
    payload_b64: str = typer.Option(None, "--payload-b64", help="Base64 payload served by openFile"),
    mime_type: str = typer.Option(None, "--mime-type", help="getType() result"),
    delay_ms: int = typer.Option(None, "--delay-ms", help="Artificial openFile delay"),
    call_reply_json: str = typer.Option("", "--call-reply-json", help="Bundle returned by call() as JSON"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Configure the bait provider's route, rows, file payload, and call() reply."""
    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        rows = parse_json_array(rows_json, what="--rows-json")
        if rows is not None and not all(isinstance(row, dict) for row in rows):
            raise ValueError("--rows-json must contain JSON objects")
        return _session_from(opts).bait_set_provider(
            path=path,
            columns=list(column),
            rows=rows,
            display_name=display_name,
            size=size,
            text=text,
            payload_b64=payload_b64,
            mime_type=mime_type,
            delay_ms=delay_ms,
            call_reply=parse_json_object(call_reply_json, what="--call-reply-json"),
        )

    _run_with_errors(_run, as_json=opts["json"], title="Bait Provider")


@bait_app.command("activity")
def bait_activity(
    ctx: typer.Context,
    result_code: int = typer.Option(0, "--result-code", help="setResult result code"),
    auto_read_uri: bool = typer.Option(True, "--auto-read-uri/--no-auto-read-uri", help="Auto-open result data URIs"),
    action: str = typer.Option("", "--action", "-A", help="Result Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Result Intent data URI"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Result Intent typed extra (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Configure the result Intent that the bait activity returns to its caller."""
    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        spec = (
            build_intent_spec(action=action, data_uri=data_uri, extras=list(extra))
            if (action or data_uri or extra)
            else None
        )
        return _session_from(opts).bait_set_activity(
            result_code=result_code, auto_read_uri=auto_read_uri, intent_spec=spec
        )

    _run_with_errors(_run, as_json=opts["json"], title="Bait Activity")


@bait_app.command("show")
def bait_show(
    ctx: typer.Context,
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Show the current bait provider and bait activity configuration."""
    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(lambda: _session_from(opts).bait_get(), as_json=opts["json"], title="Bait Configuration")


@bait_app.command("clear")
def bait_clear(
    ctx: typer.Context,
    target: str = typer.Option("all", "--target", help="all | provider | activity"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Clear bait provider routes, bait activity reply, or both."""
    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _run_with_errors(
        lambda: _session_from(opts).bait_clear(target=target), as_json=opts["json"], title="Bait Clear"
    )


@app.command("mcp")
def mcp() -> None:
    """Run the thin CatDroid stdio MCP server (stdout is reserved for JSON-RPC)."""
    from catdroid.mcp.server import run_stdio_server

    run_stdio_server()


if __name__ == "__main__":
    app()
