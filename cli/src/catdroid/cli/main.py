"""CLI entrypoint for CatDroid (supports both human Rich output and AI-friendly --json).

Command groups live in ``cmd_recon`` (vis/spike/env/fs/surface), ``cmd_activity``, ``cmd_broadcast``,
``cmd_provider``, ``cmd_service`` (service/handle), ``cmd_sink_bait`` (sink/bait), ``cmd_m3``
(binder/socket/dex), ``cmd_perm`` (perm), and ``cmd_ui`` (ui). Shared option aliases and error
handling live in ``_common``; this module re-exports them so
``monkeypatch.setattr("catdroid.cli.main.<name>", ...)`` keeps working.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.table import Table

from catdroid.adb import AdbError, list_devices
from catdroid.cli._common import (
    AliasOpt,
    JsonOpt,
    PkgOpt,
    SerialOpt,
    TimeoutOpt,
    UserOpt,
    _ctx_opts,
    _emit_json,
    _handle_result,
    _run_with_errors,
    _session_from,
    console,
    err_console,
)
from catdroid.cli.cmd_activity import activity_app
from catdroid.cli.cmd_broadcast import broadcast_app
from catdroid.cli.cmd_campaign import register_campaign_commands
from catdroid.cli.cmd_demo import demo_app
from catdroid.cli.cmd_m3 import binder_app, dex_app, socket_app
from catdroid.cli.cmd_perm import perm_app
from catdroid.cli.cmd_provider import provider_app
from catdroid.cli.cmd_recon import register_recon_commands, spike_app, vis_app
from catdroid.cli.cmd_service import handle_app, service_app
from catdroid.cli.cmd_sink_bait import bait_app, sink_app
from catdroid.cli.cmd_ui import ui_app
from catdroid.protocol import format_tool_error
from catdroid.sdk import CatDroidSession
from catdroid.sdk import CatDroidSession as _SDKCatDroidSession
from catdroid.spawn import (
    ManifestSpec,
    build_probe_apk_file,
    derive_package_for_alias,
    parse_custom_permission_spec,
    parse_intent_filter_spec,
    parse_meta_data_spec,
    resolve_permissions,
)
from catdroid.spawn.apk_builder import load_agent_dex
from catdroid.toolchain import inspect_toolchain

__all__ = [
    "AliasOpt",
    "CatDroidSession",
    "JsonOpt",
    "PkgOpt",
    "SerialOpt",
    "TimeoutOpt",
    "UserOpt",
    "_ctx_opts",
    "_emit_json",
    "_handle_result",
    "_run_with_errors",
    "_session_from",
    "app",
    "console",
    "err_console",
]

app = typer.Typer(
    name="catdroid",
    help="Modern, CLI & AI-agent-native zero-permission dynamic Android security probe.",
    no_args_is_help=True,
)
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
app.add_typer(demo_app, name="demo")
register_recon_commands(app)
register_campaign_commands(app)


@app.callback()
def main_callback(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial", help="ADB device serial (or CATDROID_SERIAL)"),
    pkg: str | None = typer.Option(None, "-p", "--pkg", help="Target CatDroid probe package name"),
    alias: str | None = typer.Option(None, "-a", "--alias", help="Target spawned probe alias"),
    user: int | None = typer.Option(None, "--user", help="Android user id (e.g. work profile) to target"),
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
    observe: bool = typer.Option(False, "--observe", help="Capture host-side logcat/AVC/activity window"),
    observe_pkg: str | None = typer.Option(None, "--observe-pkg", help="Target package PID to monitor for crashes"),
    observe_delay_ms: int = typer.Option(0, "--observe-delay-ms", min=0, max=30000, help="Wait this many ms after the probe before collecting --observe output"),
    observe_filter: list[str] = typer.Option([], "--observe-filter", help="Additional case-insensitive substring filter for --observe logcat lines (repeatable)"),
    timeout: float = typer.Option(10.0, "--timeout", help="Request timeout in seconds"),
) -> None:
    ctx.obj = {
        "serial": serial,
        "pkg": pkg,
        "alias": alias,
        "user": user,
        "json": json_out,
        "observe": observe,
        "observe_pkg": observe_pkg,
        "observe_delay_ms": observe_delay_ms,
        "observe_filter": list(observe_filter),
        "timeout": timeout,
    }


@app.command()
def doctor(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial", help="Filter device probe to a single ADB serial"),
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
    all_devices: bool = typer.Option(False, "--all", help="Probe all connected devices, ignoring CATDROID_SERIAL"),
) -> None:
    """Check host SDK toolchain, bundled agent DEX, and connected devices."""
    opts = _ctx_opts(ctx, serial=serial, json_out=json_out)
    explicit_serial = opts["serial"]
    if all_devices and explicit_serial:
        err_payload = format_tool_error(ValueError("Cannot combine --all with -s/--serial"))
        if opts["json"]:
            _emit_json(err_payload)
        else:
            err_console.print(f"[red]{err_payload['error']['code']}[/red]: {err_payload['error']['message']}")
        raise typer.Exit(code=1)

    tc = inspect_toolchain()
    dex_size = len(load_agent_dex())
    list_kwargs: dict[str, Any] = {}
    if explicit_serial:
        list_kwargs["serial"] = explicit_serial
    elif all_devices:
        list_kwargs["all_devices"] = True
    try:
        devs = [d.to_dict() for d in list_devices(tc.adb, **list_kwargs)] if tc.adb else []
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
    serial: str | None = typer.Option(None, "-s", "--serial", help="Filter output to a single ADB device serial"),
    json_out: bool = typer.Option(False, "--json", help="Emit structured JSON output"),
    users: bool = typer.Option(False, "--users", help="Also list Android users / work profiles per device"),
    all_devices: bool = typer.Option(False, "--all", help="Probe all connected devices, ignoring CATDROID_SERIAL"),
) -> None:
    """List online Android devices and installed CatDroid probe instances."""
    opts = _ctx_opts(ctx, json_out=json_out)
    explicit_serial = serial if serial is not None else (ctx.obj or {}).get("serial")

    def _run() -> dict[str, Any]:
        if all_devices and explicit_serial:
            raise ValueError("Cannot combine --all with -s/--serial")
        env_serial = (os.environ.get("CATDROID_SERIAL") or "").strip() or None
        target_serial = explicit_serial if explicit_serial else (None if all_devices else env_serial)
        list_kwargs: dict[str, Any] = {"include_users": users}
        if all_devices:
            list_kwargs["all_devices"] = True
        if target_serial:
            list_kwargs["serial"] = target_serial
        devs = [d.to_dict() for d in list_devices(**list_kwargs)]
        if target_serial:
            devs = [d for d in devs if d.get("serial") == target_serial]
        return {
            "ok": True,
            "outcome": "allowed",
            "count": len(devs),
            "data": {
                "devices": devs,
                "serial_filter": target_serial,
                "scope": "single" if target_serial else "all",
            },
        }

    _run_with_errors(_run, as_json=opts["json"], title="Connected Devices")


@app.command("reconcile")
def reconcile(
    ctx: typer.Context,
    persist: bool = typer.Option(
        True, "--persist/--no-persist", help="Persist reconciled probe state to state.json"
    ),
    serial: SerialOpt = None,
    user: UserOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Sync local probe state with live installed probes and clear recovered auth cooldowns."""
    opts = _ctx_opts(ctx, serial=serial, json_out=json_out, timeout=timeout, user=user)

    def _run() -> dict[str, Any]:
        session_kwargs: dict[str, Any] = {"serial": opts["serial"], "timeout_s": opts["timeout"]}
        if opts.get("user") is not None:
            session_kwargs["user_id"] = opts["user"]
        session = CatDroidSession(**session_kwargs)
        return session.reconcile_probes(persist=persist)

    _run_with_errors(_run, as_json=opts["json"], title="Reconcile Probes")


@app.command()
def spawn(
    ctx: typer.Context,
    serial: str | None = typer.Option(
        None, "-s", "--serial", help="ADB device serial (or CATDROID_SERIAL)", rich_help_panel="Identity & SDK"
    ),
    alias: str = typer.Option(
        "default",
        "-a",
        "--alias",
        help="Persona alias; derives dev.catdroid.agent.<alias> unless --pkg is given",
        rich_help_panel="Identity & SDK",
    ),
    pkg: str | None = typer.Option(
        None,
        "--pkg",
        help="Custom Android package name (overrides alias-derived package)",
        rich_help_panel="Identity & SDK",
    ),
    user: int | None = typer.Option(
        None,
        "--user",
        help="Android user id (e.g. work profile) to install into",
        rich_help_panel="Identity & SDK",
    ),
    min_sdk: int = typer.Option(
        29, "--min-sdk", help="Manifest minSdkVersion", rich_help_panel="Identity & SDK"
    ),
    target_sdk: int = typer.Option(
        29,
        "--target-sdk",
        help="Target SDK (default 29 for full visibility without <queries>; pass 35/37 for high-SDK limits)",
        rich_help_panel="Identity & SDK",
    ),
    version_code: int = typer.Option(
        1, "--version-code", help="Manifest versionCode", rich_help_panel="Identity & SDK"
    ),
    version_name: str = typer.Option(
        "0.1.0", "--version-name", help="Manifest versionName", rich_help_panel="Identity & SDK"
    ),
    label: str = typer.Option(
        "CatDroid", "--label", help="Application display label", rich_help_panel="Identity & SDK"
    ),
    debuggable: bool = typer.Option(
        False, "--debuggable", help="Mark android:debuggable=true", rich_help_panel="Identity & SDK"
    ),
    shared_user_id: str | None = typer.Option(
        None, "--shared-user-id", help="Manifest android:sharedUserId", rich_help_panel="Identity & SDK"
    ),
    process_name: str | None = typer.Option(
        None,
        "--process",
        "--process-name",
        help="Custom <application android:process> (e.g. com.example.target or :worker)",
        rich_help_panel="Identity & SDK",
    ),
    perm: list[str] = typer.Option(
        [],
        "--perm",
        help="Add <uses-permission> (shorthand like CAMERA supported; repeatable)",
        rich_help_panel="Permissions",
    ),
    perm_preset: list[str] = typer.Option(
        [],
        "--perm-preset",
        help="Preset(s): universal, normal-all, permbox, network, contacts, etc. (repeatable)",
        rich_help_panel="Permissions",
    ),
    custom_perm: list[str] = typer.Option(
        [],
        "--custom-perm",
        help="Add <permission name[:level]> (repeatable)",
        rich_help_panel="Permissions",
    ),
    device_normal_perms: bool = typer.Option(
        False,
        "--device-normal-perms",
        help="Scan device generically and declare all protectionLevel=normal permissions",
        rich_help_panel="Permissions",
    ),
    grant: bool = typer.Option(
        False,
        "--grant/--no-grant",
        help="Auto-grant declared runtime and AppOps permissions after install",
        rich_help_panel="Permissions",
    ),
    queries_pkg: list[str] = typer.Option(
        [],
        "--queries-pkg",
        help="Add <queries><package> visibility (never grants permissions; repeatable)",
        rich_help_panel="Visibility & Manifest",
    ),
    queries_action: list[str] = typer.Option(
        [],
        "--queries-action",
        help="Add <queries><intent><action> visibility (never grants permissions)",
        rich_help_panel="Visibility & Manifest",
    ),
    queries_authority: list[str] = typer.Option(
        [],
        "--queries-authority",
        help="Add <queries><provider> visibility (never grants permissions)",
        rich_help_panel="Visibility & Manifest",
    ),
    meta: list[str] = typer.Option(
        [], "--meta", help="Add <meta-data name=value> (repeatable)", rich_help_panel="Visibility & Manifest"
    ),
    activity_filter: list[str] = typer.Option(
        [], "--activity-filter", help="Inject <intent-filter> into ProbeActivity", rich_help_panel="Visibility & Manifest"
    ),
    receiver_filter: list[str] = typer.Option(
        [], "--receiver-filter", help="Inject <intent-filter> into ProbeReceiver", rich_help_panel="Visibility & Manifest"
    ),
    service_filter: list[str] = typer.Option(
        [], "--service-filter", help="Inject <intent-filter> into ProbeService", rich_help_panel="Visibility & Manifest"
    ),
    authority: str | None = typer.Option(
        None, "--authority", help="Override ProbeProvider authority", rich_help_panel="Visibility & Manifest"
    ),
    probe_task_affinity: str | None = typer.Option(
        None,
        "--probe-task-affinity",
        help="Override ProbeActivity taskAffinity (\"\" for none)",
        rich_help_panel="Visibility & Manifest",
    ),
    probe_launch_mode: str | None = typer.Option(
        None,
        "--probe-launch-mode",
        help="ProbeActivity launchMode: standard | singleTop | singleTask | singleInstance",
        rich_help_panel="Visibility & Manifest",
    ),
    sink_read_perm: str | None = typer.Option(
        None, "--sink-read-perm", help="ProbeProvider android:readPermission", rich_help_panel="Visibility & Manifest"
    ),
    sink_write_perm: str | None = typer.Option(
        None, "--sink-write-perm", help="ProbeProvider android:writePermission", rich_help_panel="Visibility & Manifest"
    ),
    reconcile_only: bool = typer.Option(
        False,
        "--reconcile",
        help="Sync state.json with live installed probes and clear recovered cooldown (no install)",
        rich_help_panel="Install & Output",
    ),
    auto_confirm: bool = typer.Option(
        True,
        "--auto-confirm/--no-auto-confirm",
        help="Auto-tap safe installer confirmation dialogs during install",
        rich_help_panel="Install & Output",
    ),
    reinstall_on_conflict: bool = typer.Option(
        True,
        "--reinstall-on-conflict/--no-reinstall-on-conflict",
        help="Uninstall conflicting package and retry on signature/downgrade mismatch",
        rich_help_panel="Install & Output",
    ),
    fresh_key: bool = typer.Option(
        False, "--fresh-key", help="Sign with an ephemeral fresh RSA keypair", rich_help_panel="Install & Output"
    ),
    force_reinstall: bool = typer.Option(
        False,
        "--force-reinstall",
        help="Bypass Reuse-First matching and force rebuild + adb install",
        rich_help_panel="Install & Output",
    ),
    mutable_slot: bool = typer.Option(
        False,
        "--mutable-slot",
        help="Mark this spawned probe as a reusable mutable slot for future in-place adb install -r morphs",
        rich_help_panel="Install & Output",
    ),
    reuse_slot: str = typer.Option(
        "auto",
        "--reuse-slot",
        help="In-place mutable slot reuse policy when --pkg is not pinned: auto | never | <slot-alias-or-pkg>",
        rich_help_panel="Install & Output",
    ),
    build_only: bool = typer.Option(
        False,
        "--build-only",
        help="Build and sign the probe APK to disk without running adb install",
        rich_help_panel="Install & Output",
    ),
    out: Path | None = typer.Option(
        None, "--out", help="Output APK file path when using --build-only", rich_help_panel="Install & Output"
    ),
    install_timeout: float = typer.Option(
        35.0,
        "--install-timeout",
        help="Seconds to wait for adb install",
        rich_help_panel="Install & Output",
    ),
    unlock_pin_file: str | None = typer.Option(
        None,
        "--unlock-pin-file",
        help="Read lockscreen PIN from file ('-' = stdin) to unlock before install (never logged)",
        rich_help_panel="Install & Output",
    ),
    bypass_low_target_sdk: bool | None = typer.Option(
        None,
        "--bypass-low-target-sdk/--no-bypass-low-target-sdk",
        help="Force or disable --bypass-low-target-sdk-block on adb install",
        rich_help_panel="Install & Output",
    ),
    json_out: bool = typer.Option(
        False, "--json", help="Emit structured JSON output", rich_help_panel="Install & Output"
    ),
) -> None:
    """Synthesize a custom-manifest CatDroid probe APK in pure Python, sign v2, install, and verify ping."""
    from catdroid.spawn import (
        filter_scanned_dangerous_permissions,
        filter_scanned_normal_permissions,
        split_dynamic_presets,
    )

    opts = _ctx_opts(ctx, serial=serial, json_out=json_out, user=user)
    resolved_pkg = pkg if pkg else derive_package_for_alias(alias)

    def _run() -> dict[str, Any]:
        static_presets, dynamic_presets = split_dynamic_presets(perm_preset)
        want_universal = "universal" in dynamic_presets
        want_device_normal = bool(
            device_normal_perms or "normal-all" in dynamic_presets or want_universal
        )
        can_build_offline = (
            build_only
            and not reconcile_only
            and not want_device_normal
            and not want_universal
            and CatDroidSession is _SDKCatDroidSession
        )
        session: Any = None
        if not can_build_offline:
            session_kwargs: dict[str, Any] = {
                "serial": opts["serial"], "pkg": resolved_pkg, "timeout_s": opts["timeout"]
            }
            if opts.get("user") is not None:
                session_kwargs["user_id"] = opts["user"]
            session = CatDroidSession(**session_kwargs)
        if reconcile_only:
            return session.reconcile_probes()
        extra_perms = list(perm)
        if want_device_normal:
            extra_perms = [
                *filter_scanned_normal_permissions(session.adb.list_normal_permissions()),
                *extra_perms,
            ]
        if want_universal:
            extra_perms = [
                *filter_scanned_dangerous_permissions(session.adb.list_dangerous_permissions()),
                *extra_perms,
            ]
            static_presets = ["special", *static_presets]
        resolved_perms = resolve_permissions(extra_perms, static_presets)
        spec = ManifestSpec(
            package_name=resolved_pkg,
            version_code=version_code,
            version_name=version_name,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            label=label,
            debuggable=debuggable,
            shared_user_id=shared_user_id,
            process_name=process_name,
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
            probe_activity_task_affinity=probe_task_affinity,
            probe_activity_launch_mode=probe_launch_mode,
            sink_read_permission=sink_read_perm,
            sink_write_permission=sink_write_perm,
        )
        if can_build_offline:
            return build_probe_apk_file(
                spec,
                alias=alias,
                serial=opts["serial"],
                fresh_key=fresh_key,
                output_path=out,
            )
        spawn_kwargs: dict[str, Any] = {
            "alias": alias,
            "fresh_key": fresh_key,
            "bypass_low_target_sdk": bypass_low_target_sdk,
            "grant_permissions": grant,
            "auto_confirm": auto_confirm,
            "reinstall_on_conflict": reinstall_on_conflict,
            "install_timeout": install_timeout,
        }
        if unlock_pin_file is not None:
            spawn_kwargs["unlock_pin_file"] = unlock_pin_file
        if force_reinstall:
            spawn_kwargs["force_reinstall"] = True
        if mutable_slot:
            spawn_kwargs["mutable_slot"] = True
        if reuse_slot != "auto":
            spawn_kwargs["reuse_slot"] = reuse_slot
        if pkg is not None:
            spawn_kwargs["package_pinned"] = True
        if build_only:
            spawn_kwargs["build_only"] = True
        if out is not None:
            spawn_kwargs["output_path"] = out
        return session.spawn(spec, **spawn_kwargs)

    _run_with_errors(_run, as_json=opts["json"], title=f"Spawned {resolved_pkg} (alias={alias})")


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
    unlock_pin_file: str | None = typer.Option(
        None,
        "--unlock-pin-file",
        help="Read the lockscreen PIN from this file ('-' = stdin) to unlock the device before install (never logged)",
    ),
    serial: SerialOpt = None,
    timeout: TimeoutOpt = None,
    user: UserOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Install a local APK onto the device with optional UI auto-confirmation and conflict recovery."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, json_out=json_out, timeout=timeout, user=user)

    def _run() -> dict[str, Any]:
        session_kwargs: dict[str, Any] = {"serial": opts["serial"], "timeout_s": opts["timeout"]}
        if opts.get("user") is not None:
            session_kwargs["user_id"] = opts["user"]
        session = CatDroidSession(**session_kwargs)
        install_kwargs: dict[str, Any] = {
            "package_name": opts["pkg"],
            "bypass_low_target_sdk": bypass_low_target_sdk,
            "grant_permissions": grant,
            "reinstall_on_conflict": reinstall_on_conflict,
            "auto_confirm": auto_confirm,
            "install_timeout": install_timeout,
        }
        if unlock_pin_file is not None:
            install_kwargs["unlock_pin_file"] = unlock_pin_file
        return session.install_apk(apk_path, **install_kwargs)

    _run_with_errors(_run, as_json=opts["json"], title=f"Installed {apk_path.name}")


@app.command("uninstall")
def uninstall_apk_cmd(
    ctx: typer.Context,
    pkg: str = typer.Argument(..., help="Package name to uninstall from the device"),
    serial: SerialOpt = None,
    timeout: TimeoutOpt = None,
    user: UserOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Uninstall an arbitrary package from the device."""
    opts = _ctx_opts(ctx, serial=serial, json_out=json_out, timeout=timeout, user=user)

    def _run() -> dict[str, Any]:
        session_kwargs: dict[str, Any] = {"serial": opts["serial"], "timeout_s": opts["timeout"]}
        if opts.get("user") is not None:
            session_kwargs["user_id"] = opts["user"]
        session = CatDroidSession(**session_kwargs)
        return session.uninstall_apk(pkg)

    _run_with_errors(_run, as_json=opts["json"], title=f"Uninstall {pkg}")


@app.command()
def despawn(
    ctx: typer.Context,
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    user: int | None = typer.Option(None, "--user", help="Android user id (e.g. work profile) to uninstall from"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Uninstall a spawned CatDroid probe and clean up adb forwards and local state."""
    opts = _ctx_opts(ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, user=user)

    def _run() -> dict[str, Any]:
        return _session_from(opts).despawn(alias=opts["alias"], pkg=opts["pkg"])

    _run_with_errors(_run, as_json=opts["json"], title="Despawn")


@app.command("unlock")
def unlock_cmd(
    ctx: typer.Context,
    unlock_pin_file: str | None = typer.Option(
        None,
        "--unlock-pin-file",
        help="Read the lockscreen PIN from this file ('-' = stdin) to unlock the screen (never logged)",
    ),
    state_only: bool = typer.Option(
        False,
        "--state-only",
        help="Only inspect wakefulness, keyguard, and deviceLocked state without unlocking",
    ),
    serial: SerialOpt = None,
    timeout: TimeoutOpt = None,
    user: UserOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Inspect device lock state or wake & unlock the lockscreen using a PIN file/stdin."""
    opts = _ctx_opts(ctx, serial=serial, json_out=json_out, timeout=timeout, user=user)

    def _run() -> dict[str, Any]:
        session_kwargs: dict[str, Any] = {"serial": opts["serial"], "timeout_s": opts["timeout"]}
        if opts.get("user") is not None:
            session_kwargs["user_id"] = opts["user"]
        session = CatDroidSession(**session_kwargs)
        if state_only:
            return session.lock_state()
        pin_file = unlock_pin_file
        if not pin_file and hasattr(getattr(session, "adb", None), "resolve_unlock_pin_file"):
            pin_file = session.adb.resolve_unlock_pin_file()
        if not pin_file:
            raise ValueError("Pass --unlock-pin-file <path> (or '-') or --state-only")
        return session.unlock_device(pin_file=pin_file)

    _run_with_errors(_run, as_json=opts["json"], title="Device Unlock")


@app.command("mcp")
def mcp() -> None:
    """Run the thin CatDroid stdio MCP server (stdout is reserved for JSON-RPC)."""
    from catdroid.mcp.server import run_stdio_server

    run_stdio_server()


if __name__ == "__main__":
    app()
