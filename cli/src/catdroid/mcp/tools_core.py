"""MCP tools: devices/doctor, device package/lock management, probe spawn/despawn, permissions, recon."""

from __future__ import annotations

import os
from typing import Any

from catdroid.mcp._core import _DEFAULT_PKG, _guard, mcp_server

# ---------------------------------------------------------------------------
# 1. Devices / doctor
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_devices",
    description=(
        "List online Android devices with model/Android/SDK details and installed CatDroid "
        "probe instances. Device scoping: the explicit serial wins; otherwise the device chosen "
        "by CATDROID_SERIAL is probed (every device when that variable is unset); pass "
        "all_devices=true to probe every connected device while ignoring CATDROID_SERIAL. "
        "Non-target devices are never probed. include_doctor=true also returns the host "
        "toolchain (adb, javac, d8, android.jar) and bundled agent DEX status."
    ),
)
@_guard
def catdroid_devices(
    include_doctor: bool = False, serial: str | None = None, all_devices: bool = False
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    if all_devices and serial:
        raise ValueError("Cannot combine all_devices=True with serial")
    env_serial = (os.environ.get("CATDROID_SERIAL") or "").strip() or None
    effective_serial = serial if serial else (None if all_devices else env_serial)
    if serial is None and not all_devices:
        # Zero-argument call keeps legacy monkeypatched stubs working; the real list_devices()
        # still honors CATDROID_SERIAL on its own.
        records = _srv_mod.list_devices()
    else:
        records = _srv_mod.list_devices(serial=serial, all_devices=all_devices)
    if effective_serial:
        records = [record for record in records if getattr(record, "serial", None) == effective_serial]
    devices = [record.to_dict() for record in records]
    payload: dict[str, Any] = {
        "ok": True,
        "outcome": "allowed",
        "count": len(devices),
        "devices": devices,
        "serial_filter": effective_serial,
        "scope": "single" if effective_serial else "all",
    }
    if include_doctor:
        toolchain = _srv_mod.inspect_toolchain()
        payload["toolchain"] = toolchain.to_dict()
        payload["agent_dex_bytes"] = len(_srv_mod.load_agent_dex())
        payload["ok"] = toolchain.adb is not None and payload["agent_dex_bytes"] > 0
        payload["outcome"] = "allowed" if payload["ok"] else "error"
    return payload


# ---------------------------------------------------------------------------
# 2. Device APK & lockscreen management
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_device",
    description=(
        "Manage APKs and screen lock state on the target device. "
        "action='install_apk' installs an existing local APK file at apk_path (with optional "
        "unlock_pin_file and UI auto-confirmation); action='uninstall_apk' uninstalls pkg; "
        "action='lock_state' reports wakefulness, keyguard, and TrustManager deviceLocked state; "
        "action='unlock' wakes the screen and unlocks the keyguard using unlock_pin_file (file or '-' for stdin)."
    ),
)
@_guard
def catdroid_device(
    action: str,
    serial: str | None = None,
    user_id: int | None = None,
    apk_path: str | None = None,
    pkg: str | None = None,
    bypass_low_target_sdk: bool | None = None,
    grant_permissions: bool = False,
    reinstall_on_conflict: bool = False,
    auto_confirm: bool = True,
    install_timeout: float = 35.0,
    unlock_pin_file: str | None = None,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (action or "").strip().lower()
    session_kwargs: dict[str, Any] = {"serial": serial, "timeout_s": timeout_s}
    if user_id is not None:
        session_kwargs["user_id"] = user_id

    if op == "install_apk":
        if not apk_path:
            raise ValueError("apk_path is required when action='install_apk'")
        explicit_pkg = pkg if pkg and pkg != _DEFAULT_PKG else None
        session = _srv_mod.CatDroidSession(**session_kwargs)
        install_kwargs: dict[str, Any] = {
            "package_name": explicit_pkg,
            "bypass_low_target_sdk": bypass_low_target_sdk,
            "grant_permissions": grant_permissions,
            "reinstall_on_conflict": reinstall_on_conflict,
            "auto_confirm": auto_confirm,
            "install_timeout": install_timeout,
        }
        if unlock_pin_file is not None:
            install_kwargs["unlock_pin_file"] = unlock_pin_file
        return session.install_apk(apk_path, **install_kwargs)

    if op == "uninstall_apk":
        target_pkg = (pkg or "").strip()
        if not target_pkg:
            raise ValueError("pkg is required when action='uninstall_apk'")
        session = _srv_mod.CatDroidSession(**session_kwargs)
        return session.uninstall_apk(target_pkg)

    if op == "lock_state":
        session = _srv_mod.CatDroidSession(**session_kwargs)
        return session.lock_state()

    if op == "unlock":
        if not unlock_pin_file:
            raise ValueError("unlock_pin_file is required when action='unlock'")
        session = _srv_mod.CatDroidSession(**session_kwargs)
        return session.unlock_device(pin_file=unlock_pin_file)

    raise ValueError(
        "catdroid_device action must be 'install_apk', 'uninstall_apk', 'unlock', or 'lock_state'"
    )


# ---------------------------------------------------------------------------
# 2b. Spawn / despawn morphed CatDroid probe APKs
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_spawn",
    description=(
        "Manage CatDroid probes with Reuse-First matching and device-level auth cooldown. "
        "action='spawn' defaults to target_sdk=29 (full package visibility on Android 10-17 without "
        "<queries>; pass target_sdk=35/37 explicitly when testing high-SDK limits). Before building "
        "or calling adb install, spawn reconciles live installed probes and reuses any compatible "
        "probe (returning reused=true, reused_reason) unless force_reinstall=true or fresh_key=true. "
        "Pre-built reusable options: perm_presets=['permbox'] (common AOSP normal/dangerous/special "
        "perms) or perm_presets=['normal-all'] / include_device_normal_perms=true (generic scan of "
        "protectionLevel=normal permissions on this device). build_only=true writes the signed APK "
        "to output_path without calling adb install. If ERR_INSTALL_REQUIRES_AUTH trips the device "
        "cooldown (CATDROID_INSTALL_AUTH_COOLDOWN_S, default 600s), new installs fail fast with "
        "ERR_INSTALL_AUTH_COOLDOWN listing available probes. action='reconcile' syncs state.json "
        "with live installed probes and clears cooldown after manual install. action='despawn' "
        "removes the alias (skipping uninstall if shared by another alias). "
        "unlock_pin_file unlocks a PIN-locked screen before install; the PIN is never logged."
    ),
)
@_guard
def catdroid_spawn(
    action: str = "spawn",
    serial: str | None = None,
    alias: str = "default",
    pkg: str | None = None,
    unlock_pin_file: str | None = None,
    target_sdk: int = 29,
    min_sdk: int = 29,
    permissions: list[str] | None = None,
    perm_presets: list[str] | None = None,
    custom_permissions: list[str] | None = None,
    queries_packages: list[str] | None = None,
    queries_actions: list[str] | None = None,
    queries_authorities: list[str] | None = None,
    meta_data: list[str] | None = None,
    activity_filters: list[str] | None = None,
    receiver_filters: list[str] | None = None,
    service_filters: list[str] | None = None,
    authority: str | None = None,
    probe_task_affinity: str | None = None,
    probe_launch_mode: str | None = None,
    sink_read_permission: str | None = None,
    sink_write_permission: str | None = None,
    debuggable: bool = False,
    fresh_key: bool = False,
    grant_permissions: bool = False,
    auto_confirm: bool = True,
    reinstall_on_conflict: bool | None = None,
    bypass_low_target_sdk: bool | None = None,
    install_timeout: float = 35.0,
    force_reinstall: bool = False,
    include_device_normal_perms: bool = False,
    build_only: bool = False,
    output_path: str | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod
    from catdroid.spawn import split_dynamic_presets

    op = (action or "").strip().lower()
    if op == "spawn":
        resolved_pkg = pkg if pkg else _srv_mod.derive_package_for_alias(alias)
        static_presets, dynamic_presets = split_dynamic_presets(perm_presets)
        want_device_normal = bool(include_device_normal_perms or "normal-all" in dynamic_presets)
        session = _srv_mod.CatDroidSession(serial=serial, pkg=resolved_pkg)
        extra_perms = list(permissions or [])
        if want_device_normal:
            extra_perms = [*session.adb.list_normal_permissions(), *extra_perms]
        resolved_perms = _srv_mod.resolve_permissions(extra_perms, static_presets)
        spec = _srv_mod.ManifestSpec(
            package_name=resolved_pkg,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            debuggable=debuggable,
            permissions=resolved_perms,
            custom_permissions=[_srv_mod.parse_custom_permission_spec(p) for p in custom_permissions or []],
            queries_packages=list(queries_packages or []),
            queries_actions=list(queries_actions or []),
            queries_authorities=list(queries_authorities or []),
            meta_data=[_srv_mod.parse_meta_data_spec(m) for m in meta_data or []],
            activity_filters=[
                _srv_mod.parse_intent_filter_spec(f, default_category=True) for f in activity_filters or []
            ],
            receiver_filters=[
                _srv_mod.parse_intent_filter_spec(f, default_category=False) for f in receiver_filters or []
            ],
            service_filters=[
                _srv_mod.parse_intent_filter_spec(f, default_category=False) for f in service_filters or []
            ],
            sink_authority=authority,
            probe_activity_task_affinity=probe_task_affinity,
            probe_activity_launch_mode=probe_launch_mode,
            sink_read_permission=sink_read_permission,
            sink_write_permission=sink_write_permission,
        )
        spawn_kwargs: dict[str, Any] = {
            "alias": alias,
            "fresh_key": fresh_key,
            "bypass_low_target_sdk": bypass_low_target_sdk,
            "grant_permissions": grant_permissions,
            "auto_confirm": auto_confirm,
            "reinstall_on_conflict": True if reinstall_on_conflict is None else reinstall_on_conflict,
            "install_timeout": install_timeout,
        }
        if unlock_pin_file is not None:
            spawn_kwargs["unlock_pin_file"] = unlock_pin_file
        if force_reinstall:
            spawn_kwargs["force_reinstall"] = True
        if pkg is not None:
            spawn_kwargs["package_pinned"] = True
        if build_only:
            spawn_kwargs["build_only"] = True
        if output_path is not None:
            spawn_kwargs["output_path"] = output_path
        return session.spawn(spec, **spawn_kwargs)

    if op == "reconcile":
        session = _srv_mod.CatDroidSession(serial=serial)
        return session.reconcile_probes()

    if op == "despawn":
        # Treat the stock package name as "unspecified" so alias-based state cleanup works.
        explicit_pkg = pkg if pkg and pkg != _DEFAULT_PKG else None
        session = _srv_mod.CatDroidSession(serial=serial, pkg=explicit_pkg, alias=alias)
        return session.despawn(alias=alias, pkg=explicit_pkg)

    raise ValueError("catdroid_spawn action must be 'spawn', 'reconcile', or 'despawn'")


# ---------------------------------------------------------------------------
# 2b. Dynamic composable permissions
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_perm",
    description=(
        "Dynamically inspect, combine, grant, revoke, and request permissions on the probe "
        "(hot pm grant/revoke/appops first). action='presets' lists built-in composable presets "
        "(including 'permbox'); 'scan_normal' generically scans the device for all "
        "protectionLevel=normal permissions; 'status' shows live declared/granted/denied/AppOps "
        "state; 'grant' grants permissions/presets (auto-morphing Manifest only when allowed); "
        "'revoke' revokes runtime/AppOps or strips install-time permissions; 'set' converges onto "
        "an exact combination; 'request' triggers real Activity.requestPermissions(). "
        "Silent auto-morph reinstalls are blocked during ERR_INSTALL_REQUIRES_AUTH cooldown "
        "or when CATDROID_NO_AUTO_MORPH=1, returning available probes to reuse instead."
    ),
)
@_guard
def catdroid_perm(
    action: str = "status",
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    permissions: list[str] | None = None,
    presets: list[str] | None = None,
    revoke_all: bool = False,
    grant: bool = True,
    auto_morph: bool = True,
    auto_confirm: bool = True,
    install_timeout: float = 35.0,
    timeout_s: float = 15.0,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (action or "").strip().lower()
    if op == "presets":
        return _srv_mod.CatDroidSession.perm_presets()

    session = _srv_mod._session(serial, alias, pkg, timeout_s=timeout_s)
    if op == "scan_normal":
        return session.list_normal_permissions()
    if op == "status":
        return session.perm_status()
    if op == "grant":
        return session.perm_grant(
            perms=permissions,
            presets=presets,
            auto_morph=auto_morph,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )
    if op == "revoke":
        return session.perm_revoke(
            perms=permissions,
            presets=presets,
            revoke_all=revoke_all,
            auto_morph=auto_morph,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )
    if op == "set":
        return session.perm_set(
            perms=permissions,
            presets=presets,
            grant=grant,
            auto_morph=auto_morph,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )
    if op == "request":
        return session.perm_request(
            perms=permissions,
            presets=presets,
            auto_morph=auto_morph,
            auto_confirm=auto_confirm,
            timeout_s=timeout_s,
            install_timeout=install_timeout,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    raise ValueError(
        "catdroid_perm action must be 'presets', 'scan_normal', 'status', 'grant', 'revoke', 'set', or 'request'"
    )


# ---------------------------------------------------------------------------
# 3. Recon
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_recon",
    description=(
        "Zero-permission reconnaissance. mode='env' returns UID/PID/SELinux/permission sandbox "
        "facts; mode='vis_packages' | 'vis_package' | 'vis_resolve' inspect what the sandbox can "
        "see and resolve; mode='fs' probes paths/permissions/content; mode='surface' merges "
        "host dumpsys metadata, the sandbox visibility diff, and (with_manifest=true) the decoded "
        "APK manifest (defined permissions, path permissions, deeplinks) for one package."
    ),
)
@_guard
def catdroid_recon(
    mode: str,
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    target_pkg: str | None = None,
    filter_str: str = "",
    third_party_only: bool = False,
    limit: int = 100,
    paths: list[str] | None = None,
    read_bytes: int = 0,
    list_dir: bool = False,
    resolve_kind: str = "activity",
    action: str = "",
    data_uri: str = "",
    mime_type: str = "",
    categories: list[str] | None = None,
    component: str = "",
    with_agent: bool = True,
    with_manifest: bool = True,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    kind = (mode or "").strip().lower()
    probe_pkg = target_pkg or pkg or ""

    # Validate the request before touching ADB so argument errors never depend on the host.
    if kind in {"vis_package", "surface"} and not probe_pkg:
        raise ValueError(f"catdroid_recon mode={kind!r} requires target_pkg")
    if kind == "fs" and not paths:
        raise ValueError("catdroid_recon mode='fs' requires paths")
    if kind not in {"env", "vis_packages", "vis_package", "vis_resolve", "fs", "surface"}:
        raise ValueError(
            "catdroid_recon mode must be one of env, vis_packages, vis_package, "
            "vis_resolve, fs, surface"
        )

    session = _srv_mod._session(serial, alias, pkg)

    if kind == "env":
        return session.env(observe=observe, observe_pkg=observe_pkg)
    if kind == "vis_packages":
        return session.vis_packages(
            filter_str=filter_str,
            third_party_only=third_party_only,
            limit=limit,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if kind == "vis_package":
        return session.vis_package(probe_pkg, observe=observe, observe_pkg=observe_pkg)
    if kind == "vis_resolve":
        return session.vis_resolve(
            kind=resolve_kind,
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            categories=list(categories or []),
            target_pkg=probe_pkg,
            component=component,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if kind == "fs":
        return session.fs_check(
            list(paths),
            read_bytes=read_bytes,
            list_dir=list_dir,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if kind == "surface":
        return session.surface(probe_pkg, with_agent=with_agent, with_manifest=with_manifest)
    raise AssertionError("unreachable: catdroid_recon mode validated above")
