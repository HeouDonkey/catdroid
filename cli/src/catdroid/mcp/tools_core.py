"""MCP tools: devices/doctor, device package/lock management, probe spawn/despawn, permissions, recon.

All domain logic (manifest coercion, offline APK build, attack-surface filtering/compaction) lives
in ``catdroid.spawn`` and ``catdroid.adb.surface_filter`` so CLI, Python SDK, and MCP share one
single source of truth; this module stays a thin MCP parameter-validation and transport shell.
"""

from __future__ import annotations

import os
from typing import Any, Literal

from catdroid.adb.surface_filter import filter_and_compact_surface, normalize_kinds
from catdroid.mcp._core import (
    _COMPACT_PERM_THRESHOLD,
    _DEFAULT_PKG,
    _compact_mapping_permissions,
    _compact_probe_record,
    _guard,
    _track_session,
    mcp_server,
)
from catdroid.sdk import CatDroidSession
from catdroid.spawn import (
    build_probe_apk_file,
    coerce_custom_permission_spec,
    coerce_intent_filter_spec,
    coerce_meta_data_spec,
)

# ---------------------------------------------------------------------------
# 1. Devices / doctor & MCP-specific payload compaction thresholds
# ---------------------------------------------------------------------------

_RECON_AUTO_COMPACT_THRESHOLD = 16_000
_RECON_TARGET_BUDGET_CHARS = 20_000


def _compact_spawn_response(
    payload: dict[str, Any],
    *,
    include_permissions: bool = False,
) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return payload
    out = dict(payload)
    apk = out.get("apk")
    if isinstance(apk, dict):
        apk_out = (
            dict(apk)
            if include_permissions
            else _compact_mapping_permissions(apk, ("permissions",))
        )
        spec = apk_out.get("manifest_spec")
        if isinstance(spec, dict):
            # AXML writes label and versionName even when empty. An explicit empty
            # taskAffinity clears the affinity that the activity would otherwise inherit.
            preserve_empty = {
                "label",
                "version_name",
                "probe_activity_task_affinity",
                "task_affinity",
            }
            compact_spec = {
                key: value
                for key, value in spec.items()
                if value not in (None, [], {}) and (value != "" or key in preserve_empty)
            }
            apk_out["manifest_spec"] = (
                compact_spec
                if include_permissions
                else _compact_mapping_permissions(compact_spec, ("permissions",))
            )
        out["apk"] = apk_out
    if not include_permissions:
        for rec_key in ("state", "removed_state"):
            if isinstance(out.get(rec_key), dict):
                out[rec_key] = _compact_probe_record(out[rec_key])
        data = out.get("data")
        if isinstance(data, dict):
            data_out = _compact_mapping_permissions(data, ("permissions",))
            if isinstance(data_out.get("probes"), list):
                data_out = dict(data_out)
                data_out["probes"] = [
                    _compact_probe_record(probe) for probe in data_out["probes"]
                ]
            out["data"] = data_out
    return out


def _compact_perm_response(
    payload: dict[str, Any],
    *,
    include_permissions: bool,
    keys: tuple[str, ...],
) -> dict[str, Any]:
    if include_permissions or not isinstance(payload, dict):
        return payload
    data = payload.get("data")
    if not isinstance(data, dict):
        return payload
    compact_data = _compact_mapping_permissions(data, keys)
    results_map = compact_data.get("results")
    if isinstance(results_map, dict) and len(results_map) > _COMPACT_PERM_THRESHOLD:
        compact_data = dict(compact_data)
        compact_data.pop("results")
        compact_data["results_count"] = len(results_map)
        compact_data["permissions_compacted"] = True
    if compact_data == data:
        return payload
    return {**payload, "data": compact_data}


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
    action: Literal["install_apk", "uninstall_apk", "unlock", "lock_state"],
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
        session = _track_session(_srv_mod.CatDroidSession(**session_kwargs))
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
        session = _track_session(_srv_mod.CatDroidSession(**session_kwargs))
        return session.uninstall_apk(target_pkg)

    if op == "lock_state":
        session = _track_session(_srv_mod.CatDroidSession(**session_kwargs))
        return session.lock_state()

    if op == "unlock":
        if not unlock_pin_file:
            raise ValueError("unlock_pin_file is required when action='unlock'")
        session = _track_session(_srv_mod.CatDroidSession(**session_kwargs))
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
        "Supports custom process_name (<application android:process>, e.g. 'com.example.target' or "
        "':worker'). When pkg is not pinned and Reuse-First finds no match, reuse_slot (default "
        "'auto'; also accepts 'never' or a specific non-protected slot alias/package) automatically "
        "rebuilds AXML targeting an installed mutable slot (dev.catdroid.agent.slot* or probes "
        "created with mutable_slot=true) and upgrades it in-place via adb install -r without "
        "overwriting baseline probes (default/universal/normal-all/permbox). "
        "Pre-built reusable options: perm_presets=['universal'] (device normal + dangerous "
        "+ AOSP special perms, excluding dangerous health.* by default for fast self-revoke), "
        "perm_presets=['permbox'] (common AOSP normal/dangerous/special perms), or "
        "perm_presets=['normal-all'] / include_device_normal_perms=true (generic scan of "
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
    action: Literal["spawn", "reconcile", "despawn"] = "spawn",
    serial: str | None = None,
    alias: str = "default",
    pkg: str | None = None,
    unlock_pin_file: str | None = None,
    target_sdk: int = 29,
    min_sdk: int = 29,
    permissions: list[str] | None = None,
    perm_presets: list[str] | None = None,
    custom_permissions: list[str | dict[str, Any]] | None = None,
    queries_packages: list[str] | None = None,
    queries_actions: list[str] | None = None,
    queries_authorities: list[str] | None = None,
    meta_data: list[str | dict[str, Any]] | None = None,
    activity_filters: list[str | dict[str, Any]] | None = None,
    receiver_filters: list[str | dict[str, Any]] | None = None,
    service_filters: list[str | dict[str, Any]] | None = None,
    authority: str | None = None,
    probe_task_affinity: str | None = None,
    probe_launch_mode: str | None = None,
    sink_read_permission: str | None = None,
    sink_write_permission: str | None = None,
    process_name: str | None = None,
    debuggable: bool = False,
    fresh_key: bool = False,
    grant_permissions: bool = False,
    auto_confirm: bool = True,
    reinstall_on_conflict: bool | None = None,
    bypass_low_target_sdk: bool | None = None,
    install_timeout: float = 35.0,
    force_reinstall: bool = False,
    mutable_slot: bool = False,
    reuse_slot: str | None = None,
    include_device_normal_perms: bool = False,
    build_only: bool = False,
    output_path: str | None = None,
    user_id: int | None = None,
    include_permissions: bool = False,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod
    from catdroid.spawn import (
        filter_scanned_dangerous_permissions,
        filter_scanned_normal_permissions,
        split_dynamic_presets,
    )

    op = (action or "").strip().lower()
    if op == "spawn":
        resolved_pkg = pkg if pkg else _srv_mod.derive_package_for_alias(alias)
        static_presets, dynamic_presets = split_dynamic_presets(perm_presets)
        want_universal = "universal" in dynamic_presets
        want_device_normal = bool(
            include_device_normal_perms or "normal-all" in dynamic_presets or want_universal
        )
        can_build_offline = (
            build_only
            and not want_device_normal
            and not want_universal
            and _srv_mod.CatDroidSession is CatDroidSession
        )
        session: Any = None
        if not can_build_offline:
            session_kwargs: dict[str, Any] = {"serial": serial, "pkg": resolved_pkg}
            if user_id is not None:
                session_kwargs["user_id"] = user_id
            session = _track_session(_srv_mod.CatDroidSession(**session_kwargs))
        extra_perms = list(permissions or [])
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
        resolved_perms = _srv_mod.resolve_permissions(extra_perms, static_presets)
        spec = _srv_mod.ManifestSpec(
            package_name=resolved_pkg,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            debuggable=debuggable,
            process_name=process_name,
            permissions=resolved_perms,
            custom_permissions=[
                coerce_custom_permission_spec(p, parser_fn=_srv_mod.parse_custom_permission_spec)
                for p in custom_permissions or []
            ],
            queries_packages=list(queries_packages or []),
            queries_actions=list(queries_actions or []),
            queries_authorities=list(queries_authorities or []),
            meta_data=[
                coerce_meta_data_spec(m, parser_fn=_srv_mod.parse_meta_data_spec)
                for m in meta_data or []
            ],
            activity_filters=[
                coerce_intent_filter_spec(
                    f, default_category=True, parser_fn=_srv_mod.parse_intent_filter_spec
                )
                for f in activity_filters or []
            ],
            receiver_filters=[
                coerce_intent_filter_spec(
                    f, default_category=False, parser_fn=_srv_mod.parse_intent_filter_spec
                )
                for f in receiver_filters or []
            ],
            service_filters=[
                coerce_intent_filter_spec(
                    f, default_category=False, parser_fn=_srv_mod.parse_intent_filter_spec
                )
                for f in service_filters or []
            ],
            sink_authority=authority,
            probe_activity_task_affinity=probe_task_affinity,
            probe_activity_launch_mode=probe_launch_mode,
            sink_read_permission=sink_read_permission,
            sink_write_permission=sink_write_permission,
        )
        if can_build_offline:
            return _compact_spawn_response(
                build_probe_apk_file(
                    spec,
                    alias=alias,
                    serial=serial,
                    fresh_key=fresh_key,
                    output_path=output_path,
                    build_fn=_srv_mod.build_probe_apk,
                ),
                include_permissions=include_permissions,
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
        if mutable_slot:
            spawn_kwargs["mutable_slot"] = True
        if reuse_slot is not None:
            spawn_kwargs["reuse_slot"] = reuse_slot
        if pkg is not None:
            spawn_kwargs["package_pinned"] = True
        if build_only:
            spawn_kwargs["build_only"] = True
        if output_path is not None:
            spawn_kwargs["output_path"] = output_path
        return _compact_spawn_response(
            session.spawn(spec, **spawn_kwargs), include_permissions=include_permissions
        )

    if op == "reconcile":
        session_kwargs = {"serial": serial}
        if user_id is not None:
            session_kwargs["user_id"] = user_id
        session = _track_session(_srv_mod.CatDroidSession(**session_kwargs))
        return _compact_spawn_response(
            session.reconcile_probes(), include_permissions=include_permissions
        )

    if op == "despawn":
        # Treat the stock package name as "unspecified" so alias-based state cleanup works.
        explicit_pkg = pkg if pkg and pkg != _DEFAULT_PKG else None
        session_kwargs = {"serial": serial, "pkg": explicit_pkg, "alias": alias}
        if user_id is not None:
            session_kwargs["user_id"] = user_id
        session = _track_session(_srv_mod.CatDroidSession(**session_kwargs))
        return _compact_spawn_response(
            session.despawn(alias=alias, pkg=explicit_pkg),
            include_permissions=include_permissions,
        )

    raise ValueError("catdroid_spawn action must be 'spawn', 'reconcile', or 'despawn'")


# ---------------------------------------------------------------------------
# 2b. Dynamic composable permissions
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_perm",
    description=(
        "Dynamically inspect, combine, grant, revoke, request, reset, and lease permissions on the "
        "probe (hot pm grant/revoke/appops first). action='presets' lists built-in composable "
        "presets (including 'permbox'); 'scan_normal' / 'scan_dangerous' generically scan the "
        "device for protectionLevel=normal / dangerous permissions; 'status' shows live "
        "declared/granted/denied/AppOps state; 'reset' performs a zero-reinstall reset of all "
        "granted dangerous and special AppOps permissions (and clears active leases for the probe); "
        "'grant' grants permissions/presets (auto-morphing Manifest only when allowed); 'revoke' "
        "revokes runtime/AppOps (falling back to Android 13+ self-kill revoke when shell is "
        "denied) or strips install-time permissions; 'set' converges onto an exact combination; "
        "'request' triggers real Activity.requestPermissions(). Zero-reinstall Permission Leases "
        "(TTL-backed, refcounted across overlapping leases, preexisting permissions protected, "
        "auto-revoked on release/expiry without reinstalling, auto_morph=false by default): "
        "'lease_acquire' acquires a lease, 'lease_release' releases lease_id (or "
        "release_all=true), 'lease_renew' extends TTL, 'lease_list' lists leases (reaping expired "
        "ones when reap=true), and 'lease_reap' reaps expired leases and revokes orphaned "
        "permissions. Silent auto-morph reinstalls are blocked during ERR_INSTALL_REQUIRES_AUTH "
        "cooldown or when CATDROID_NO_AUTO_MORPH=1, returning available probes to reuse instead. "
        "Large permission lists (>25 items) are compacted to *_count by default; pass "
        "include_permissions=true to return full arrays."
    ),
)
@_guard
def catdroid_perm(
    action: Literal[
        "presets",
        "scan_normal",
        "scan_dangerous",
        "reset",
        "status",
        "grant",
        "revoke",
        "set",
        "request",
        "lease_acquire",
        "lease_release",
        "lease_renew",
        "lease_list",
        "lease_reap",
    ] = "status",
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    permissions: list[str] | None = None,
    presets: list[str] | None = None,
    revoke_all: bool = False,
    grant: bool = True,
    auto_morph: bool | None = None,
    auto_confirm: bool = True,
    install_timeout: float = 35.0,
    timeout_s: float = 15.0,
    observe: bool = False,
    observe_pkg: str | None = None,
    lease_id: str | None = None,
    ttl_s: float = 120.0,
    owner: str | None = None,
    reason: str | None = None,
    reap: bool = True,
    include_expired: bool = False,
    release_all: bool = False,
    user_id: int | None = None,
    include_permissions: bool = False,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (action or "").strip().lower()
    if op == "presets":
        return _srv_mod.CatDroidSession.perm_presets()

    sess_kwargs: dict[str, Any] = {"timeout_s": timeout_s}
    if user_id is not None:
        sess_kwargs["user_id"] = user_id
    session = _srv_mod._session(serial, alias, pkg, **sess_kwargs)
    compact_keys = ("declared", "granted", "denied", "kept_normal_permissions")
    if op == "scan_normal":
        return session.list_normal_permissions()
    if op == "scan_dangerous":
        return session.list_dangerous_permissions()
    if op == "reset":
        return _compact_perm_response(
            session.perm_reset(), include_permissions=include_permissions, keys=compact_keys
        )
    if op == "status":
        return _compact_perm_response(
            session.perm_status(), include_permissions=include_permissions, keys=compact_keys
        )
    if op == "grant":
        return _compact_perm_response(
            session.perm_grant(
                perms=permissions,
                presets=presets,
                auto_morph=True if auto_morph is None else auto_morph,
                auto_confirm=auto_confirm,
                install_timeout=install_timeout,
            ),
            include_permissions=include_permissions,
            keys=compact_keys,
        )
    if op == "revoke":
        return _compact_perm_response(
            session.perm_revoke(
                perms=permissions,
                presets=presets,
                revoke_all=revoke_all,
                auto_morph=True if auto_morph is None else auto_morph,
                auto_confirm=auto_confirm,
                install_timeout=install_timeout,
            ),
            include_permissions=include_permissions,
            keys=compact_keys,
        )
    if op == "set":
        return _compact_perm_response(
            session.perm_set(
                perms=permissions,
                presets=presets,
                grant=grant,
                auto_morph=True if auto_morph is None else auto_morph,
                auto_confirm=auto_confirm,
                install_timeout=install_timeout,
            ),
            include_permissions=include_permissions,
            keys=compact_keys,
        )
    if op == "request":
        return _compact_perm_response(
            session.perm_request(
                perms=permissions,
                presets=presets,
                auto_morph=True if auto_morph is None else auto_morph,
                auto_confirm=auto_confirm,
                timeout_s=timeout_s,
                install_timeout=install_timeout,
                observe=observe,
                observe_pkg=observe_pkg,
            ),
            include_permissions=include_permissions,
            keys=(
                *compact_keys,
                "permissions",
                "added_to_manifest",
                "user_fixed_permissions",
            ),
        )
    if op == "lease_acquire":
        return _compact_perm_response(
            session.perm_lease_acquire(
                perms=permissions,
                presets=presets,
                ttl_s=ttl_s,
                owner=owner,
                reason=reason,
                auto_confirm=auto_confirm,
                auto_morph=False if auto_morph is None else auto_morph,
                install_timeout=install_timeout,
            ),
            include_permissions=include_permissions,
            keys=compact_keys,
        )
    if op == "lease_release":
        if not release_all and not (lease_id or "").strip():
            raise ValueError(
                "lease_id is required when action='lease_release' unless release_all=True"
            )
        return _compact_perm_response(
            session.perm_lease_release(lease_id, release_all=release_all),
            include_permissions=include_permissions,
            keys=compact_keys,
        )
    if op == "lease_renew":
        if not (lease_id or "").strip():
            raise ValueError("lease_id is required when action='lease_renew'")
        return session.perm_lease_renew(lease_id, ttl_s=ttl_s)
    if op == "lease_list":
        return session.perm_lease_list(include_expired=include_expired, reap=reap)
    if op == "lease_reap":
        return _compact_perm_response(
            session.perm_lease_reap(), include_permissions=include_permissions, keys=compact_keys
        )
    raise ValueError(
        "catdroid_perm action must be 'presets', 'scan_normal', 'scan_dangerous', 'reset', "
        "'status', 'grant', 'revoke', 'set', 'request', 'lease_acquire', 'lease_release', "
        "'lease_renew', 'lease_list', or 'lease_reap'"
    )


# ---------------------------------------------------------------------------
# 3. Recon (delegates surface / vis_package filtering & compaction to adb.surface_filter)
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_recon",
    description=(
        "Zero-permission reconnaissance. mode='env' returns UID/PID/SELinux/permission sandbox "
        "facts; mode='vis_packages' | 'vis_package' | 'vis_resolve' inspect what the sandbox can "
        "see and resolve; mode='fs' probes paths/permissions/content; mode='surface' merges "
        "host dumpsys metadata, the sandbox visibility diff, and (with_manifest=true) the decoded "
        "APK manifest (defined permissions, path permissions, deeplinks) for one package. "
        "For 'surface' and 'vis_package', supports exported_only, unprotected_only, kinds, "
        "filter_str, offset, and limit, and automatically compacts >16KB apps to exported "
        "unprotected-first components with summary_counts instead of blind truncation. "
        "Large (>25) permission arrays compact to *_count unless include_permissions=true."
    ),
)
@_guard
def catdroid_recon(
    mode: Literal["env", "vis_packages", "vis_package", "vis_resolve", "fs", "surface"],
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    target_pkg: str | None = None,
    filter_str: str = "",
    third_party_only: bool = False,
    limit: int = 100,
    offset: int = 0,
    exported_only: bool | None = None,
    unprotected_only: bool = False,
    kinds: list[str] | None = None,
    paths: list[str] | None = None,
    read_bytes: int = 0,
    list_dir: bool = False,
    resolve_kind: Literal["activity", "service", "receiver", "provider"] = "activity",
    action: str = "",
    data_uri: str = "",
    mime_type: str = "",
    categories: list[str] | None = None,
    component: str = "",
    with_agent: bool = True,
    with_manifest: bool = True,
    observe: bool = False,
    observe_pkg: str | None = None,
    user_id: int | None = None,
    include_permissions: bool = False,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    kind = (mode or "").strip().lower()
    clean_target_pkg = (target_pkg or "").strip()

    # Validate the request before touching ADB so argument errors never depend on the host.
    if kind in {"vis_package", "surface"} and not clean_target_pkg:
        if (pkg or "").strip():
            raise ValueError(
                f"catdroid_recon mode={kind!r} requires target_pkg (the target app to inspect); "
                "'pkg' selects the CatDroid probe package"
            )
        raise ValueError(f"catdroid_recon mode={kind!r} requires target_pkg")
    if kind == "fs" and not paths:
        raise ValueError("catdroid_recon mode='fs' requires paths")
    if kind not in {"env", "vis_packages", "vis_package", "vis_resolve", "fs", "surface"}:
        raise ValueError(
            "catdroid_recon mode must be one of env, vis_packages, vis_package, "
            "vis_resolve, fs, surface"
        )
    if offset < 0:
        raise ValueError("catdroid_recon offset must be >= 0")
    if limit < 1:
        raise ValueError("catdroid_recon limit must be >= 1")
    selected_kinds = normalize_kinds(kinds) if kinds is not None else None

    sess_kwargs: dict[str, Any] = {}
    if user_id is not None:
        sess_kwargs["user_id"] = user_id
    session = _srv_mod._session(serial, alias, pkg, **sess_kwargs)

    if kind == "env":
        return _compact_perm_response(
            session.env(observe=observe, observe_pkg=observe_pkg),
            include_permissions=include_permissions,
            keys=("requested_permissions", "granted_permissions"),
        )
    if kind == "vis_packages":
        return session.vis_packages(
            filter_str=filter_str,
            third_party_only=third_party_only,
            limit=limit,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if kind == "vis_package":
        return filter_and_compact_surface(
            session.vis_package(clean_target_pkg, observe=observe, observe_pkg=observe_pkg),
            mode_kind="vis_package",
            exported_only=exported_only,
            unprotected_only=unprotected_only,
            selected_kinds=selected_kinds,
            filter_str=filter_str,
            offset=offset,
            limit=limit,
            include_permissions=include_permissions,
            default_limit_used=(limit == 100),
            auto_compact_threshold=_RECON_AUTO_COMPACT_THRESHOLD,
            target_budget_chars=_RECON_TARGET_BUDGET_CHARS,
            compact_permissions_threshold=_COMPACT_PERM_THRESHOLD,
        )
    if kind == "vis_resolve":
        return session.vis_resolve(
            kind=resolve_kind,
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            categories=list(categories or []),
            target_pkg=clean_target_pkg,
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
        return filter_and_compact_surface(
            session.surface(clean_target_pkg, with_agent=with_agent, with_manifest=with_manifest),
            mode_kind="surface",
            exported_only=exported_only,
            unprotected_only=unprotected_only,
            selected_kinds=selected_kinds,
            filter_str=filter_str,
            offset=offset,
            limit=limit,
            include_permissions=include_permissions,
            default_limit_used=(limit == 100),
            auto_compact_threshold=_RECON_AUTO_COMPACT_THRESHOLD,
            target_budget_chars=_RECON_TARGET_BUDGET_CHARS,
            compact_permissions_threshold=_COMPACT_PERM_THRESHOLD,
        )
    raise AssertionError("unreachable: catdroid_recon mode validated above")
