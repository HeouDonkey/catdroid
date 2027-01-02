"""MCP tools: devices/doctor, device package/lock management, probe spawn/despawn, permissions, recon."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Literal

from catdroid.campaign.sweeper import KINDS, normalize_kinds, requires_protected_permission
from catdroid.mcp._core import (
    _COMPACT_PERM_THRESHOLD,
    _DEFAULT_PKG,
    _compact_json,
    _compact_mapping_permissions,
    _compact_probe_record,
    _guard,
    _track_session,
    mcp_server,
)
from catdroid.sdk import CatDroidSession
from catdroid.spawn.manifest_spec import (
    CustomPermissionSpec,
    DataSpec,
    IntentFilterSpec,
    MetaDataSpec,
)

# ---------------------------------------------------------------------------
# 1. Devices / doctor & compaction helpers
# ---------------------------------------------------------------------------

_RECON_AUTO_COMPACT_THRESHOLD = 16_000
_RECON_TARGET_BUDGET_CHARS = 20_000

_FILTER_DATA_KEY_MAP: dict[str, str] = {
    "scheme": "scheme",
    "host": "host",
    "port": "port",
    "path": "path",
    "path_prefix": "path_prefix",
    "pathPrefix": "path_prefix",
    "path_pattern": "path_pattern",
    "pathPattern": "path_pattern",
    "path_suffix": "path_suffix",
    "pathSuffix": "path_suffix",
    "path_advanced_pattern": "path_advanced_pattern",
    "pathAdvancedPattern": "path_advanced_pattern",
    "ssp": "ssp",
    "ssp_prefix": "ssp_prefix",
    "sspPrefix": "ssp_prefix",
    "ssp_pattern": "ssp_pattern",
    "sspPattern": "ssp_pattern",
    "mime_type": "mime_type",
    "mimeType": "mime_type",
}

_FILTER_ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {
        "action",
        "actions",
        "category",
        "categories",
        "data",
        "priority",
        "auto_verify",
        "autoVerify",
        "no_default",
        "noDefault",
        *_FILTER_DATA_KEY_MAP,
    }
)


def _coerce_custom_permission(item: str | dict[str, Any], parser_fn: Any) -> CustomPermissionSpec:
    if isinstance(item, str):
        return parser_fn(item)
    if isinstance(item, CustomPermissionSpec):
        return item
    if isinstance(item, dict):
        allowed = {"name", "protection_level", "protectionLevel", "protection"}
        unknown = set(item) - allowed
        if unknown:
            raise ValueError(f"Unsupported keys in custom_permissions object: {sorted(unknown)}")
        name = str(item.get("name") or "").strip()
        if not name:
            raise ValueError("custom_permissions object requires a non-empty 'name'")
        level = (
            item.get("protection_level")
            or item.get("protectionLevel")
            or item.get("protection")
            or "normal"
        )
        return CustomPermissionSpec(name=name, protection_level=str(level).strip())
    raise ValueError("custom_permissions items must be DSL strings or JSON objects")


def _coerce_meta_data(item: str | dict[str, Any], parser_fn: Any) -> MetaDataSpec:
    if isinstance(item, str):
        return parser_fn(item)
    if isinstance(item, MetaDataSpec):
        return item
    if isinstance(item, dict):
        allowed = {"name", "value", "resource"}
        unknown = set(item) - allowed
        if unknown:
            raise ValueError(f"Unsupported keys in meta_data object: {sorted(unknown)}")
        name = str(item.get("name") or "").strip()
        if not name:
            raise ValueError("meta_data object requires a non-empty 'name'")
        val = item.get("value")
        res = item.get("resource")
        if val is None and res is None:
            raise ValueError("meta_data object requires 'value' or 'resource'")
        return MetaDataSpec(
            name=name,
            value=None if val is None else str(val),
            resource=None if res is None else int(res),
        )
    raise ValueError("meta_data items must be 'name=value' strings or JSON objects")


def _coerce_data_spec(raw_data: Any) -> DataSpec:
    if isinstance(raw_data, DataSpec):
        return raw_data
    if not isinstance(raw_data, dict):
        raise ValueError("intent-filter 'data' entries must be JSON objects")
    unknown = set(raw_data) - set(_FILTER_DATA_KEY_MAP)
    if unknown:
        raise ValueError(f"Unsupported keys in intent-filter data object: {sorted(unknown)}")
    mapped: dict[str, str] = {}
    for k, v in raw_data.items():
        if v is not None:
            mapped[_FILTER_DATA_KEY_MAP[k]] = str(v)
    return DataSpec(**mapped)


def _as_string_list(val: Any, *, field_name: str) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        stripped = val.strip()
        return [stripped] if stripped else []
    if isinstance(val, list) and all(isinstance(x, str) for x in val):
        return [x.strip() for x in val if x.strip()]
    raise ValueError(f"intent-filter {field_name!r} must be a string or list of strings")


def _coerce_intent_filter(
    item: str | dict[str, Any],
    parser_fn: Any,
    *,
    default_category: bool,
) -> IntentFilterSpec:
    if isinstance(item, str):
        return parser_fn(item, default_category=default_category)
    if isinstance(item, IntentFilterSpec):
        return item
    if not isinstance(item, dict):
        raise ValueError("intent-filter items must be DSL strings or JSON objects")
    unknown = set(item) - _FILTER_ALLOWED_TOP_KEYS
    if unknown:
        raise ValueError(f"Unsupported keys in intent-filter object: {sorted(unknown)}")

    actions: list[str] = []
    for tok in [
        *_as_string_list(item.get("action"), field_name="action"),
        *_as_string_list(item.get("actions"), field_name="actions"),
    ]:
        if tok not in actions:
            actions.append(tok)

    categories: list[str] = []
    for tok in [
        *_as_string_list(item.get("category"), field_name="category"),
        *_as_string_list(item.get("categories"), field_name="categories"),
    ]:
        if tok not in categories:
            categories.append(tok)

    no_default = bool(item.get("no_default") or item.get("noDefault"))
    if default_category and not categories and not no_default:
        categories.append("android.intent.category.DEFAULT")

    data_specs: list[DataSpec] = []
    inline_data: dict[str, str] = {}
    for raw_key, snake_key in _FILTER_DATA_KEY_MAP.items():
        if raw_key in item and item[raw_key] is not None:
            inline_data[snake_key] = str(item[raw_key])
    if inline_data:
        data_specs.append(DataSpec(**inline_data))

    nested_data = item.get("data")
    if isinstance(nested_data, dict):
        data_specs.append(_coerce_data_spec(nested_data))
    elif isinstance(nested_data, list):
        data_specs.extend(_coerce_data_spec(entry) for entry in nested_data)
    elif nested_data is not None:
        raise ValueError("intent-filter 'data' must be an object or list of objects")

    priority_raw = item.get("priority")
    priority = None if priority_raw is None else int(priority_raw)
    auto_verify = bool(
        item["auto_verify"] if "auto_verify" in item else item.get("autoVerify", False)
    )
    return IntentFilterSpec(
        actions=actions,
        categories=categories,
        data=data_specs,
        priority=priority,
        auto_verify=auto_verify,
    )


def _build_static_probe_offline(
    spec: Any,
    *,
    alias: str,
    serial: str | None,
    fresh_key: bool,
    output_path: str | None,
) -> dict[str, Any]:
    """Synthesize and write a static probe APK locally without requiring an attached ADB device."""
    import catdroid.mcp.server as _srv_mod
    import catdroid.state as _state

    t0 = time.monotonic()
    apk_bytes, meta = _srv_mod.build_probe_apk(spec, fresh_key=fresh_key)
    out_path = (
        Path(output_path).expanduser()
        if output_path is not None
        else _state.state_file_path().parent / "apks" / f"{spec.package_name}.apk"
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(apk_bytes)
    eff_serial = (serial or os.environ.get("CATDROID_SERIAL") or "").strip() or None
    manual_cmd = (
        f"adb -s {eff_serial} install -r {out_path}"
        if eff_serial
        else f"adb install -r {out_path}"
    )
    return {
        "ok": True,
        "outcome": "allowed",
        "serial": eff_serial,
        "alias": alias,
        "package_name": spec.package_name,
        "reused": False,
        "built_only": True,
        "apk_path": str(out_path),
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "apk": meta,
        "install": {
            "installed": False,
            "built_only": True,
            "apk_path": str(out_path),
            "manual_install_cmd": manual_cmd,
        },
        "data": {
            "package_name": spec.package_name,
            "alias": alias,
            "reused": False,
            "built_only": True,
            "apk_path": str(out_path),
            "target_sdk": meta.get("target_sdk"),
            "process_name": meta.get("process_name"),
            "effective_process_name": meta.get("effective_process_name"),
            "permissions_count": len(meta.get("permissions") or []),
        },
        "error": None,
    }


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
                _coerce_custom_permission(p, _srv_mod.parse_custom_permission_spec)
                for p in custom_permissions or []
            ],
            queries_packages=list(queries_packages or []),
            queries_actions=list(queries_actions or []),
            queries_authorities=list(queries_authorities or []),
            meta_data=[
                _coerce_meta_data(m, _srv_mod.parse_meta_data_spec) for m in meta_data or []
            ],
            activity_filters=[
                _coerce_intent_filter(
                    f, _srv_mod.parse_intent_filter_spec, default_category=True
                )
                for f in activity_filters or []
            ],
            receiver_filters=[
                _coerce_intent_filter(
                    f, _srv_mod.parse_intent_filter_spec, default_category=False
                )
                for f in receiver_filters or []
            ],
            service_filters=[
                _coerce_intent_filter(
                    f, _srv_mod.parse_intent_filter_spec, default_category=False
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
                _build_static_probe_offline(
                    spec,
                    alias=alias,
                    serial=serial,
                    fresh_key=fresh_key,
                    output_path=output_path,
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
# 3. Recon (with domain-aware surface / vis_package filtering & compaction)
# ---------------------------------------------------------------------------


def _is_comp_exported(comp: dict[str, Any], *, assume_exported: bool = False) -> bool:
    exp = comp.get("exported")
    if exp is not None:
        return bool(exp)
    if assume_exported:
        return True
    return bool(comp.get("intent_filters"))


def _is_comp_unprotected(comp: dict[str, Any]) -> bool:
    return not requires_protected_permission(comp)


def _comp_matches_needle(comp: dict[str, Any], needle_low: str) -> bool:
    if not needle_low:
        return True
    for str_key in (
        "name",
        "component",
        "target_activity",
        "authority",
        "permission",
        "read_permission",
        "write_permission",
    ):
        val = comp.get(str_key)
        if isinstance(val, str) and needle_low in val.lower():
            return True
    for auth in comp.get("authorities") or ():
        if isinstance(auth, str) and needle_low in auth.lower():
            return True
    for flt in comp.get("intent_filters") or ():
        if not isinstance(flt, dict):
            continue
        for list_key in ("actions", "categories", "schemes", "authorities", "paths", "mime_types"):
            for item in flt.get(list_key) or ():
                if isinstance(item, str) and needle_low in item.lower():
                    return True
        for data_item in flt.get("data") or ():
            if isinstance(data_item, dict):
                for dv in data_item.values():
                    if isinstance(dv, str) and needle_low in dv.lower():
                        return True
    for pp in comp.get("path_permissions") or ():
        if isinstance(pp, dict):
            for pv in pp.values():
                if isinstance(pv, str) and needle_low in pv.lower():
                    return True
    return False


def _row_matches_needle(row: Any, needle_low: str) -> bool:
    if not needle_low:
        return True
    if isinstance(row, dict):
        return any(needle_low in str(v).lower() for v in row.values() if v is not None)
    return needle_low in str(row).lower()


def _trim_component_filters(comp: dict[str, Any], max_filters: int) -> dict[str, Any]:
    flts = comp.get("intent_filters")
    if not isinstance(flts, list) or len(flts) <= max_filters:
        return comp
    trimmed = dict(comp)
    trimmed["intent_filters"] = flts[:max_filters]
    trimmed["intent_filters_total"] = len(flts)
    return trimmed


def _compute_surface_summary_counts(data: dict[str, Any], mode_kind: str) -> dict[str, Any]:
    counts: dict[str, Any] = {}
    if mode_kind == "vis_package":
        for kind in KINDS:
            rows = [r for r in (data.get(kind) or ()) if isinstance(r, dict)]
            exp = [r for r in rows if _is_comp_exported(r)]
            unprot = [r for r in exp if _is_comp_unprotected(r)]
            counts[kind] = {
                "total": len(rows),
                "exported": len(exp),
                "unprotected_exported": len(unprot),
            }
    else:
        manifest_comps = data.get("manifest_components")
        sandbox_exp = (data.get("sandbox_comparison") or {}).get("exported_components_sandbox")
        resolver_comps = data.get("resolver_components")
        for kind in KINDS:
            if isinstance(manifest_comps, dict) and isinstance(manifest_comps.get(kind), list):
                rows = [r for r in manifest_comps[kind] if isinstance(r, dict)]
                if kind == "activities" and isinstance(manifest_comps.get("activity_aliases"), list):
                    rows = [
                        *rows,
                        *[r for r in manifest_comps["activity_aliases"] if isinstance(r, dict)],
                    ]
                exp = [r for r in rows if _is_comp_exported(r)]
                unprot = [r for r in exp if _is_comp_unprotected(r)]
                counts[kind] = {
                    "total": len(rows),
                    "exported": len(exp),
                    "unprotected_exported": len(unprot),
                }
            elif isinstance(sandbox_exp, dict) and isinstance(sandbox_exp.get(kind), list):
                rows = [r for r in sandbox_exp[kind] if isinstance(r, dict)]
                unprot = [r for r in rows if _is_comp_unprotected(r)]
                counts[kind] = {
                    "total": len(rows),
                    "exported": len(rows),
                    "unprotected_exported": len(unprot),
                }
            elif isinstance(resolver_comps, dict) and isinstance(resolver_comps.get(kind), list):
                rows = [r for r in resolver_comps[kind] if isinstance(r, dict)]
                counts[kind] = {
                    "total": len(rows),
                    "exported": len(rows),
                    "unprotected_exported": len(rows),
                }
            else:
                counts[kind] = {"total": 0, "exported": 0, "unprotected_exported": 0}

    for aux_key in (
        "deeplinks",
        "path_permissions",
        "file_provider_paths",
        "content_provider_authorities",
        "defined_permissions",
    ):
        if isinstance(data.get(aux_key), list):
            counts[aux_key] = len(data[aux_key])
    return counts


def _filter_component_list(
    rows: list[Any],
    *,
    exported_only: bool,
    unprotected_only: bool,
    needle_low: str,
    assume_exported: bool = False,
    prioritize_unprotected: bool = False,
) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        is_exp = _is_comp_exported(row, assume_exported=assume_exported)
        if exported_only and not is_exp:
            continue
        if unprotected_only and not _is_comp_unprotected(row):
            continue
        if needle_low and not _comp_matches_needle(row, needle_low):
            continue
        matched.append(row)
    if prioritize_unprotected:
        matched.sort(
            key=lambda c: (
                0
                if (
                    _is_comp_exported(c, assume_exported=assume_exported)
                    and _is_comp_unprotected(c)
                )
                else (1 if _is_comp_exported(c, assume_exported=assume_exported) else 2)
            )
        )
    return matched


def _filter_and_compact_recon_surface(
    payload: dict[str, Any],
    *,
    mode_kind: str,
    exported_only: bool | None,
    unprotected_only: bool,
    selected_kinds: list[str] | None,
    filter_str: str,
    offset: int,
    limit: int,
    include_permissions: bool,
    default_limit_used: bool,
) -> dict[str, Any]:
    """Filter/paginate ``surface`` & ``vis_package`` and auto-compact >16KB payloads before budget.py."""
    if not isinstance(payload, dict) or not payload.get("ok") or not isinstance(payload.get("data"), dict):
        return payload

    raw_data = payload["data"]
    if mode_kind == "vis_package":
        has_components = any(isinstance(raw_data.get(k), list) for k in KINDS)
    else:
        has_components = any(
            isinstance(raw_data.get(k), dict)
            for k in ("manifest_components", "resolver_components", "sandbox_comparison")
        )

    data = (
        dict(raw_data)
        if include_permissions
        else _compact_mapping_permissions(
            raw_data, ("requested_permissions", "declared_permissions")
        )
    )
    out_payload = {**payload, "data": data}
    if not has_components:
        return out_payload

    needle_low = filter_str.strip().lower()
    explicit_query = (
        (exported_only is not None)
        or unprotected_only
        or (selected_kinds is not None)
        or bool(needle_low)
        or (offset > 0)
        or (not default_limit_used)
    )
    compact_chars = len(_compact_json(out_payload))
    is_oversized = compact_chars > _RECON_AUTO_COMPACT_THRESHOLD
    if not explicit_query and not is_oversized:
        return out_payload

    # Keep filtering & ordering invariant across pagination (offset/limit/kinds) on oversized
    # packages unless the caller explicitly sets exported_only=False.
    auto_compacted = is_oversized and (exported_only is None)
    effective_exported_only = (
        bool(exported_only)
        if exported_only is not None
        else bool(is_oversized or unprotected_only)
    )
    prioritize_unprotected = bool(is_oversized and effective_exported_only)
    active_kinds = selected_kinds if selected_kinds is not None else list(KINDS)
    active_kind_set = set(active_kinds)
    summary_counts = _compute_surface_summary_counts(raw_data, mode_kind)

    matched_by_table: dict[str, dict[str, list[dict[str, Any]]]] = {}
    primary_matched_counts: dict[str, int] = {}

    if mode_kind == "vis_package":
        vis_matched: dict[str, list[dict[str, Any]]] = {}
        for kind in active_kinds:
            items = _filter_component_list(
                list(data.get(kind) or ()),
                exported_only=effective_exported_only,
                unprotected_only=unprotected_only,
                needle_low=needle_low,
                prioritize_unprotected=prioritize_unprotected,
            )
            vis_matched[kind] = items
            primary_matched_counts[kind] = len(items)
        matched_by_table["vis"] = vis_matched
    else:
        manifest_comps = data.get("manifest_components")
        if isinstance(manifest_comps, dict):
            m_matched: dict[str, list[dict[str, Any]]] = {}
            for kind in active_kinds:
                rows = list(manifest_comps.get(kind) or ())
                items = _filter_component_list(
                    rows,
                    exported_only=effective_exported_only,
                    unprotected_only=unprotected_only,
                    needle_low=needle_low,
                    prioritize_unprotected=prioritize_unprotected,
                )
                m_matched[kind] = items
                primary_matched_counts[kind] = len(items)
            if "activities" in active_kind_set and isinstance(
                manifest_comps.get("activity_aliases"), list
            ):
                alias_items = _filter_component_list(
                    list(manifest_comps.get("activity_aliases") or ()),
                    exported_only=effective_exported_only,
                    unprotected_only=unprotected_only,
                    needle_low=needle_low,
                    prioritize_unprotected=prioritize_unprotected,
                )
                m_matched["activity_aliases"] = alias_items
                primary_matched_counts["activity_aliases"] = len(alias_items)
            matched_by_table["manifest_components"] = m_matched

        sandbox_cmp = data.get("sandbox_comparison")
        if isinstance(sandbox_cmp, dict) and isinstance(
            sandbox_cmp.get("exported_components_sandbox"), dict
        ):
            sb_raw = sandbox_cmp["exported_components_sandbox"]
            sb_matched: dict[str, list[dict[str, Any]]] = {}
            for kind in active_kinds:
                items = _filter_component_list(
                    list(sb_raw.get(kind) or ()),
                    exported_only=effective_exported_only,
                    unprotected_only=unprotected_only,
                    needle_low=needle_low,
                    assume_exported=True,
                    prioritize_unprotected=prioritize_unprotected,
                )
                sb_matched[kind] = items
                primary_matched_counts.setdefault(kind, len(items))
            matched_by_table["sandbox_exported"] = sb_matched

        resolver_comps = data.get("resolver_components")
        if isinstance(resolver_comps, dict):
            r_matched: dict[str, list[dict[str, Any]]] = {}
            for kind in active_kinds:
                items = _filter_component_list(
                    list(resolver_comps.get(kind) or ()),
                    exported_only=False,
                    unprotected_only=False,
                    needle_low=needle_low,
                    assume_exported=True,
                )
                r_matched[kind] = items
                primary_matched_counts.setdefault(kind, len(items))
            matched_by_table["resolver_components"] = r_matched

    raw_deeplinks = [
        row
        for row in (data.get("deeplinks") or ())
        if _row_matches_needle(row, needle_low)
    ] if isinstance(data.get("deeplinks"), list) else None

    def _build_candidate(
        per_kind_cap: int,
        *,
        drop_redundant_tables: bool,
        max_filters_per_comp: int | None,
        deeplink_cap: int,
    ) -> dict[str, Any]:
        cand = dict(data)
        cand["summary_counts"] = summary_counts
        returned_counts: dict[str, int] = {}
        has_more: dict[str, bool] = {}

        def _slice_items(items: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
            sliced = items[offset : offset + per_kind_cap]
            if max_filters_per_comp is not None:
                sliced = [_trim_component_filters(c, max_filters_per_comp) for c in sliced]
            return sliced, (offset + len(sliced)) < len(items)

        if mode_kind == "vis_package":
            for kind in KINDS:
                if kind not in active_kind_set:
                    cand.pop(kind, None)
                    continue
                items = matched_by_table["vis"].get(kind, [])
                sliced, more = _slice_items(items)
                cand[kind] = sliced
                returned_counts[kind] = len(sliced)
                has_more[kind] = more
        else:
            has_manifest_table = "manifest_components" in matched_by_table
            if has_manifest_table:
                m_out: dict[str, list[dict[str, Any]]] = {}
                for k, items in matched_by_table["manifest_components"].items():
                    sliced, more = _slice_items(items)
                    m_out[k] = sliced
                    returned_counts[k] = len(sliced)
                    has_more[k] = more
                cand["manifest_components"] = m_out

            if "sandbox_exported" in matched_by_table:
                sb_cmp = dict(cand.get("sandbox_comparison") or {})
                if drop_redundant_tables and has_manifest_table:
                    sb_cmp.pop("exported_components_sandbox", None)
                    sb_cmp["exported_components_omitted_in_compact_view"] = True
                else:
                    sb_out: dict[str, list[dict[str, Any]]] = {}
                    for k, items in matched_by_table["sandbox_exported"].items():
                        sliced, more = _slice_items(items)
                        sb_out[k] = sliced
                        returned_counts.setdefault(k, len(sliced))
                        has_more.setdefault(k, more)
                    sb_cmp["exported_components_sandbox"] = sb_out
                cand["sandbox_comparison"] = sb_cmp

            if "resolver_components" in matched_by_table:
                if drop_redundant_tables and has_manifest_table:
                    cand.pop("resolver_components", None)
                else:
                    r_out: dict[str, list[dict[str, Any]]] = {}
                    for k, items in matched_by_table["resolver_components"].items():
                        sliced, more = _slice_items(items)
                        r_out[k] = sliced
                        returned_counts.setdefault(k, len(sliced))
                        has_more.setdefault(k, more)
                    cand["resolver_components"] = r_out

            if raw_deeplinks is not None:
                if selected_kinds is not None and "activities" not in active_kind_set:
                    cand.pop("deeplinks", None)
                else:
                    dl_slice = raw_deeplinks[offset : offset + deeplink_cap]
                    cand["deeplinks"] = dl_slice
                    returned_counts["deeplinks"] = len(dl_slice)
                    has_more["deeplinks"] = (offset + len(dl_slice)) < len(raw_deeplinks)

            if selected_kinds is not None and "providers" not in active_kind_set:
                for prov_only_key in (
                    "path_permissions",
                    "file_provider_paths",
                    "content_provider_authorities",
                ):
                    cand.pop(prov_only_key, None)
            elif needle_low:
                for keep_key in ("path_permissions", "file_provider_paths"):
                    if isinstance(cand.get(keep_key), list):
                        cand[keep_key] = [
                            r for r in cand[keep_key] if _row_matches_needle(r, needle_low)
                        ]

        cand["compaction"] = {
            "auto_compacted": auto_compacted,
            "exported_only_applied": effective_exported_only,
            "prioritized_unprotected": prioritize_unprotected,
            "unprotected_only": unprotected_only,
            "kinds": active_kinds,
            "filter_str": filter_str,
            "offset": offset,
            "requested_limit": limit,
            "effective_limit": per_kind_cap,
            "limit": per_kind_cap,
            "budget_narrowed": per_kind_cap < limit,
            "matched_counts": primary_matched_counts,
            "returned_counts": returned_counts,
            "has_more": has_more,
            "drill_down_hint": (
                "Advance pages with offset=<offset + returned_counts[kind]> (keeping exported_only "
                "unchanged for a stable cursor, or pass exported_only=False to include non-exported "
                "components); narrow further with kinds, unprotected_only=True, or filter_str."
            ),
        }
        return {**payload, "data": cand}

    first = _build_candidate(
        limit,
        drop_redundant_tables=False,
        max_filters_per_comp=None,
        deeplink_cap=limit,
    )
    if len(_compact_json(first)) <= _RECON_TARGET_BUDGET_CHARS:
        return first

    for cap_step, flt_cap, dl_cap in (
        (min(limit, 50), 5, min(limit, 25)),
        (min(limit, 25), 3, min(limit, 20)),
        (min(limit, 15), 2, min(limit, 12)),
        (min(limit, 10), 1, min(limit, 8)),
        (min(limit, 6), 1, min(limit, 5)),
    ):
        attempt = _build_candidate(
            max(1, cap_step),
            drop_redundant_tables=True,
            max_filters_per_comp=flt_cap,
            deeplink_cap=max(1, dl_cap),
        )
        if len(_compact_json(attempt)) <= _RECON_TARGET_BUDGET_CHARS:
            return attempt

    return attempt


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
        return _filter_and_compact_recon_surface(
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
        return _filter_and_compact_recon_surface(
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
        )
    raise AssertionError("unreachable: catdroid_recon mode validated above")
