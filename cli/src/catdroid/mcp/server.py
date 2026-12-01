"""Thin, token-budgeted stdio MCP server exposing CatDroid's probe surface to AI agents.

Design rules:

* **stdout is sacred.** Only the MCP JSON-RPC transport may write to stdout. Every
  diagnostic in this module goes through ``sys.stderr`` (or nowhere at all), so a client
  never sees a stray banner corrupting the protocol stream.
* **Never crash.** Every tool wraps the SDK call and converts exceptions into the canonical
  ``format_tool_error`` JSON payload (``ok: false``) instead of raising.
* **Never flood context.** Every result passes through :func:`truncate_for_llm` first.
* **Orthogonal tools.** Twelve high-cohesion tools map 1:1 onto CatDroid modules.
"""

from __future__ import annotations

import functools
from typing import Any, Callable

try:  # mcp >= 2.0 renamed FastMCP to MCPServer (mcp.server.mcpserver)
    from mcp.server.fastmcp import FastMCP as _MCPServer
except ImportError:  # pragma: no cover - exercised with mcp 2.x installed
    from mcp.server.mcpserver import MCPServer as _MCPServer

from catdroid.adb import AdbError, list_devices
from catdroid.dex import DexCompileError
from catdroid.mcp.budget import truncate_for_llm
from catdroid.protocol import ProtocolError, format_tool_error, parse_parcel_arg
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

mcp_server = _MCPServer(
    "catdroid",
    instructions=(
        "CatDroid probes Android IPC/Binder/sockets/DEX from a real third-party app sandbox "
        "(zero-permission by default, with composable runtime/Manifest permissions via "
        "catdroid_spawn/catdroid_perm) plus host-side ADB observation and UI auto-confirmation. "
        "Typical loop: catdroid_devices -> catdroid_spawn -> catdroid_perm (optional) -> "
        "catdroid_recon(surface) -> catdroid_activity/broadcast/provider/service/binder/socket/"
        "sink_bait -> catdroid_dex_run -> catdroid_spawn(action='despawn'). "
        "Interpreting results: ok=false means a tool/protocol error; ok=true with "
        "outcome in {allowed, denied, target_exception, target_died, timeout, not_found} "
        "is a probe result."
    ),
)

_HANDLED_ERRORS = (AdbError, ProtocolError, DexCompileError, ValueError, KeyError)
_DEFAULT_PKG = "dev.catdroid.agent"


def _guard(fn: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
    """Convert any tool failure into canonical error JSON and bound the result size."""

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            payload = fn(*args, **kwargs)
        except _HANDLED_ERRORS as exc:
            payload = format_tool_error(exc)
        except Exception as exc:  # noqa: BLE001 - MCP servers must never die on one tool call
            payload = format_tool_error(exc)
        return truncate_for_llm(payload)

    return wrapper


def _session(
    serial: str | None,
    alias: str | None,
    pkg: str | None = None,
    *,
    timeout_s: float = 10.0,
) -> CatDroidSession:
    return CatDroidSession(serial=serial, pkg=pkg, alias=alias, timeout_s=timeout_s)


def _intent_spec(
    *,
    action: str = "",
    data_uri: str = "",
    mime_type: str = "",
    categories: list[str] | None = None,
    target_pkg: str = "",
    component: str = "",
    flags: list[str] | None = None,
    extras: dict[str, Any] | None = None,
    clip_uris: list[str] | None = None,
) -> dict[str, Any]:
    spec: dict[str, Any] = {}
    if action:
        spec["action"] = action
    if data_uri:
        spec["data_uri"] = data_uri
    if mime_type:
        spec["mime_type"] = mime_type
    if categories:
        spec["categories"] = list(categories)
    if target_pkg:
        spec["package"] = target_pkg
    if component:
        spec["component"] = component
    if flags:
        spec["flags"] = list(flags)
    if extras:
        spec["extras"] = dict(extras)
    if clip_uris:
        spec["clip_data_uris"] = list(clip_uris)
    return spec


def _parcel_args(raw: list[Any] | None) -> list[dict[str, Any]] | None:
    if raw is None:
        return None
    parsed: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, str):
            parsed.append(parse_parcel_arg(item))
        elif isinstance(item, dict) and item.get("t"):
            parsed.append(dict(item))
        else:
            raise ValueError(
                "binder args must be typed dicts like {'t':'str','v':'x'} "
                "or shorthand strings like 's:x', 'i32:1', 'token:android.app.IActivityManager'"
            )
    return parsed


def _bait_rows(
    rows: list[list[Any]] | None,
    columns: list[str] | None,
) -> list[dict[str, Any]] | None:
    if not rows:
        return None
    out: list[dict[str, Any]] = []
    for row in rows:
        if isinstance(row, dict):
            out.append(dict(row))
            continue
        if not isinstance(row, (list, tuple)):
            raise ValueError("sink_bait rows must be JSON objects or arrays")
        if not columns:
            raise ValueError("array rows require columns")
        if len(row) != len(columns):
            raise ValueError("each row must match the columns length")
        out.append(dict(zip(columns, row)))
    return out


# ---------------------------------------------------------------------------
# 1. Devices / doctor
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_devices",
    description=(
        "List online Android devices with model/Android/SDK details and installed CatDroid "
        "probe instances. include_doctor=true also returns the host toolchain (adb, javac, d8, "
        "android.jar) and bundled agent DEX status."
    ),
)
@_guard
def catdroid_devices(include_doctor: bool = False) -> dict[str, Any]:
    devices = [record.to_dict() for record in list_devices()]
    payload: dict[str, Any] = {
        "ok": True,
        "outcome": "allowed",
        "count": len(devices),
        "devices": devices,
    }
    if include_doctor:
        toolchain = inspect_toolchain()
        payload["toolchain"] = toolchain.to_dict()
        payload["agent_dex_bytes"] = len(load_agent_dex())
        payload["ok"] = toolchain.adb is not None and payload["agent_dex_bytes"] > 0
        payload["outcome"] = "allowed" if payload["ok"] else "error"
    return payload


# ---------------------------------------------------------------------------
# 2. Spawn / despawn
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_spawn",
    description=(
        "action='spawn' synthesizes a morphed probe APK in pure Python (binary AXML manifest + "
        "APK Signature v2), installs it (with optional UI auto-confirm and runtime grants), and "
        "verifies wakeup ping. action='install_apk' installs an existing local APK file at "
        "apk_path. action='despawn' uninstalls the probe and cleans up forwards/local state."
    ),
)
@_guard
def catdroid_spawn(
    action: str = "spawn",
    serial: str | None = None,
    alias: str = "default",
    pkg: str = _DEFAULT_PKG,
    target_sdk: int = 35,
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
    debuggable: bool = False,
    fresh_key: bool = False,
    grant_permissions: bool = False,
    auto_confirm: bool = True,
    reinstall_on_conflict: bool | None = None,
    apk_path: str | None = None,
    bypass_low_target_sdk: bool | None = None,
    install_timeout: float = 35.0,
) -> dict[str, Any]:
    op = (action or "").strip().lower()
    if op == "spawn":
        resolved_perms = resolve_permissions(permissions, perm_presets)
        spec = ManifestSpec(
            package_name=pkg,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            debuggable=debuggable,
            permissions=resolved_perms,
            custom_permissions=[parse_custom_permission_spec(p) for p in custom_permissions or []],
            queries_packages=list(queries_packages or []),
            queries_actions=list(queries_actions or []),
            queries_authorities=list(queries_authorities or []),
            meta_data=[parse_meta_data_spec(m) for m in meta_data or []],
            activity_filters=[
                parse_intent_filter_spec(f, default_category=True) for f in activity_filters or []
            ],
            receiver_filters=[
                parse_intent_filter_spec(f, default_category=False) for f in receiver_filters or []
            ],
            service_filters=[
                parse_intent_filter_spec(f, default_category=False) for f in service_filters or []
            ],
            sink_authority=authority,
        )
        session = CatDroidSession(serial=serial, pkg=spec.package_name)
        return session.spawn(
            spec,
            alias=alias,
            fresh_key=fresh_key,
            bypass_low_target_sdk=bypass_low_target_sdk,
            grant_permissions=grant_permissions,
            auto_confirm=auto_confirm,
            reinstall_on_conflict=True if reinstall_on_conflict is None else reinstall_on_conflict,
            install_timeout=install_timeout,
        )

    if op == "install_apk":
        if not apk_path:
            raise ValueError("apk_path is required when action='install_apk'")
        explicit_pkg = pkg if pkg and pkg != _DEFAULT_PKG else None
        session = CatDroidSession(serial=serial)
        return session.install_apk(
            apk_path,
            package_name=explicit_pkg,
            bypass_low_target_sdk=bypass_low_target_sdk,
            grant_permissions=grant_permissions,
            reinstall_on_conflict=bool(reinstall_on_conflict) if reinstall_on_conflict is not None else False,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )

    if op == "despawn":
        # Treat the stock package name as "unspecified" so alias-based state cleanup works.
        explicit_pkg = pkg if pkg and pkg != _DEFAULT_PKG else None
        session = CatDroidSession(serial=serial, pkg=explicit_pkg, alias=alias)
        return session.despawn(alias=alias, pkg=explicit_pkg)

    raise ValueError("catdroid_spawn action must be 'spawn', 'install_apk', or 'despawn'")


# ---------------------------------------------------------------------------
# 2b. Dynamic composable permissions
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_perm",
    description=(
        "Dynamically inspect, combine, grant, revoke, and request permissions on the probe. "
        "action='presets' lists built-in composable presets; 'status' shows live declared/granted/"
        "denied/AppOps state; 'grant' grants permissions/presets (hot pm grant/appops, auto-morphing "
        "Manifest when undeclared if auto_morph=true); 'revoke' revokes runtime/AppOps or strips "
        "install-time permissions via Manifest morph; 'set' converges onto an exact combination; "
        "'request' triggers real Activity.requestPermissions() via TrampolineActivity."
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
    op = (action or "").strip().lower()
    if op == "presets":
        return CatDroidSession.perm_presets()

    session = _session(serial, alias, pkg, timeout_s=timeout_s)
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
        "catdroid_perm action must be 'presets', 'status', 'grant', 'revoke', 'set', or 'request'"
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
        "host dumpsys metadata with the sandbox visibility diff for one package."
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
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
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

    session = _session(serial, alias, pkg)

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
        return session.surface(probe_pkg, with_agent=with_agent)
    raise AssertionError("unreachable: catdroid_recon mode validated above")


# ---------------------------------------------------------------------------
# 4. Activity
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_activity",
    description=(
        "Launch an Activity from the zero-permission sandbox. mode='trampoline' (default) uses "
        "the two-phase translucent BAL-bypass with optional for_result/auto_read_uri; "
        "mode='direct' calls startActivity from the probe. Returns outcome denied/not_found "
        "with the target's exception details instead of raising."
    ),
)
@_guard
def catdroid_activity(
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    action: str = "",
    data_uri: str = "",
    mime_type: str = "",
    categories: list[str] | None = None,
    target_pkg: str = "",
    component: str = "",
    flags: list[str] | None = None,
    extras: dict[str, Any] | None = None,
    clip_uris: list[str] | None = None,
    mode: str = "trampoline",
    for_result: bool = False,
    auto_read_uri: bool = False,
    max_uri_bytes: int = 65536,
    timeout_s: float = 10.0,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    spec = _intent_spec(
        action=action,
        data_uri=data_uri,
        mime_type=mime_type,
        categories=categories,
        target_pkg=target_pkg,
        component=component,
        flags=flags,
        extras=extras,
        clip_uris=clip_uris,
    )
    return _session(serial, alias, pkg, timeout_s=timeout_s).activity_start(
        spec,
        mode=mode,
        for_result=for_result,
        auto_read_uri=auto_read_uri,
        max_uri_bytes=max_uri_bytes,
        timeout_s=timeout_s,
        observe=observe,
        observe_pkg=observe_pkg,
    )


# ---------------------------------------------------------------------------
# 5. Broadcast
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_broadcast",
    description=(
        "operation='send' sends a normal or ordered broadcast from the probe (optionally "
        "requiring receiver_permission and capturing ordered results). operation='listen' "
        "registers a dynamic receiver for actions/schemes and streams captured events for "
        "duration_ms, up to max_events."
    ),
)
@_guard
def catdroid_broadcast(
    operation: str = "send",
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    action: str = "",
    actions: list[str] | None = None,
    data_uri: str = "",
    mime_type: str = "",
    target_pkg: str = "",
    component: str = "",
    extras: dict[str, Any] | None = None,
    receiver_permission: str = "",
    ordered: bool = False,
    schemes: list[str] | None = None,
    duration_ms: int = 5000,
    max_events: int = 20,
    exported: bool = True,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    op = (operation or "").strip().lower()
    session = _session(
        serial,
        alias,
        pkg,
        timeout_s=max(10.0, duration_ms / 1000.0 + 10.0),
    )

    if op == "send":
        spec = _intent_spec(
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            target_pkg=target_pkg,
            component=component,
            extras=extras,
        )
        if not spec:
            raise ValueError("catdroid_broadcast operation='send' requires an action/component/intent")
        return session.broadcast_send(
            spec,
            ordered=ordered,
            receiver_permission=receiver_permission,
            timeout_ms=duration_ms,
            observe=observe,
            observe_pkg=observe_pkg,
        )

    if op == "listen":
        wanted = list(actions or [])
        if action and action not in wanted:
            wanted.insert(0, action)
        if not wanted:
            raise ValueError("catdroid_broadcast operation='listen' requires action or actions")
        return session.broadcast_listen(
            actions=wanted,
            schemes=list(schemes or []),
            categories=[],
            exported=exported,
            duration_ms=duration_ms,
            max_events=max_events,
            observe=observe,
            observe_pkg=observe_pkg,
        )

    raise ValueError("catdroid_broadcast operation must be 'send' or 'listen'")


# ---------------------------------------------------------------------------
# 6. ContentProvider
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_provider",
    description=(
        "ContentProvider operations from the sandbox: query/insert/update/delete/call plus "
        "read/write through openFileDescriptor. Returns rows (bounded by limit), affected "
        "counts, call results, or captured file bytes/hash, with denied outcomes surfaced "
        "as structured data."
    ),
)
@_guard
def catdroid_provider(
    operation: str,
    uri: str = "",
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    authority: str = "",
    projection: list[str] | None = None,
    selection: str | None = None,
    selection_args: list[str] | None = None,
    sort_order: str | None = None,
    limit: int = 50,
    values: dict[str, Any] | None = None,
    method: str = "",
    arg: str | None = None,
    extras: dict[str, Any] | None = None,
    mode: str = "r",
    max_bytes: int = 65536,
    text: str | None = None,
    data_b64: str | None = None,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    op = (operation or "").strip().lower()
    target_uri = uri or (f"content://{authority}" if authority else "")
    if not target_uri:
        raise ValueError("catdroid_provider requires uri or authority")
    session = _session(serial, alias, pkg)

    if op == "query":
        return session.provider_query(
            target_uri,
            projection=list(projection or []),
            selection=selection or "",
            selection_args=list(selection_args or []),
            sort_order=sort_order or "",
            limit=limit,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if op == "insert":
        if values is None:
            raise ValueError("catdroid_provider operation='insert' requires values")
        return session.provider_insert(
            target_uri, dict(values), observe=observe, observe_pkg=observe_pkg
        )
    if op == "update":
        if values is None:
            raise ValueError("catdroid_provider operation='update' requires values")
        return session.provider_update(
            target_uri,
            dict(values),
            selection=selection or "",
            selection_args=list(selection_args or []),
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if op == "delete":
        return session.provider_delete(
            target_uri,
            selection=selection or "",
            selection_args=list(selection_args or []),
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if op == "call":
        if not method:
            raise ValueError("catdroid_provider operation='call' requires method")
        return session.provider_call(
            target_uri,
            method,
            arg=arg or "",
            extras=extras,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if op == "read":
        return session.provider_read(
            target_uri, mode=mode, max_bytes=max_bytes, observe=observe, observe_pkg=observe_pkg
        )
    if op == "write":
        return session.provider_write(
            target_uri,
            text=text,
            data_b64=data_b64,
            mode=mode,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    raise ValueError(
        "catdroid_provider operation must be query, insert, update, delete, call, read, or write"
    )


# ---------------------------------------------------------------------------
# 7. Service / handles
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_service",
    description=(
        "Service operations from the probe: start/stop/bind by Intent, send a Messenger Message "
        "to a cached handle or one-shot bind (msg), and inspect/release live binder and "
        "ServiceConnection handles (handle_list/handle_release)."
    ),
)
@_guard
def catdroid_service(
    operation: str,
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    action: str = "",
    target_pkg: str = "",
    component: str = "",
    extras: dict[str, Any] | None = None,
    handle_id: str = "",
    release_all: bool = False,
    what: int = 0,
    arg1: int = 0,
    arg2: int = 0,
    data: dict[str, Any] | None = None,
    expect_reply: bool = False,
    timeout_s: float = 10.0,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    op = (operation or "").strip().lower()
    session = _session(serial, alias, pkg, timeout_s=timeout_s)

    if op == "handle_list":
        return session.handle_list(observe=observe)
    if op == "handle_release":
        return session.handle_release(
            handle_id=handle_id,
            release_all=release_all,
            observe=observe,
        )

    spec = _intent_spec(action=action, target_pkg=target_pkg, component=component, extras=extras)
    if op == "start":
        return session.service_start(spec, observe=observe, observe_pkg=observe_pkg)
    if op == "stop":
        return session.service_stop(spec, observe=observe, observe_pkg=observe_pkg)
    if op == "bind":
        return session.service_bind(
            spec,
            timeout_ms=int(timeout_s * 1000),
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if op == "msg":
        if not handle_id and not spec:
            raise ValueError("catdroid_service operation='msg' requires handle_id or an Intent spec")
        return session.service_msg(
            handle_id=handle_id,
            intent_spec=spec or None,
            what=what,
            arg1=arg1,
            arg2=arg2,
            data=data,
            expect_reply=expect_reply,
            timeout_ms=int(timeout_s * 1000),
            observe=observe,
            observe_pkg=observe_pkg,
        )
    raise ValueError(
        "catdroid_service operation must be start, stop, bind, msg, handle_list, or handle_release"
    )


# ---------------------------------------------------------------------------
# 8. Binder
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_binder",
    description=(
        "Raw Binder access without root. operation='list' enumerates ServiceManager services "
        "(optionally probing SELinux find reachability); operation='ping' resolves a service or "
        "cached handle and reads its interface descriptor; operation='transact' performs a "
        "declarative Parcel transact with typed args and reply decoding. Args accept typed dicts "
        "{'t','v'} or shorthand strings ('s:x', 'i32:1', 'token:android.app.IActivityManager', "
        "'parcelable:intent:{...}', 'parcel_blob:[...]')."
    ),
)
@_guard
def catdroid_binder(
    operation: str,
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    service: str = "",
    handle_id: str = "",
    filter_str: str = "",
    probe_reachability: bool = False,
    limit: int = 100,
    cache_handle: bool = False,
    code: str = "PING",
    interface_token: str = "",
    auto_token: bool = True,
    args: list[Any] | None = None,
    reply_spec: list[str] | None = None,
    oneway: bool = False,
    read_exception: bool = True,
    max_reply_bytes: int = 4096,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    op = (operation or "").strip().lower()
    session = _session(serial, alias, pkg)

    if op == "list":
        return session.binder_list(
            filter_str=filter_str,
            probe_reachability=probe_reachability,
            limit=limit,
            observe=observe,
        )
    if op == "ping":
        return session.binder_ping(
            service=service,
            handle_id=handle_id,
            cache_handle=cache_handle,
            observe=observe,
        )
    if op == "transact":
        return session.binder_transact(
            service=service,
            handle_id=handle_id,
            code=code,
            interface_token=interface_token,
            auto_token=auto_token,
            args=_parcel_args(args),
            reply_spec=list(reply_spec) if reply_spec is not None else None,
            oneway=oneway,
            read_exception=read_exception,
            max_reply_bytes=max_reply_bytes,
            observe=observe,
        )
    raise ValueError("catdroid_binder operation must be list, ping, or transact")


# ---------------------------------------------------------------------------
# 9. UNIX domain socket
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_socket",
    description=(
        "Connect to an abstract or filesystem UNIX-domain socket from the Java sandbox, "
        "optionally send text/base64, half-close the write side, and capture a bounded reply. "
        "Reveals SELinux/socket-ownership enforcement that adb shell cannot observe."
    ),
)
@_guard
def catdroid_socket(
    address: str,
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    namespace: str = "",
    sock_type: str = "stream",
    send_text: str | None = None,
    send_b64: str | None = None,
    shutdown_output: bool = False,
    read_bytes: int = 4096,
    timeout_ms: int = 2000,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    return _session(serial, alias, pkg).socket_probe(
        address,
        namespace=namespace,
        sock_type=sock_type,
        send_text=send_text,
        send_b64=send_b64,
        shutdown_output=shutdown_output,
        read_bytes=read_bytes,
        timeout_ms=timeout_ms,
        observe=observe,
        observe_pkg=observe_pkg,
    )


# ---------------------------------------------------------------------------
# 10. Sink / bait
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_sink_bait",
    description=(
        "Passive and active interception. sink_events/sink_clear read or clear the probe's "
        "interception ring buffer. bait_provider configures the exported ProbeProvider route "
        "(rows, file payload, MIME, delay, call reply); bait_activity configures the result "
        "Intent returned by ProbeActivity; bait_get/bait_clear inspect or reset the bait."
    ),
)
@_guard
def catdroid_sink_bait(
    operation: str,
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    limit: int = 50,
    since_seq: int = 0,
    component: str = "",
    path: str = "*",
    display_name: str | None = None,
    size: int | None = None,
    mime_type: str | None = None,
    text: str | None = None,
    payload_b64: str | None = None,
    delay_ms: int = 0,
    columns: list[str] | None = None,
    rows: list[list[Any]] | None = None,
    call_reply: dict[str, Any] | None = None,
    result_code: int = -1,
    reply_intent: dict[str, Any] | None = None,
    auto_read_uri: bool = True,
    target: str = "all",
) -> dict[str, Any]:
    op = (operation or "").strip().lower()
    session = _session(serial, alias, pkg)

    if op == "sink_events":
        return session.sink_events(limit=limit, since_seq=since_seq, component=component)
    if op == "sink_clear":
        return session.sink_clear()
    if op == "bait_provider":
        return session.bait_set_provider(
            path=path,
            columns=list(columns or []),
            rows=_bait_rows(rows, columns),
            display_name=display_name,
            size=size,
            text=text,
            payload_b64=payload_b64,
            mime_type=mime_type,
            delay_ms=delay_ms,
            call_reply=call_reply,
        )
    if op == "bait_activity":
        return session.bait_set_activity(
            result_code=max(0, result_code),
            auto_read_uri=auto_read_uri,
            intent_spec=reply_intent,
        )
    if op == "bait_get":
        return session.bait_get()
    if op == "bait_clear":
        return session.bait_clear(target=target)
    raise ValueError(
        "catdroid_sink_bait operation must be sink_events, sink_clear, bait_provider, "
        "bait_activity, bait_get, or bait_clear"
    )


# ---------------------------------------------------------------------------
# 11. In-memory DEX
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_dex_run",
    description=(
        "Compile Java on the host (javac + d8, SHA-256 cached) and execute it inside the probe "
        "from an in-memory DEX via InMemoryDexClassLoader. Provide exactly one of code, file, or "
        "dex_file. Entrypoints may be `public static JSONObject run(Context, JSONObject)` or "
        "`public static JSONObject run(ProbeContext)`. Returns the snippet result, captured "
        "stdout/stderr, logs, and compile metadata."
    ),
)
@_guard
def catdroid_dex_run(
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    code: str | None = None,
    file: str | None = None,
    dex_file: str | None = None,
    class_name: str | None = None,
    method_name: str = "run",
    args: dict[str, Any] | None = None,
    use_cache: bool = True,
    capture_stdout: bool = True,
    exempt_hidden_api: bool = False,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    return _session(serial, alias, pkg).dex_run_java(
        code=code,
        file=file,
        dex_file=dex_file,
        class_name=class_name,
        method_name=method_name,
        args=args,
        use_cache=use_cache,
        capture_stdout=capture_stdout,
        exempt_hidden_api=exempt_hidden_api,
        observe=observe,
        observe_pkg=observe_pkg,
    )


def run_stdio_server() -> None:
    """Run the MCP server over stdio. Never write to stdout outside the transport."""
    mcp_server.run(transport="stdio")