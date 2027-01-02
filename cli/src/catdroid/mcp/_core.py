"""Shared plumbing for CatDroid MCP tools: server instance, guard decorator, and spec builders.

Every tool module resolves the SDK-facing names (``_session``, ``CatDroidSession``,
``list_devices``, ...) through :mod:`catdroid.mcp.server` at call time so monkeypatching
``catdroid.mcp.server.<name>`` keeps working across the split.
"""

from __future__ import annotations

import functools
import inspect
import threading
from typing import Any, Callable

try:  # mcp >= 2.0 renamed FastMCP to MCPServer (mcp.server.mcpserver)
    from mcp.server.fastmcp import FastMCP as _MCPServer
except ImportError:  # pragma: no cover - exercised with mcp 2.x installed
    from mcp.server.mcpserver import MCPServer as _MCPServer

from catdroid.adb import AdbError
from catdroid.dex import DexCompileError
from catdroid.mcp.budget import truncate_for_llm
from catdroid.protocol import ProtocolError, format_tool_error, parse_parcel_arg
from catdroid.sdk import CatDroidSession

_TOOL_SUPPORTS_STRUCTURED_OUTPUT = (
    "structured_output" in inspect.signature(_MCPServer.tool).parameters
)


class _CompactMCPServer(_MCPServer):
    """Default structured_output=False to avoid emitting duplicate JSON in both text and structuredContent."""

    def tool(self, *args: Any, **kwargs: Any) -> Any:
        if _TOOL_SUPPORTS_STRUCTURED_OUTPUT:
            kwargs.setdefault("structured_output", False)
        return super().tool(*args, **kwargs)


mcp_server = _CompactMCPServer(
    "catdroid",
    instructions=(
        "CatDroid probes Android IPC/Binder/sockets/DEX from a real third-party app sandbox "
        "(zero-permission by default; reusable target_sdk=29 universal/permbox/normal-all probes "
        "and TTL-backed zero-reinstall Permission Leases via catdroid_spawn/catdroid_perm) plus "
        "host-side ADB observation and UI automation. "
        "16 orthogonal tools map 1:1 onto subsystems: "
        "catdroid_devices, catdroid_device (install_apk/uninstall_apk/unlock/lock_state), "
        "catdroid_spawn (spawn/despawn/reconcile), catdroid_perm (incl. lease_* & reset), "
        "catdroid_recon, catdroid_ui (confirm/dump/tap/wait/swipe/key/text/screenshot), "
        "catdroid_activity/broadcast/provider/service/binder/socket/sink_bait, catdroid_dex_run, "
        "catdroid_campaign (sweep/diff/deeplinks/provider_audit/batch/report), and "
        "catdroid_demo (schema/validate/run). Read-only MCP resources expose catdroid://devices, "
        "catdroid://presets, and catdroid://probes for cheap state inspection. "
        "Interpreting results: ok=false means a tool/protocol error; ok=true with "
        "outcome in {allowed, denied, target_exception, target_died, timeout, not_found} "
        "is a probe result."
    ),
)

_HANDLED_ERRORS = (AdbError, ProtocolError, DexCompileError, ValueError, KeyError)
_DEFAULT_PKG = "dev.catdroid.agent"
_COMPACT_PERM_THRESHOLD = 25
_ACTIVE_SESSIONS = threading.local()


def _track_session(session: Any) -> Any:
    """Register a session created inside a ``_guard`` call so its socket closes on exit."""
    stack = getattr(_ACTIVE_SESSIONS, "stack", None)
    if stack:
        stack[-1].append(session)
    return session


def _compact_perm_list(
    mapping: dict[str, Any],
    key: str,
    *,
    threshold: int = _COMPACT_PERM_THRESHOLD,
) -> bool:
    val = mapping.get(key)
    if isinstance(val, list) and len(val) > threshold:
        mapping.pop(key)
        mapping[f"{key}_count"] = len(val)
        return True
    return False


def _compact_mapping_permissions(
    mapping: Any,
    keys: tuple[str, ...] = ("permissions",),
    *,
    threshold: int = _COMPACT_PERM_THRESHOLD,
) -> Any:
    if not isinstance(mapping, dict):
        return mapping
    out = dict(mapping)
    compacted = False
    for key in keys:
        if _compact_perm_list(out, key, threshold=threshold):
            compacted = True
    if compacted:
        out["permissions_compacted"] = True
    return out


def _compact_probe_record(
    record: Any,
    *,
    threshold: int = _COMPACT_PERM_THRESHOLD,
) -> Any:
    if not isinstance(record, dict):
        return record
    out = _compact_mapping_permissions(record, ("permissions",), threshold=threshold)
    if isinstance(out.get("manifest_spec"), dict):
        out["manifest_spec"] = _compact_mapping_permissions(
            out["manifest_spec"], ("permissions",), threshold=threshold
        )
    return out


def _guard(fn: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
    """Convert any tool failure into canonical error JSON, close tracked sessions, and bound size."""

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
        stack = getattr(_ACTIVE_SESSIONS, "stack", None)
        if stack is None:
            stack = []
            _ACTIVE_SESSIONS.stack = stack
        bucket: list[Any] = []
        stack.append(bucket)
        try:
            payload = fn(*args, **kwargs)
        except _HANDLED_ERRORS as exc:
            payload = format_tool_error(exc)
        except Exception as exc:  # noqa: BLE001 - MCP servers must never die on one tool call
            payload = format_tool_error(exc)
        finally:
            stack.pop()
            for sess in bucket:
                close_fn = getattr(sess, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:  # noqa: BLE001 - never mask tool result during cleanup
                        pass
        return truncate_for_llm(payload)

    return wrapper


def _session(
    serial: str | None,
    alias: str | None,
    pkg: str | None = None,
    *,
    timeout_s: float = 10.0,
    user_id: int | None = None,
    observe_delay_ms: int = 0,
    observe_filters: list[str] | None = None,
) -> CatDroidSession:
    """Build a probe session; ``CatDroidSession`` is resolved through the facade for monkeypatching.

    Optional kwargs (``user_id``, ``observe_delay_ms``, ``observe_filters``) are forwarded only
    when set so older test doubles keep accepting the call unchanged.
    """
    import catdroid.mcp.server as _srv_mod

    kwargs: dict[str, Any] = {
        "serial": serial,
        "pkg": pkg,
        "alias": alias,
        "timeout_s": timeout_s,
    }
    if user_id is not None:
        kwargs["user_id"] = user_id
    if observe_delay_ms > 0:
        kwargs["observe_delay_ms"] = int(observe_delay_ms)
    if observe_filters:
        kwargs["observe_filters"] = list(observe_filters)
    return _track_session(_srv_mod.CatDroidSession(**kwargs))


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
