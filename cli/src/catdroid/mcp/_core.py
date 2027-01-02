"""Shared plumbing for CatDroid MCP tools: server instance, guard decorator, and spec builders.

Every tool module resolves the SDK-facing names (``_session``, ``CatDroidSession``,
``list_devices``, ...) through :mod:`catdroid.mcp.server` at call time so monkeypatching
``catdroid.mcp.server.<name>`` keeps working across the split.

``_CompactMCPServer`` enforces strict argument validation (``extra="forbid"`` /
``additionalProperties: false``), strips redundant auto-generated ``title`` keys from
``tools/list`` schemas, converts Pydantic ``ValidationError`` failures into canonical
``ERR_INVALID_ARGS`` JSON envelopes, and serializes tool ``dict`` outputs as single-line
compact JSON at the MCP wire boundary while keeping direct Python calls returning ``dict``.
"""

from __future__ import annotations

import difflib
import functools
import importlib.metadata
import inspect
import json
import threading
from typing import Any, Callable

try:  # mcp >= 2.0 renamed FastMCP to MCPServer (mcp.server.mcpserver)
    from mcp.server.fastmcp import FastMCP as _MCPServer
except ImportError:  # pragma: no cover - exercised with mcp 2.x installed
    from mcp.server.mcpserver import MCPServer as _MCPServer

try:
    from mcp.types import CallToolResult, TextContent
except ImportError:  # pragma: no cover - fallback for standalone mcp_types
    from mcp_types import CallToolResult, TextContent

from pydantic import ConfigDict, ValidationError, create_model

import catdroid as _catdroid_pkg
from catdroid.adb import AdbError
from catdroid.dex import DexCompileError
from catdroid.mcp.budget import truncate_for_llm
from catdroid.protocol import ProtocolError, format_tool_error, parse_parcel_arg
from catdroid.sdk import CatDroidSession

_TOOL_SUPPORTS_STRUCTURED_OUTPUT = (
    "structured_output" in inspect.signature(_MCPServer.tool).parameters
)
_INIT_SUPPORTS_VERSION = "version" in inspect.signature(_MCPServer.__init__).parameters


def _resolve_server_version() -> str:
    ver = getattr(_catdroid_pkg, "__version__", "") or ""
    if not ver:
        try:
            ver = importlib.metadata.version("catdroid")
        except importlib.metadata.PackageNotFoundError:  # pragma: no cover
            ver = "0.1.0"
    return ver


def _compact_json(payload: Any) -> str:
    """Serialize a tool or resource payload as compact single-line JSON."""
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)


def _strip_schema_titles(node: Any) -> Any:
    """Strip redundant Pydantic-generated ``title`` metadata from JSON Schema nodes.

    Property names inside ``properties`` and type keys inside ``$defs`` are preserved so an
    actual tool parameter named ``title`` (such as on ``catdroid_campaign``) is never removed.
    """
    if isinstance(node, list):
        return [_strip_schema_titles(item) for item in node]
    if not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    for key, value in node.items():
        if key == "title" and isinstance(value, str):
            continue
        if key in ("properties", "$defs", "definitions") and isinstance(value, dict):
            out[key] = {
                prop_name: _strip_schema_titles(prop_schema)
                for prop_name, prop_schema in value.items()
            }
        else:
            out[key] = _strip_schema_titles(value)
    return out


def _harden_tool(tool: Any) -> None:
    """Enforce ``extra='forbid'`` on a registered tool's argument model and clean its JSON Schema."""
    fm = getattr(tool, "fn_metadata", None)
    arg_model = getattr(fm, "arg_model", None) if fm is not None else None
    if arg_model is not None and isinstance(arg_model, type):
        base_cfg = dict(getattr(arg_model, "model_config", {}) or {})
        if base_cfg.get("extra") != "forbid":
            strict_cfg = ConfigDict(**{**base_cfg, "extra": "forbid"})
            strict_model = create_model(
                arg_model.__name__,
                __base__=arg_model,
                __config__=strict_cfg,
            )
            fm.arg_model = strict_model
            arg_model = strict_model
        raw_schema = arg_model.model_json_schema(by_alias=True)
    else:
        raw_schema = getattr(tool, "parameters", None)
    if isinstance(raw_schema, dict) and hasattr(tool, "parameters"):
        tool.parameters = _strip_schema_titles(raw_schema)


# High-frequency parameter alias hints checked before difflib so e.g. 'package' suggests
# 'target_pkg' (the target app) rather than 'pkg' (the CatDroid probe) on recon/IPC tools.
_PARAM_ALIAS_HINTS: dict[str, tuple[str, ...]] = {
    "package": ("target_pkg", "ui_package", "pkg"),
    "package_name": ("target_pkg", "pkg"),
    "target_package": ("target_pkg",),
    "target": ("target_pkg", "out_dir"),
    "app": ("target_pkg",),
    "perm": ("permissions",),
    "perms": ("permissions",),
    "permission": ("permissions", "receiver_permission"),
    "preset": ("perm_presets", "presets"),
    "perm_preset": ("perm_presets", "presets"),
    "filter": ("filter_str", "observe_filters", "name_filter"),
    "op": ("operation", "action", "mode", "diff_op"),
    "action": ("operation", "mode"),
    "operation": ("action", "mode"),
    "mode": ("action", "operation", "diff_mode"),
    "user": ("user_id",),
    "timeout": ("timeout_s", "timeout_ms", "install_timeout"),
    "out": ("output_path", "out_dir"),
    "output": ("output_path", "out_dir"),
    "vars": ("variables",),
    "var": ("variables",),
    "process": ("process_name",),
    "launch": ("launch_activities",),
}


def _suggest_parameter(bad_key: str, valid_fields: tuple[str, ...]) -> str | None:
    valid_set = set(valid_fields)
    normalized = bad_key.strip().lower().replace("-", "_")
    if normalized in valid_set and normalized != bad_key:
        return normalized
    for candidate in _PARAM_ALIAS_HINTS.get(normalized, ()):
        if candidate in valid_set and candidate != bad_key:
            return candidate
    close = difflib.get_close_matches(bad_key, valid_fields, n=1, cutoff=0.6)
    return close[0] if close else None


def _format_validation_error(
    tool_name: str,
    exc: ValidationError,
    *,
    valid_fields: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Convert a Pydantic argument ``ValidationError`` into canonical ``ERR_INVALID_ARGS`` JSON."""
    summaries: list[str] = []
    structured_errors: list[dict[str, Any]] = []
    for err in exc.errors(include_url=False):
        loc_parts = [str(part) for part in err.get("loc", ())]
        field = ".".join(loc_parts) or "<root>"
        err_type = str(err.get("type") or "validation_error")
        msg = str(err.get("msg") or "Invalid value")
        entry: dict[str, Any] = {"field": field, "type": err_type, "message": msg}
        if err_type == "extra_forbidden" and loc_parts:
            bad_key = loc_parts[0]
            suggestion = _suggest_parameter(bad_key, valid_fields)
            hint = f" (did you mean {suggestion!r}?)" if suggestion else ""
            if suggestion:
                entry["did_you_mean"] = suggestion
            summaries.append(f"unknown parameter {bad_key!r}{hint}")
        else:
            summaries.append(f"{field}: {msg}")
        structured_errors.append(entry)
    joined = "; ".join(summaries) if summaries else "invalid tool arguments"
    return {
        "id": None,
        "type": "result",
        "ok": False,
        "outcome": "error",
        "epoch": None,
        "pid": None,
        "duration_ms": 0,
        "data": None,
        "error": {
            "code": "ERR_INVALID_ARGS",
            "message": f"Invalid arguments for {tool_name}: {joined}",
            "type": "ValidationError",
            "details": {
                "tool": tool_name,
                "errors": structured_errors,
            },
        },
    }


class _CompactMCPServer(_MCPServer):
    """Strict, token-lean MCP server wrapper preserving Python ``dict`` tool returns."""

    def add_tool(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        if _TOOL_SUPPORTS_STRUCTURED_OUTPUT:
            kwargs.setdefault("structured_output", False)
        res = super().add_tool(fn, *args, **kwargs)
        tool_name = kwargs.get("name") or (
            args[0] if args and isinstance(args[0], str) else fn.__name__
        )
        tool = self._tool_manager.get_tool(tool_name)
        if tool is not None:
            _harden_tool(tool)
        return res

    def tool(self, *args: Any, **kwargs: Any) -> Any:
        if _TOOL_SUPPORTS_STRUCTURED_OUTPUT:
            kwargs.setdefault("structured_output", False)
        decorator = super().tool(*args, **kwargs)

        def _wrapped(fn: Callable[..., Any]) -> Any:
            out = decorator(fn)
            tool_name = kwargs.get("name") or (
                args[0] if args and isinstance(args[0], str) else fn.__name__
            )
            tool = self._tool_manager.get_tool(tool_name)
            if tool is not None:
                _harden_tool(tool)
            return out

        return _wrapped

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Any = None,
    ) -> Any:
        tool = self._tool_manager.get_tool(name)
        if tool is None:
            return await super().call_tool(name, arguments, context)

        if context is None and hasattr(self, "_subscriptions"):
            try:
                from mcp.server.mcpserver.context import Context

                context = Context(mcp_server=self, subscriptions=self._subscriptions)
            except ImportError:  # pragma: no cover - older FastMCP fallback
                context = None

        try:
            raw = await self._tool_manager.call_tool(
                name, arguments or {}, context, convert_result=False
            )
        except Exception as exc:
            val_err = (
                exc
                if isinstance(exc, ValidationError)
                else (exc.__cause__ if isinstance(exc.__cause__, ValidationError) else None)
            )
            if val_err is not None:
                arg_model = getattr(getattr(tool, "fn_metadata", None), "arg_model", None)
                valid_fields = (
                    tuple(
                        field.alias or fname
                        for fname, field in getattr(arg_model, "model_fields", {}).items()
                    )
                    if arg_model is not None
                    else ()
                )
                payload = truncate_for_llm(
                    _format_validation_error(name, val_err, valid_fields=valid_fields)
                )
                return CallToolResult(
                    content=[TextContent(type="text", text=_compact_json(payload))]
                )
            raise

        if isinstance(raw, dict):
            return CallToolResult(
                content=[TextContent(type="text", text=_compact_json(raw))]
            )
        return tool.fn_metadata.convert_result(raw)


_SERVER_VERSION = _resolve_server_version()
_SERVER_KWARGS: dict[str, Any] = {"version": _SERVER_VERSION} if _INIT_SUPPORTS_VERSION else {}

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
        "Interpreting results: ok=false means a tool/protocol error (outcome='environment_blocked' "
        "when blocked by lockscreen/AOD/anti-mistouch); ok=true with "
        "outcome in {allowed, denied, target_exception, target_died, timeout, not_found} "
        "is a probe result."
    ),
    **_SERVER_KWARGS,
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
    rows: list[list[Any] | dict[str, Any]] | None,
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
