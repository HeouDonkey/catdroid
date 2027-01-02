"""MCP campaign tool + read-only resources: sweeps, diffs, deep links, providers, batch, reports.

:func:`catdroid_campaign` maps onto :mod:`catdroid.campaign` and the SDK campaign mixin. The
three resources expose cheap, read-only state (devices, permission presets, spawned probes) so an
agent can orient itself without spending a full tool call.
"""

from __future__ import annotations

import time
from typing import Any, Literal

from catdroid.mcp._core import (
    _COMPACT_PERM_THRESHOLD,
    _HANDLED_ERRORS,
    _compact_json,
    _compact_mapping_permissions,
    _compact_probe_record,
    _guard,
    mcp_server,
)
from catdroid.mcp.budget import truncate_for_llm
from catdroid.protocol import format_tool_error
from catdroid.sdk import CatDroidSession

_BATCH_LIMIT = 25

_CAMPAIGN_PERM_KEYS: tuple[str, ...] = (
    "permissions",
    "requested_permissions",
    "granted_permissions",
    "declared_permissions",
    "declared",
    "granted",
    "denied",
    "kept_normal_permissions",
    "added_to_manifest",
)

_PUBLIC_OP_ALIASES: dict[str, str] = {
    "env": "env.info",
    "vis_packages": "vis.packages",
    "vis_package": "vis.package",
    "vis_resolve": "vis.resolve",
    "fs": "fs.check",
    "fs_check": "fs.check",
    "binder_list": "binder.list",
    "binder_ping": "binder.ping",
    "binder_inspect": "binder.inspect",
    "binder_invoke": "binder.invoke",
    "binder_transact": "binder.transact",
    "sink_events": "sink.events",
    "sink_clear": "sink.clear",
    "sink_pending_intents": "sink.pending_intents",
    "handle_list": "handle.list",
}


def _resolve_agent_op(
    session: Any,
    op_name: str,
    params: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Map ergonomic public op/param names on real sessions while keeping test doubles verbatim."""
    raw_params = dict(params or {})
    if not isinstance(session, CatDroidSession):
        return op_name, raw_params
    cleaned = op_name.strip()
    resolved = _PUBLIC_OP_ALIASES.get(cleaned, cleaned)
    if resolved in {"vis.packages", "binder.list", "binder.inspect"} and "filter_str" in raw_params:
        raw_params.setdefault("filter", raw_params.pop("filter_str"))
    if resolved in {"vis.package", "vis.resolve"} and "target_pkg" in raw_params:
        raw_params.setdefault("package", raw_params.pop("target_pkg"))
    return resolved, raw_params


def _compact_op_envelope(item: Any) -> Any:
    """Compact oversized permission arrays inside a single agent op or surface/sweep envelope."""
    if not isinstance(item, dict):
        return item
    data = item.get("data")
    if not isinstance(data, dict):
        return item
    compact_data = _compact_mapping_permissions(data, _CAMPAIGN_PERM_KEYS)
    if compact_data == data:
        return item
    return {**item, "data": compact_data}


def _compact_diff_payload(payload: Any, *, include_permissions: bool) -> Any:
    """Compact >25 permission arrays in diff ``left_result``/``right_result`` and ``outcome_diffs``."""
    if include_permissions or not isinstance(payload, dict):
        return payload
    data = payload.get("data")
    if not isinstance(data, dict):
        return payload
    out_data = dict(data)
    changed = False
    for side_key in ("left_result", "right_result"):
        if isinstance(out_data.get(side_key), dict):
            compacted_side = _compact_op_envelope(out_data[side_key])
            if compacted_side is not out_data[side_key]:
                out_data[side_key] = compacted_side
                changed = True

    perm_field_names = {f"data.{k}" for k in _CAMPAIGN_PERM_KEYS}
    raw_diffs = out_data.get("outcome_diffs")
    if isinstance(raw_diffs, list):
        new_diffs: list[Any] = []
        diffs_changed = False
        for entry in raw_diffs:
            if isinstance(entry, dict) and entry.get("field") in perm_field_names:
                new_entry = dict(entry)
                entry_compacted = False
                for side_val_key in ("left", "right"):
                    val = new_entry.get(side_val_key)
                    if isinstance(val, list) and len(val) > _COMPACT_PERM_THRESHOLD:
                        new_entry[side_val_key] = {
                            "count": len(val),
                            "sample": val[:5],
                            "permissions_compacted": True,
                        }
                        entry_compacted = True
                if entry_compacted:
                    new_entry["permissions_compacted"] = True
                    diffs_changed = True
                new_diffs.append(new_entry)
            else:
                new_diffs.append(entry)
        if diffs_changed:
            out_data["outcome_diffs"] = new_diffs
            changed = True

    if not changed:
        return payload
    out_data["permissions_compacted"] = True
    return {**payload, "data": out_data}


def _make_session(
    serial: str | None,
    alias: str | None,
    pkg: str | None,
    user_id: int | None,
    timeout_s: float,
) -> Any:
    """Resolve the session factory through the facade, forwarding ``user_id`` only when set."""
    import catdroid.mcp.server as _srv_mod

    kwargs: dict[str, Any] = {"timeout_s": timeout_s}
    if user_id is not None:
        kwargs["user_id"] = user_id
    return _srv_mod._session(serial, alias, pkg, **kwargs)


def _collect(label: str, fn: Any) -> dict[str, Any]:
    """Run one evidence section without letting a single failure lose the whole report."""
    try:
        result = fn()
        return result if isinstance(result, dict) else {"ok": True, "outcome": "allowed", "data": result}
    except Exception as exc:  # noqa: BLE001 - a missing section must not abort the report
        error = format_tool_error(exc)
        return {
            "ok": False,
            "outcome": error.get("outcome", "error"),
            "data": None,
            "error": error.get("error"),
        }


@mcp_server.tool(
    name="catdroid_campaign",
    description=(
        "Run bounded, defensive campaigns and produce audit evidence. action='sweep' probes every "
        "exported component of target_pkg (kinds/limit/active/launch_activities/include_protected); "
        "action='diff' compares target_pkg across two probe personas (left_*/right_* sessions, "
        "diff_mode surface|sweep|op); action='deeplinks' resolves (and optionally launches) exported "
        "deep-link URIs; action='provider_audit' probes a ContentProvider read/write boundary "
        "(authority_or_uri, paths, check_write); action='batch' runs 1..25 agent ops sequentially on "
        "one keep-alive connection (ops=[{op, params}], stop_on_error); action='report' exports "
        "evidence.json + report.md into out_dir. Unknown actions return ok=false."
    ),
)
@_guard
def catdroid_campaign(
    action: Literal["sweep", "diff", "deeplinks", "provider_audit", "batch", "report"],
    target_pkg: str = "",
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    user_id: int | None = None,
    kinds: list[str] | None = None,
    limit: int = 30,
    active: bool = False,
    launch_activities: bool = False,
    include_protected: bool = False,
    authority_or_uri: str = "",
    paths: list[str] | None = None,
    check_write: bool = False,
    left_alias: str | None = None,
    right_alias: str | None = None,
    left_serial: str | None = None,
    right_serial: str | None = None,
    left_pkg: str | None = None,
    right_pkg: str | None = None,
    left_user: int | None = None,
    right_user: int | None = None,
    diff_mode: Literal["surface", "sweep", "op"] = "surface",
    diff_op: str = "",
    diff_params: dict[str, Any] | None = None,
    ops: list[dict[str, Any]] | None = None,
    stop_on_error: bool = False,
    out_dir: str = "",
    include_sweep: bool = False,
    title: str | None = None,
    observe: bool = False,
    timeout_s: float = 15.0,
    include_permissions: bool = False,
) -> dict[str, Any]:
    op = (action or "").strip().lower()
    if op == "sweep":
        if not target_pkg:
            raise ValueError("sweep requires target_pkg")
        session = _make_session(serial, alias, pkg, user_id, timeout_s)
        return session.sweep(
            target_pkg,
            kinds=kinds,
            limit=limit,
            active=active,
            launch_activities=launch_activities,
            include_protected=include_protected,
            observe=observe,
        )

    if op == "diff":
        if not target_pkg:
            raise ValueError("diff requires target_pkg")
        left = _make_session(
            left_serial if left_serial is not None else serial,
            left_alias if left_alias is not None else alias,
            left_pkg if left_pkg is not None else pkg,
            left_user if left_user is not None else user_id,
            timeout_s,
        )
        right = _make_session(
            right_serial if right_serial is not None else serial,
            right_alias if right_alias is not None else alias,
            right_pkg if right_pkg is not None else pkg,
            right_user if right_user is not None else user_id,
            timeout_s,
        )
        resolved_diff_op, resolved_diff_params = (
            _resolve_agent_op(left, diff_op, diff_params)
            if diff_op
            else (None, diff_params)
        )
        diff_res = left.diff_with(
            right,
            target_pkg,
            mode=diff_mode,
            op=resolved_diff_op or None,
            params=resolved_diff_params if diff_params is not None else None,
            kinds=kinds,
            limit=limit,
            active=active,
            launch_activities=launch_activities,
            include_protected=include_protected,
        )
        return _compact_diff_payload(diff_res, include_permissions=include_permissions)

    if op == "deeplinks":
        if not target_pkg:
            raise ValueError("deeplinks requires target_pkg")
        session = _make_session(serial, alias, pkg, user_id, timeout_s)
        return session.deeplink_probe(
            target_pkg,
            launch=launch_activities,
            limit=limit,
            observe=observe,
        )

    if op == "provider_audit":
        if not authority_or_uri:
            raise ValueError("provider_audit requires authority_or_uri")
        session = _make_session(serial, alias, pkg, user_id, timeout_s)
        return session.provider_audit(
            authority_or_uri,
            paths=paths,
            check_write=check_write,
            observe=observe,
        )

    if op == "batch":
        if not isinstance(ops, list) or not 1 <= len(ops) <= _BATCH_LIMIT:
            raise ValueError("batch requires 1..25 ops")
        session = _make_session(serial, alias, pkg, user_id, timeout_s)
        results: list[Any] = []
        stopped_early = False
        for item in ops:
            if not isinstance(item, dict) or not isinstance(item.get("op"), str) or not item["op"].strip():
                results.append(
                    format_tool_error(ValueError("each batch op requires a non-empty string 'op'"))
                )
            else:
                params = item.get("params")
                if params is not None and not isinstance(params, dict):
                    results.append(
                        format_tool_error(ValueError("batch op 'params' must be an object when provided"))
                    )
                else:
                    try:
                        resolved_op, resolved_params = _resolve_agent_op(
                            session, item["op"], params
                        )
                        call_res = session._call(resolved_op, resolved_params)
                        results.append(
                            call_res if include_permissions else _compact_op_envelope(call_res)
                        )
                    except _HANDLED_ERRORS as exc:
                        results.append(format_tool_error(exc))
                    except Exception as exc:  # noqa: BLE001 - one failing op must not abort the batch
                        results.append(format_tool_error(exc))
            if stop_on_error and not (isinstance(results[-1], dict) and results[-1].get("ok", False)):
                stopped_early = True
                break
        failed_count = sum(
            1 for res_item in results if not (isinstance(res_item, dict) and res_item.get("ok", False))
        )
        return {
            "ok": True,
            "outcome": "allowed",
            "count": len(results),
            "requested": len(ops),
            "failed_count": failed_count,
            "stopped_early": stopped_early,
            "results": results,
        }

    if op == "report":
        if not out_dir:
            raise ValueError("report requires out_dir")
        session = _make_session(serial, alias, pkg, user_id, timeout_s)
        audit_target = target_pkg or pkg or ""
        payload: dict[str, Any] = {
            "target": audit_target,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "probe": {
                "serial": getattr(session, "serial", serial),
                "pkg": getattr(session, "pkg", pkg),
                "alias": getattr(session, "alias", alias),
                "user_id": getattr(session, "user_id", user_id),
            },
            "env": _collect("env", lambda: session.env(observe=observe)),
        }
        if target_pkg:
            payload["surface"] = _collect(
                "surface", lambda: session.surface(target_pkg, with_agent=True, with_manifest=True)
            )
        payload["sink"] = _collect("sink", lambda: session.sink_events())
        if include_sweep and target_pkg:
            from catdroid.campaign import sweep_surface
            from catdroid.sdk import CatDroidSession

            surf_sec = payload.get("surface")
            surf_data = (
                surf_sec.get("data")
                if isinstance(surf_sec, dict)
                and surf_sec.get("ok")
                and isinstance(surf_sec.get("data"), dict)
                else None
            )
            sweep_fn = getattr(session, "sweep", None)
            uses_real_sweep = getattr(sweep_fn, "__func__", None) is CatDroidSession.sweep
            if surf_data is not None and uses_real_sweep:
                payload["sweep"] = _collect(
                    "sweep",
                    lambda: sweep_surface(
                        session,
                        audit_target,
                        kinds=kinds,
                        limit=limit,
                        active=active,
                        launch_activities=launch_activities,
                        include_protected=include_protected,
                        observe=observe,
                        surface_data=surf_data,
                    ),
                )
            else:
                payload["sweep"] = _collect(
                    "sweep",
                    lambda: session.sweep(
                        audit_target,
                        kinds=kinds,
                        limit=limit,
                        active=active,
                        launch_activities=launch_activities,
                        include_protected=include_protected,
                        observe=observe,
                    ),
                )
        return session.export_report(payload, out_dir, title=title)

    raise ValueError(f"unknown catdroid_campaign action: {action!r}")


# ---------------------------------------------------------------------------
# Read-only MCP resources
# ---------------------------------------------------------------------------


@mcp_server.resource(
    "catdroid://devices",
    name="devices",
    title="CatDroid devices",
    description="Online Android devices with model/Android/SDK details and probe aliases.",
    mime_type="application/json",
)
def resource_devices() -> str:
    import catdroid.mcp.server as _srv_mod

    try:
        payload = {
            "ok": True,
            "devices": [record.to_dict() for record in _srv_mod.list_devices()],
        }
        return _compact_json(truncate_for_llm(payload))
    except Exception as exc:  # noqa: BLE001 - resources must never break the transport
        return _compact_json(format_tool_error(exc))


@mcp_server.resource(
    "catdroid://presets",
    name="presets",
    title="CatDroid permission presets",
    description="Built-in composable permission presets and AppOps mappings.",
    mime_type="application/json",
)
def resource_presets() -> str:
    import catdroid.mcp.server as _srv_mod

    try:
        payload = _srv_mod.CatDroidSession.perm_presets()
        if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
            payload = {
                **payload,
                "data": {
                    **payload["data"],
                    "dynamic_presets": ["normal-all", "universal"],
                },
            }
        return _compact_json(truncate_for_llm(payload))
    except Exception as exc:  # noqa: BLE001
        return _compact_json(format_tool_error(exc))


@mcp_server.resource(
    "catdroid://probes",
    name="probes",
    title="CatDroid probe state",
    description="Spawned probe aliases recorded in the local CatDroid state file.",
    mime_type="application/json",
)
def resource_probes() -> str:
    import catdroid.state as _state

    try:
        raw = _state._load_raw()
        raw_devices = raw.get("devices", {})
        compact_devices: dict[str, Any] = {}
        if isinstance(raw_devices, dict):
            for dev_serial, aliases in raw_devices.items():
                if isinstance(aliases, dict):
                    compact_devices[dev_serial] = {
                        alias_key: _compact_probe_record(rec)
                        for alias_key, rec in aliases.items()
                    }
                else:
                    compact_devices[dev_serial] = aliases
        payload = {
            "ok": True,
            "state_file": str(_state.state_file_path()),
            "devices": compact_devices,
        }
        return _compact_json(truncate_for_llm(payload))
    except Exception as exc:  # noqa: BLE001
        return _compact_json(format_tool_error(exc))
