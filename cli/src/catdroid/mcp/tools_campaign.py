"""MCP campaign tool + read-only resources: sweeps, diffs, deep links, providers, batch, reports.

:func:`catdroid_campaign` maps onto :mod:`catdroid.campaign` and the SDK campaign mixin. The
three resources expose cheap, read-only state (devices, permission presets, spawned probes) so an
agent can orient itself without spending a full tool call.
"""

from __future__ import annotations

import json
import time
from typing import Any, Literal

from catdroid.mcp._core import _HANDLED_ERRORS, _compact_probe_record, _guard, mcp_server
from catdroid.mcp.budget import truncate_for_llm
from catdroid.protocol import format_tool_error

_BATCH_LIMIT = 25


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
        return left.diff_with(
            right,
            target_pkg,
            mode=diff_mode,
            op=diff_op or None,
            params=diff_params,
            kinds=kinds,
            limit=limit,
            active=active,
            launch_activities=launch_activities,
            include_protected=include_protected,
        )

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
                        results.append(session._call(item["op"], params or {}))
                    except _HANDLED_ERRORS as exc:
                        results.append(format_tool_error(exc))
                    except Exception as exc:  # noqa: BLE001 - one failing op must not abort the batch
                        results.append(format_tool_error(exc))
            if stop_on_error and not (isinstance(results[-1], dict) and results[-1].get("ok", False)):
                stopped_early = True
                break
        return {
            "ok": True,
            "outcome": "allowed",
            "count": len(results),
            "requested": len(ops),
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
        return json.dumps(truncate_for_llm(payload), ensure_ascii=False)
    except Exception as exc:  # noqa: BLE001 - resources must never break the transport
        return json.dumps(format_tool_error(exc), ensure_ascii=False)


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
        return json.dumps(truncate_for_llm(payload), ensure_ascii=False)
    except Exception as exc:  # noqa: BLE001
        return json.dumps(format_tool_error(exc), ensure_ascii=False)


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
        return json.dumps(truncate_for_llm(payload), ensure_ascii=False)
    except Exception as exc:  # noqa: BLE001
        return json.dumps(format_tool_error(exc), ensure_ascii=False)
