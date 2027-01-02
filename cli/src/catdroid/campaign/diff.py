"""Differential comparison of one target package across two probe personas or devices.

Three comparison modes are supported:

* ``surface`` -- compare what each sandbox can see and resolve (package visibility + exported sets)
* ``sweep``   -- compare the per-component probe outcomes of two bounded sweeps
* ``op``      -- replay one agent operation on both sessions and diff the results

Every mode returns the same canonical envelope so the CLI, MCP server, and evidence reports can
consume diffs uniformly.
"""

from __future__ import annotations

import time
from typing import Any

from catdroid.campaign.sweeper import (
    collect_exported_components,
    normalize_kinds,
    summarize_results,
    sweep_surface,
)

MODES: tuple[str, ...] = ("surface", "sweep", "op")

# Public SDK/CLI operation names mapped to internal Java CommandRouter NDJSON ops so callers
# of `diff(mode="op")` and `batch` do not need to memorize private dot-separated wire names.
PUBLIC_OP_ALIASES: dict[str, str] = {
    "ping": "ping",
    "env": "env.info",
    "env_info": "env.info",
    "vis_packages": "vis.packages",
    "vis_package": "vis.package",
    "vis_resolve": "vis.resolve",
    "fs": "fs.check",
    "fs_check": "fs.check",
    "spike_hidden_api": "spike.hidden_api",
    "hidden_api": "spike.hidden_api",
    "activity_start": "activity.start",
    "activity_prepare": "activity.prepare",
    "activity_await": "activity.await",
    "broadcast_send": "broadcast.send",
    "broadcast_listen": "broadcast.listen",
    "provider_query": "provider.query",
    "provider_insert": "provider.insert",
    "provider_update": "provider.update",
    "provider_delete": "provider.delete",
    "provider_call": "provider.call",
    "provider_read": "provider.read",
    "provider_write": "provider.write",
    "service_start": "service.start",
    "service_stop": "service.stop",
    "service_bind": "service.bind",
    "service_msg": "service.msg",
    "handle_list": "handle.list",
    "handle_release": "handle.release",
    "sink_events": "sink.events",
    "sink_clear": "sink.clear",
    "sink_pending_intents": "sink.pending_intents",
    "sink_fire_pending_intent": "sink.fire_pending_intent",
    "bait_set_provider": "bait.set_provider",
    "bait_set_activity": "bait.set_activity",
    "bait_get": "bait.get",
    "bait_clear": "bait.clear",
    "binder_list": "binder.list",
    "binder_ping": "binder.ping",
    "binder_inspect": "binder.inspect",
    "binder_invoke": "binder.invoke",
    "binder_transact": "binder.transact",
    "socket_probe": "socket.probe",
    "dex_run": "dex.run",
    "dex_status": "dex.status",
    "dex_reset": "dex.reset",
}

_FILTER_PARAM_OPS = frozenset({"vis.packages", "binder.list", "binder.inspect"})
_PACKAGE_PARAM_OPS = frozenset({"vis.package", "vis.resolve"})

# Volatile keys that routinely differ between two identical probes and would only add noise.
_VOLATILE_DATA_KEYS = frozenset(
    {"id", "epoch", "pid", "duration_ms", "ts", "timestamp", "handle_id", "launch_id", "generated_at"}
)


def normalize_agent_op(
    op: str,
    params: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Map an ergonomic public op alias (e.g. ``env``, ``vis_packages``) to its wire op & params."""
    raw_op = str(op or "").strip()
    resolved = PUBLIC_OP_ALIASES.get(raw_op.lower(), raw_op)
    call_params = dict(params or {})
    if resolved in _FILTER_PARAM_OPS and "filter_str" in call_params and "filter" not in call_params:
        call_params["filter"] = call_params.pop("filter_str")
    if resolved in _PACKAGE_PARAM_OPS and "target_pkg" in call_params and "package" not in call_params:
        call_params["package"] = call_params.pop("target_pkg")
    return resolved, call_params


def _session_identity(session: Any) -> dict[str, Any]:
    return {
        "serial": getattr(session, "serial", None),
        "alias": getattr(session, "alias", None),
        "pkg": getattr(session, "pkg", None),
        "user_id": getattr(session, "user_id", None),
    }


def _surface_view(
    session: Any,
    target_pkg: str,
    *,
    kinds: list[str],
    include_protected: bool,
) -> dict[str, Any]:
    res = session.surface(target_pkg, with_agent=True, with_manifest=True)
    data = (res.get("data") if isinstance(res, dict) else None) or {}
    comparison = data.get("sandbox_comparison") or {}
    exported = collect_exported_components(
        data, target_pkg, kinds=kinds, include_protected=include_protected
    )
    return {
        "result": res,
        "exists_on_device": bool(data.get("exists_on_device")),
        "visible_from_sandbox": comparison.get("visible_from_sandbox"),
        "exported": {
            kind: sorted({entry["component"] for entry in entries})
            for kind, entries in exported.items()
        },
    }


def _sweep_view(session: Any, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
    res = sweep_surface(session, target_pkg, **kwargs)
    data = (res.get("data") if isinstance(res, dict) else None) or {}
    outcomes: dict[tuple[str, str], str | None] = {}
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        key = (str(item.get("kind") or ""), str(item.get("component") or ""))
        outcomes[key] = item.get("outcome")
    accessible = {key for key, outcome in outcomes.items() if outcome == "allowed"}
    return {"result": res, "outcomes": outcomes, "accessible": accessible}


def _diff_outcomes(
    left: dict[tuple[str, str], str | None],
    right: dict[tuple[str, str], str | None],
) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    for key in sorted(set(left) | set(right)):
        left_outcome = left.get(key)
        right_outcome = right.get(key)
        if left_outcome == right_outcome:
            continue
        diffs.append(
            {
                "kind": key[0],
                "component": key[1],
                "left_outcome": left_outcome,
                "right_outcome": right_outcome,
            }
        )
    return diffs


def _compare_op_results(left: dict[str, Any], right: dict[str, Any]) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    if left.get("outcome") != right.get("outcome"):
        diffs.append(
            {
                "kind": "op",
                "component": None,
                "field": "outcome",
                "left_outcome": left.get("outcome"),
                "right_outcome": right.get("outcome"),
                "left": left.get("outcome"),
                "right": right.get("outcome"),
            }
        )
    left_data = left.get("data") if isinstance(left.get("data"), dict) else {}
    right_data = right.get("data") if isinstance(right.get("data"), dict) else {}
    for key in sorted(set(left_data) | set(right_data)):
        if key in _VOLATILE_DATA_KEYS:
            continue
        left_value = left_data.get(key)
        right_value = right_data.get(key)
        if left_value == right_value:
            continue
        diffs.append(
            {
                "kind": "op",
                "component": None,
                "field": f"data.{key}",
                "left_outcome": left.get("outcome"),
                "right_outcome": right.get("outcome"),
                "left": left_value,
                "right": right_value,
            }
        )
    return diffs


def _visibility_diffs(
    left: dict[str, list[str]],
    right: dict[str, list[str]],
) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    for kind in sorted(set(left) | set(right)):
        left_set = set(left.get(kind) or [])
        right_set = set(right.get(kind) or [])
        for component in sorted(left_set | right_set):
            left_exported = component in left_set
            right_exported = component in right_set
            if left_exported == right_exported:
                continue
            diffs.append(
                {
                    "kind": kind,
                    "component": component,
                    "left_exported": left_exported,
                    "right_exported": right_exported,
                }
            )
    return diffs


def _only_in(left: set[tuple[str, str]], right: set[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"kind": key[0], "component": key[1]} for key in sorted(left - right)]


def run_diff(
    left_session: Any,
    right_session: Any,
    target_pkg: str,
    *,
    mode: str = "surface",
    op: str | None = None,
    params: dict[str, Any] | None = None,
    kinds: list[str] | None = None,
    limit: int = 30,
    active: bool = False,
    launch_activities: bool = False,
    include_protected: bool = False,
    include_raw: bool = False,
) -> dict[str, Any]:
    """Run a surface, sweep, or operation diff between two live sessions."""
    started = time.monotonic()
    normalized_mode = str(mode or "").strip().lower()
    if normalized_mode not in MODES:
        raise ValueError(f"Unsupported diff mode {mode!r}; expected one of {', '.join(MODES)}")
    if normalized_mode == "op" and not str(op or "").strip():
        raise ValueError("Diff mode 'op' requires a non-empty op name")
    selected = normalize_kinds(kinds)

    only_left: list[dict[str, Any]] = []
    only_right: list[dict[str, Any]] = []
    outcome_diffs: list[dict[str, Any]] = []
    visibility_diffs: list[dict[str, Any]] = []
    sandbox_visibility: dict[str, Any] = {}
    left_result: dict[str, Any] | None = None
    right_result: dict[str, Any] | None = None
    sweep_summary: dict[str, Any] = {}
    resolved_op: str | None = str(op).strip() if op else None

    if normalized_mode == "surface":
        left_view = _surface_view(
            left_session, target_pkg, kinds=selected, include_protected=include_protected
        )
        right_view = _surface_view(
            right_session, target_pkg, kinds=selected, include_protected=include_protected
        )
        left_result = left_view["result"]
        right_result = right_view["result"]

        left_sets = {kind: set(names) for kind, names in left_view["exported"].items()}
        right_sets = {kind: set(names) for kind, names in right_view["exported"].items()}
        left_pairs = {(kind, comp) for kind, comps in left_sets.items() for comp in comps}
        right_pairs = {(kind, comp) for kind, comps in right_sets.items() for comp in comps}
        only_left = _only_in(left_pairs, right_pairs)
        only_right = _only_in(right_pairs, left_pairs)
        visibility_diffs = _visibility_diffs(left_view["exported"], right_view["exported"])

        left_visible = left_view["visible_from_sandbox"]
        right_visible = right_view["visible_from_sandbox"]
        sandbox_visibility = {
            "left": left_visible,
            "right": right_visible,
            "changed": left_visible != right_visible,
        }
        for side in ("left", "right"):
            if not (left_view if side == "left" else right_view)["exists_on_device"]:
                sandbox_visibility[f"{side}_exists_on_device"] = False

    elif normalized_mode == "sweep":
        left_view = _sweep_view(
            left_session,
            target_pkg,
            kinds=selected,
            limit=limit,
            active=active,
            launch_activities=launch_activities,
            include_protected=include_protected,
        )
        right_view = _sweep_view(
            right_session,
            target_pkg,
            kinds=selected,
            limit=limit,
            active=active,
            launch_activities=launch_activities,
            include_protected=include_protected,
        )
        left_result = left_view["result"]
        right_result = right_view["result"]
        only_left = _only_in(left_view["accessible"], right_view["accessible"])
        only_right = _only_in(right_view["accessible"], left_view["accessible"])
        outcome_diffs = _diff_outcomes(left_view["outcomes"], right_view["outcomes"])
        sweep_summary = {
            "left": (left_result.get("data") or {}).get("summary") or {},
            "right": (right_result.get("data") or {}).get("summary") or {},
        }

    else:
        resolved_op, call_params = normalize_agent_op(str(op), params)
        left_result = left_session._call(resolved_op, dict(call_params))
        right_result = right_session._call(resolved_op, dict(call_params))
        outcome_diffs = _compare_op_results(left_result, right_result)

    # Never report ok=True or identical=True when either side failed (e.g. both returned ERR_UNKNOWN_OP).
    left_ok = isinstance(left_result, dict) and bool(left_result.get("ok", True))
    right_ok = isinstance(right_result, dict) and bool(right_result.get("ok", True))
    both_ok = left_ok and right_ok

    top_error: dict[str, Any] | None = None
    if not both_ok:
        side_errors: dict[str, Any] = {}
        if not left_ok:
            side_errors["left"] = (
                left_result.get("error") if isinstance(left_result, dict) else None
            ) or {"code": "ERR_DIFF_SIDE_FAILED", "message": "Left diff side failed"}
        if not right_ok:
            side_errors["right"] = (
                right_result.get("error") if isinstance(right_result, dict) else None
            ) or {"code": "ERR_DIFF_SIDE_FAILED", "message": "Right diff side failed"}
        failed_sides = "/".join(side_errors)
        first_err = next(iter(side_errors.values()))
        first_msg = first_err.get("message") if isinstance(first_err, dict) else str(first_err)
        top_error = {
            "code": "ERR_DIFF_FAILED",
            "message": f"Diff {failed_sides} side failed: {first_msg}",
            "details": side_errors,
        }

    changed = bool(only_left or only_right or outcome_diffs or visibility_diffs or sandbox_visibility.get("changed"))
    summary: dict[str, Any] = {
        "mode": normalized_mode,
        "left_ok": left_ok,
        "right_ok": right_ok,
        "only_left_accessible": len(only_left),
        "only_right_accessible": len(only_right),
        "outcome_diffs": len(outcome_diffs),
        "visibility_diffs": len(visibility_diffs),
        "identical": (not changed) if both_ok else False,
    }
    if "changed" in sandbox_visibility:
        summary["sandbox_visibility_changed"] = bool(sandbox_visibility["changed"])
    if sweep_summary:
        summary["sweep"] = {
            "left_total_probed": (sweep_summary["left"] or {}).get("total_probed", 0),
            "right_total_probed": (sweep_summary["right"] or {}).get("total_probed", 0),
            "left_accessible": ((sweep_summary["left"] or {}).get("accessible") or {}).get("count", 0),
            "right_accessible": ((sweep_summary["right"] or {}).get("accessible") or {}).get("count", 0),
        }
        summary["left_summary"] = summarize_results(
            list(((left_result.get("data") or {}).get("results") or []))
        )
        summary["right_summary"] = summarize_results(
            list(((right_result.get("data") or {}).get("results") or []))
        )

    data: dict[str, Any] = {
        "mode": normalized_mode,
        "target_pkg": target_pkg,
        "op": resolved_op,
        "kinds": selected,
        "left": _session_identity(left_session),
        "right": _session_identity(right_session),
        "sandbox_visibility": sandbox_visibility,
        "only_left_accessible": only_left,
        "only_right_accessible": only_right,
        "outcome_diffs": outcome_diffs,
        "visibility_diffs": visibility_diffs,
        "summary": summary,
    }
    # Raw left/right payloads (especially full `surface` dumps) can exceed 1.5 MB; omit by default.
    if include_raw:
        data["left_result"] = left_result
        data["right_result"] = right_result

    return {
        "ok": both_ok,
        "outcome": "allowed" if both_ok else "error",
        "duration_ms": int((time.monotonic() - started) * 1000),
        "data": data,
        "error": top_error,
    }
