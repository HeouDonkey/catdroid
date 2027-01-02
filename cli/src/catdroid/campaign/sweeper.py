"""Bounded, read-mostly sweeps across a target package's exported attack surface.

The sweeper combines the two complementary views CatDroid already collects -- the zero-permission
sandbox view (``vis.package``) and the decoded ``AndroidManifest.xml`` -- into one component list,
then probes every exported candidate through the lowest-risk operation available for its kind.
Nothing here generates or installs new code; each probe is a resolution, a bounded query, a bind
that is always released, or a broadcast that is only sent when explicitly requested.
"""

from __future__ import annotations

import time
from typing import Any

from catdroid.adb import AdbError
from catdroid.protocol import ProtocolError

KINDS: tuple[str, ...] = ("activities", "services", "receivers", "providers")

# When sweeping multiple component kinds under a finite --limit budget, schedule round-robin
# in higher-risk-first order so large apps with 100+ exported Activities do not starve Providers
# and Services out of the probe budget.
_SWEEP_PRIORITY: tuple[str, ...] = ("providers", "services", "receivers", "activities")

_KIND_ALIASES = {
    "activity": "activities",
    "activities": "activities",
    "service": "services",
    "services": "services",
    "receiver": "receivers",
    "receivers": "receivers",
    "provider": "providers",
    "providers": "providers",
}

_ACCESSIBLE = "allowed"
_DENIED = "denied"
_EXCEPTIONS = ("target_exception", "target_died")

_SUMMARY_KEYS = ("accessible", "denied", "exceptions", "not_found", "errors")


# ---------------------------------------------------------------------------
# Kind / component normalization
# ---------------------------------------------------------------------------


def normalize_kinds(kinds: list[str] | tuple[str, ...] | None = None) -> list[str]:
    """Normalize singular/plural/comma-separated kind tokens to canonical plural names."""
    if not kinds:
        return list(KINDS)
    out: list[str] = []
    for raw in kinds:
        for token in str(raw).split(","):
            key = token.strip().lower()
            if not key:
                continue
            canonical = _KIND_ALIASES.get(key)
            if canonical is None:
                raise ValueError(
                    f"Unknown component kind {token.strip()!r}; expected one of {', '.join(KINDS)}"
                )
            if canonical not in out:
                out.append(canonical)
    return out or list(KINDS)


def flatten_component(target_pkg: str, name: str | None) -> str:
    """Normalize a component name to the ``pkg/.Cls`` form ``ComponentName.unflattenFromString`` wants."""
    raw = str(name or "").strip()
    if not raw:
        return ""
    if "/" in raw:
        return raw
    if raw.startswith(target_pkg + "."):
        return f"{target_pkg}/{raw[len(target_pkg):]}"
    if raw.startswith("."):
        return f"{target_pkg}/{raw}"
    return f"{target_pkg}/{raw}"


def _string(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def requires_protected_permission(entry: dict[str, Any]) -> bool:
    """True when the component clearly demands a permission the sandbox does not hold."""
    if _string(entry.get("permission")):
        return True
    return bool(_string(entry.get("read_permission")) and _string(entry.get("write_permission")))


def _is_exported(row: dict[str, Any]) -> bool:
    exported = row.get("exported")
    return True if exported is None else bool(exported)


# ---------------------------------------------------------------------------
# Candidate collection
# ---------------------------------------------------------------------------


def collect_exported_components(
    surface_data: dict[str, Any] | None,
    target_pkg: str,
    *,
    kinds: list[str] | tuple[str, ...] | None = None,
    include_protected: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    """Merge sandbox + manifest component views into deduplicated, export-filtered candidates.

    Order: the sandbox ``exported_components_sandbox`` view first (it carries permissions and
    provider authorities as the sandbox sees them), then the decoded manifest. When neither is
    available for a kind, the dumpsys resolver tables (and ``content_provider_authorities`` for
    providers) are used as a fallback so the sweep still works with ``--no-manifest`` data.
    """
    selected = normalize_kinds(kinds)
    data = surface_data or {}
    buckets: dict[str, dict[str, dict[str, Any]]] = {kind: {} for kind in KINDS}
    authority_map: dict[str, list[str]] = {}

    def add(kind: str, name: Any, row: dict[str, Any], source: str) -> None:
        raw_name = _string(name)
        if not raw_name:
            return
        component = flatten_component(target_pkg, raw_name)
        if not component:
            return
        entry = buckets[kind].get(component)
        if entry is None:
            entry = {
                "component": component,
                "class_name": raw_name,
                "permission": None,
                "read_permission": None,
                "write_permission": None,
                "authority": None,
                "authorities": [],
                "exported": None,
                "sources": [],
            }
            buckets[kind][component] = entry
        for field in ("permission", "read_permission", "write_permission"):
            value = _string(row.get(field))
            if value and not entry[field]:
                entry[field] = value
        authority = _string(row.get("authority"))
        if authority:
            if not entry["authority"]:
                entry["authority"] = authority
            if authority not in entry["authorities"]:
                entry["authorities"].append(authority)
        for auth in row.get("authorities") or []:
            auth = _string(auth)
            if auth and auth not in entry["authorities"]:
                entry["authorities"].append(auth)
        if row.get("exported") is not None and entry["exported"] is None:
            entry["exported"] = bool(row["exported"])
        if source not in entry["sources"]:
            entry["sources"].append(source)

    comparison = data.get("sandbox_comparison") or {}
    sandbox = comparison.get("exported_components_sandbox") or {}
    manifest = data.get("manifest_components") or {}
    resolver = data.get("resolver_components") or {}
    authority_rows = [row for row in data.get("content_provider_authorities") or [] if isinstance(row, dict)]

    for kind in KINDS:
        for row in sandbox.get(kind) or []:
            if isinstance(row, dict) and _is_exported(row):
                add(kind, row.get("name"), row, "sandbox")

    for kind in KINDS:
        rows = [row for row in manifest.get(kind) or [] if isinstance(row, dict)]
        if kind == "activities":
            rows += [row for row in manifest.get("activity_aliases") or [] if isinstance(row, dict)]
        for row in rows:
            if not _is_exported(row):
                continue
            add(kind, row.get("name"), row, "manifest")

    for row in [r for r in manifest.get("providers") or [] if isinstance(r, dict)]:
        component = flatten_component(target_pkg, row.get("name"))
        if not component:
            continue
        authority_map.setdefault(component, [])
        for auth in row.get("authorities") or []:
            auth = _string(auth)
            if auth and auth not in authority_map[component]:
                authority_map[component].append(auth)

    for row in authority_rows:
        authority = _string(row.get("authority"))
        provider = _string(row.get("provider"))
        component = flatten_component(target_pkg, provider) if provider else ""
        if not component:
            continue
        authority_map.setdefault(component, [])
        if authority and authority not in authority_map[component]:
            authority_map[component].append(authority)

    # Fallbacks only when neither the sandbox nor the manifest produced candidates for a kind.
    for kind in KINDS:
        if buckets[kind]:
            continue
        for row in resolver.get(kind) or []:
            if isinstance(row, dict):
                add(kind, row.get("component") or row.get("name"), row, "dumpsys")
    if not buckets["providers"]:
        for row in authority_rows:
            provider = _string(row.get("provider")) or _string(row.get("authority"))
            add("providers", provider, {"authority": _string(row.get("authority"))}, "dumpsys")

    out: dict[str, list[dict[str, Any]]] = {}
    for kind in KINDS:
        entries: list[dict[str, Any]] = []
        for entry in buckets[kind].values():
            if kind == "providers" and not entry["authority"] and not entry["authorities"]:
                entry["authorities"] = list(authority_map.get(entry["component"]) or [])
                if not entry["authorities"]:
                    entry["authorities"] = _authority_by_class_suffix(authority_map, entry["class_name"])
            if not include_protected and requires_protected_permission(entry):
                continue
            entries.append(entry)
        out[kind] = entries
    return out


def _authority_by_class_suffix(authority_map: dict[str, list[str]], class_name: str) -> list[str]:
    needle = class_name.rsplit(".", 1)[-1]
    for component, authorities in authority_map.items():
        if component.rsplit("/", 1)[-1].rsplit(".", 1)[-1] == needle:
            return list(authorities)
    return []


# ---------------------------------------------------------------------------
# Per-component probing
# ---------------------------------------------------------------------------


def _error_dict(exc: BaseException) -> dict[str, Any]:
    if isinstance(exc, (ProtocolError, AdbError)):
        return exc.to_dict()
    to_dict = getattr(exc, "to_dict", None)
    if callable(to_dict):
        try:
            return dict(to_dict())
        except Exception:  # pragma: no cover - defensive against odd doubles
            pass
    code = "ERR_INVALID_ARGUMENT" if isinstance(exc, ValueError) else "ERR_PROBE_FAILED"
    return {"code": code, "message": str(exc), "type": type(exc).__name__}


def _compact_result_data(payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    out: dict[str, Any] = {}
    for key in ("count", "handle_id", "component", "columns"):
        value = payload.get(key)
        if isinstance(value, (str, int, float, bool, list)) and value not in (None, ""):
            out[key] = value
    matches = payload.get("matches")
    if isinstance(matches, list):
        out["matches"] = [
            {"name": m.get("name"), "exported": m.get("exported")}
            for m in matches[:10]
            if isinstance(m, dict)
        ]
    for key in ("rows", "data", "entries", "results"):
        value = payload.get(key)
        if isinstance(value, list):
            out["row_count"] = len(value)
            break
    return out or None


def _base_result(
    kind: str,
    component: str,
    probe: str | None,
    entry: dict[str, Any],
    started: float,
    *,
    outcome: str,
    ok: bool,
    error: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "kind": kind,
        "component": component,
        "probe": probe,
        "outcome": outcome,
        "ok": bool(ok),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "protected": requires_protected_permission(entry),
        "uri": None,
        "error": error,
    }
    if extra:
        result.update(extra)
    return result


def probe_component(
    session: Any,
    target_pkg: str,
    kind: str,
    entry: dict[str, Any],
    *,
    active: bool = False,
    launch_activities: bool = False,
    observe: bool = False,
) -> dict[str, Any]:
    """Probe one exported component, never letting a single failure abort the sweep."""
    component = str(entry.get("component") or "")
    started = time.monotonic()
    probe: str | None = None
    extra: dict[str, Any] = {}

    try:
        if kind == "activities":
            if launch_activities:
                probe = "activity_start"
                res = session.activity_start(
                    {"component": component},
                    mode="trampoline",
                    observe=observe,
                    observe_pkg=target_pkg,
                )
            else:
                probe = "vis_resolve"
                res = session.vis_resolve(
                    kind="activity", target_pkg=target_pkg, component=component
                )
        elif kind == "services":
            if active:
                probe = "service_bind"
                res = session.service_bind(
                    {"component": component}, observe=observe, observe_pkg=target_pkg
                )
                data = res.get("data") if isinstance(res, dict) else None
                handle_id = data.get("handle_id") if isinstance(data, dict) else None
                if handle_id:
                    extra["handle_id"] = str(handle_id)
                    try:
                        session.handle_release(handle_id=str(handle_id))
                        extra["handle_released"] = True
                    except Exception as exc:  # cleanup must never mask the bind result
                        extra["handle_released"] = False
                        extra["handle_release_error"] = _error_dict(exc)
            else:
                probe = "vis_resolve"
                res = session.vis_resolve(kind="service", target_pkg=target_pkg, component=component)
        elif kind == "receivers":
            if active:
                probe = "broadcast_send"
                res = session.broadcast_send(
                    {"component": component}, observe=observe, observe_pkg=target_pkg
                )
            else:
                probe = "vis_resolve"
                res = session.vis_resolve(kind="receiver", target_pkg=target_pkg, component=component)
        else:
            probe = "provider_query"
            authority = entry.get("authority") or next(iter(entry.get("authorities") or []), None)
            if not authority:
                return _base_result(
                    kind,
                    component,
                    probe,
                    entry,
                    started,
                    outcome="not_found",
                    ok=True,
                    error={
                        "code": "ERR_PROVIDER_AUTHORITY_MISSING",
                        "message": "No provider authority could be resolved for this component",
                    },
                )
            uri = f"content://{authority}"
            extra["uri"] = uri
            res = session.provider_query(uri, limit=5, observe=observe, observe_pkg=target_pkg)
    except Exception as exc:  # transport/protocol failures are recorded per component
        return _base_result(
            kind,
            component,
            probe,
            entry,
            started,
            outcome="error",
            ok=False,
            error=_error_dict(exc),
            extra=extra or None,
        )

    payload = res if isinstance(res, dict) else {}
    outcome = payload.get("outcome") or ("allowed" if payload.get("ok", True) else "error")
    res_data = payload.get("data")
    if (
        probe == "vis_resolve"
        and str(outcome) == _ACCESSIBLE
        and isinstance(res_data, dict)
        and res_data.get("count") == 0
    ):
        outcome = "not_found"
    result = _base_result(
        kind,
        component,
        probe,
        entry,
        started,
        outcome=str(outcome),
        ok=bool(payload.get("ok", True)),
        error=payload.get("error") if isinstance(payload.get("error"), dict) else None,
        extra=extra or None,
    )
    compact = _compact_result_data(payload.get("data"))
    if compact:
        result["data"] = compact
    return result


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def summarize_results(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Bucket probe results into accessible/denied/exceptions/not_found/errors categories."""
    summary: dict[str, Any] = {
        key: {"count": 0, "components": [], "uris": []} for key in _SUMMARY_KEYS
    }
    by_kind: dict[str, dict[str, int]] = {}
    for result in results:
        outcome = str(result.get("outcome") or "error")
        if outcome == _ACCESSIBLE:
            category = "accessible"
        elif outcome == _DENIED:
            category = "denied"
        elif outcome in _EXCEPTIONS:
            category = "exceptions"
        elif outcome == "not_found":
            category = "not_found"
        else:
            category = "errors"
        bucket = summary[category]
        bucket["count"] += 1
        component = result.get("component")
        if component and component not in bucket["components"]:
            bucket["components"].append(component)
        uri = result.get("uri")
        if uri and uri not in bucket["uris"]:
            bucket["uris"].append(uri)
        kind = str(result.get("kind") or "unknown")
        kind_counts = by_kind.setdefault(kind, {key: 0 for key in _SUMMARY_KEYS})
        kind_counts[category] += 1
    summary["total_probed"] = len(results)
    summary["by_kind"] = by_kind
    return summary


# ---------------------------------------------------------------------------
# Sweep entrypoint
# ---------------------------------------------------------------------------


def _select_round_robin(
    candidates: dict[str, list[dict[str, Any]]],
    selected_kinds: list[str],
    cap: int,
) -> tuple[list[tuple[str, dict[str, Any]]], dict[str, int]]:
    """Distribute ``cap`` probes round-robin across non-empty kinds in priority order."""
    ordered_kinds = [k for k in _SWEEP_PRIORITY if k in selected_kinds]
    for kind in selected_kinds:
        if kind not in ordered_kinds:
            ordered_kinds.append(kind)
    queues: dict[str, list[dict[str, Any]]] = {
        kind: list(candidates.get(kind) or []) for kind in ordered_kinds
    }
    offsets: dict[str, int] = {kind: 0 for kind in ordered_kinds}
    planned: list[tuple[str, dict[str, Any]]] = []
    while len(planned) < cap:
        progressed = False
        for kind in ordered_kinds:
            idx = offsets[kind]
            bucket = queues[kind]
            if idx < len(bucket):
                planned.append((kind, bucket[idx]))
                offsets[kind] = idx + 1
                progressed = True
                if len(planned) >= cap:
                    break
        if not progressed:
            break
    truncated_by_kind = {
        kind: len(queues[kind]) - offsets[kind]
        for kind in ordered_kinds
        if len(queues[kind]) > offsets[kind]
    }
    return planned, truncated_by_kind


def sweep_surface(
    session: Any,
    target_pkg: str,
    *,
    kinds: list[str] | None = None,
    limit: int = 30,
    active: bool = False,
    launch_activities: bool = False,
    include_protected: bool = False,
    observe: bool = False,
    surface_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Sweep every exported component of ``target_pkg`` within a bounded probe budget."""
    started = time.monotonic()
    selected = normalize_kinds(kinds)
    try:
        cap = max(0, int(limit))
    except (TypeError, ValueError):
        raise ValueError(f"limit must be an integer, got {limit!r}") from None

    if surface_data is not None:
        surf_data = surface_data
    else:
        surf_res = session.surface(target_pkg, with_agent=True, with_manifest=True)
        surf_data = (surf_res.get("data") if isinstance(surf_res, dict) else None) or {}
    sandbox_visible = (surf_data.get("sandbox_comparison") or {}).get("visible_from_sandbox")

    if not surf_data.get("exists_on_device"):
        empty_summary = summarize_results([])
        empty_summary["truncated_by_kind"] = {}
        return {
            "ok": True,
            "outcome": "not_found",
            "serial": getattr(session, "serial", None),
            "target_pkg": target_pkg,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "data": {
                "exists_on_device": False,
                "total_probed": 0,
                "summary": empty_summary,
                "results": [],
            },
            "error": None,
        }

    candidates = collect_exported_components(
        surf_data, target_pkg, kinds=selected, include_protected=include_protected
    )
    planned, truncated_by_kind = _select_round_robin(candidates, selected, cap)

    results: list[dict[str, Any]] = [
        probe_component(
            session,
            target_pkg,
            kind,
            entry,
            active=active,
            launch_activities=launch_activities,
            observe=observe,
        )
        for kind, entry in planned
    ]

    summary = summarize_results(results)
    summary["truncated_by_kind"] = truncated_by_kind
    return {
        "ok": True,
        "outcome": "allowed",
        "serial": getattr(session, "serial", None),
        "probe_package": getattr(session, "pkg", None),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "data": {
            "target_pkg": target_pkg,
            "sandbox_visible": sandbox_visible,
            "kinds": selected,
            "limit": cap,
            "active": bool(active),
            "launch_activities": bool(launch_activities),
            "include_protected": bool(include_protected),
            "total_probed": len(results),
            "summary": summary,
            "results": results,
        },
        "error": None,
    }
