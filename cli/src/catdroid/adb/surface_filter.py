"""Attack-surface component filtering, unprotected-first ranking, pagination, and compaction.

Why this module lives under ``catdroid/adb/``:
- It depends only on the Python standard library and operates on the component dicts produced by
  ``adb/surface.py`` and sandbox ``vis.package`` responses.
- Keeping ``KINDS``, ``normalize_kinds``, ``requires_protected_permission``, and
  :func:`filter_and_compact_surface` here gives ``campaign/sweeper.py``, ``sdk/_recon.py``,
  ``cli/cmd_recon.py``, and ``mcp/tools_core.py`` a single source of truth without violating
  CatDroid's strict one-way dependency DAG (``adb`` never imports ``campaign``, ``sdk``, or ``mcp``).
"""

from __future__ import annotations

import json
from typing import Any

KINDS: tuple[str, ...] = ("activities", "services", "receivers", "providers")

_KIND_ALIASES: dict[str, str] = {
    "activity": "activities",
    "activities": "activities",
    "service": "services",
    "services": "services",
    "receiver": "receivers",
    "receivers": "receivers",
    "provider": "providers",
    "providers": "providers",
}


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


def _clean_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def requires_protected_permission(entry: dict[str, Any]) -> bool:
    """True when the component clearly demands a permission the sandbox does not hold."""
    if _clean_str(entry.get("permission")):
        return True
    return bool(_clean_str(entry.get("read_permission")) and _clean_str(entry.get("write_permission")))


def is_component_exported(comp: dict[str, Any], *, assume_exported: bool = False) -> bool:
    """Determine whether a component dict is exported (respecting implicit intent-filter export)."""
    exp = comp.get("exported")
    if exp is not None:
        return bool(exp)
    if assume_exported:
        return True
    return bool(comp.get("intent_filters"))


def is_component_unprotected(comp: dict[str, Any]) -> bool:
    """True when the component does not declare a blocking permission."""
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


def _compact_json_len(payload: Any) -> int:
    return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str))


def _compact_perm_fields(
    mapping: dict[str, Any],
    keys: tuple[str, ...],
    *,
    threshold: int,
) -> dict[str, Any]:
    out = dict(mapping)
    compacted = False
    for key in keys:
        val = out.get(key)
        if isinstance(val, list) and len(val) > threshold:
            out.pop(key)
            out[f"{key}_count"] = len(val)
            compacted = True
    if compacted:
        out["permissions_compacted"] = True
    return out


def compute_surface_summary_counts(data: dict[str, Any], mode_kind: str = "surface") -> dict[str, Any]:
    """Compute per-kind total / exported / unprotected_exported counts before slicing."""
    counts: dict[str, Any] = {}
    if mode_kind == "vis_package":
        for kind in KINDS:
            rows = [r for r in (data.get(kind) or ()) if isinstance(r, dict)]
            exp = [r for r in rows if is_component_exported(r)]
            unprot = [r for r in exp if is_component_unprotected(r)]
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
                exp = [r for r in rows if is_component_exported(r)]
                unprot = [r for r in exp if is_component_unprotected(r)]
                counts[kind] = {
                    "total": len(rows),
                    "exported": len(exp),
                    "unprotected_exported": len(unprot),
                }
            elif isinstance(sandbox_exp, dict) and isinstance(sandbox_exp.get(kind), list):
                rows = [r for r in sandbox_exp[kind] if isinstance(r, dict)]
                unprot = [r for r in rows if is_component_unprotected(r)]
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


def filter_component_list(
    rows: list[Any],
    *,
    exported_only: bool,
    unprotected_only: bool,
    needle_low: str,
    assume_exported: bool = False,
    prioritize_unprotected: bool = False,
) -> list[dict[str, Any]]:
    """Filter component dicts by export/permission/substring and optionally rank unprotected first."""
    matched: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        is_exp = is_component_exported(row, assume_exported=assume_exported)
        if exported_only and not is_exp:
            continue
        if unprotected_only and not is_component_unprotected(row):
            continue
        if needle_low and not _comp_matches_needle(row, needle_low):
            continue
        matched.append(row)
    if prioritize_unprotected:
        matched.sort(
            key=lambda c: (
                0
                if (
                    is_component_exported(c, assume_exported=assume_exported)
                    and is_component_unprotected(c)
                )
                else (1 if is_component_exported(c, assume_exported=assume_exported) else 2)
            )
        )
    return matched


def filter_and_compact_surface(
    payload: dict[str, Any],
    *,
    mode_kind: str = "surface",
    exported_only: bool | None = None,
    unprotected_only: bool = False,
    selected_kinds: list[str] | None = None,
    filter_str: str = "",
    offset: int = 0,
    limit: int = 100,
    include_permissions: bool = True,
    default_limit_used: bool = True,
    auto_compact_threshold: int | None = None,
    target_budget_chars: int | None = None,
    compact_permissions_threshold: int | None = None,
) -> dict[str, Any]:
    """Filter, paginate, and optionally budget-compact ``surface`` or ``vis_package`` payloads.

    - When ``auto_compact_threshold`` and ``target_budget_chars`` are set (e.g. from MCP), payloads
      exceeding the threshold automatically focus on exported unprotected-first components and
      narrow per-kind caps smoothly instead of blind byte truncation.
    - When both are ``None`` (e.g. from CLI or Python SDK), filtering and pagination still attach
      ``summary_counts`` and ``compaction`` metadata without artificially capping the output size.
    """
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

    if not include_permissions and compact_permissions_threshold is not None:
        data = _compact_perm_fields(
            raw_data,
            ("requested_permissions", "declared_permissions"),
            threshold=compact_permissions_threshold,
        )
    else:
        data = dict(raw_data)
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
    is_oversized = (
        auto_compact_threshold is not None
        and _compact_json_len(out_payload) > auto_compact_threshold
    )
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
    summary_counts = compute_surface_summary_counts(raw_data, mode_kind)

    matched_by_table: dict[str, dict[str, list[dict[str, Any]]]] = {}
    primary_matched_counts: dict[str, int] = {}

    if mode_kind == "vis_package":
        vis_matched: dict[str, list[dict[str, Any]]] = {}
        for kind in active_kinds:
            items = filter_component_list(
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
                items = filter_component_list(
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
                alias_items = filter_component_list(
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
                items = filter_component_list(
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
                items = filter_component_list(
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
    if target_budget_chars is None or _compact_json_len(first) <= target_budget_chars:
        return first

    attempt = first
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
        if _compact_json_len(attempt) <= target_budget_chars:
            return attempt

    return attempt
