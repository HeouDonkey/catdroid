"""Reuse-First probe matching engine to eliminate redundant ``adb install`` calls."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from catdroid.spawn.manifest_spec import (
    CustomPermissionSpec,
    DataSpec,
    IntentFilterSpec,
    ManifestSpec,
    MetaDataSpec,
)
from catdroid.spawn.permissions import normalize_permission_name

DEFAULT_BASE_PKG = "dev.catdroid.agent"
PROTECTED_PROBE_ALIASES: frozenset[str] = frozenset(
    {
        "default",
        "universal",
        "normal-all",
        "normal_all",
        "permbox",
    }
)
BASELINE_SPAWN_ALIASES: frozenset[str] = frozenset(
    {
        "universal",
        "normal-all",
        "normal_all",
        "permbox",
    }
)
PROTECTED_PROBE_PACKAGES: frozenset[str] = frozenset(
    {
        DEFAULT_BASE_PKG,
        f"{DEFAULT_BASE_PKG}.universal",
        f"{DEFAULT_BASE_PKG}.normal_all",
        f"{DEFAULT_BASE_PKG}.permbox",
    }
)
_MUTABLE_SLOT_PKG_RE = re.compile(
    r"^dev\.catdroid\.agent\.(?:slot(?:[_0-9][A-Za-z0-9_]*)?|mutable(?:_[A-Za-z0-9_]+)?)$"
)
_MUTABLE_SLOT_ALIAS_RE = re.compile(
    r"^(?:slot(?:[-_0-9][A-Za-z0-9_-]*)?|mutable(?:[-_][A-Za-z0-9_-]+)?)$"
)
# OS-synthesized additive permissions that Android injects into dumpsys requested permissions
# even when an authoritative targetSdk<=32/36 zero-perm ManifestSpec declares no permissions.
_OS_IMPLICIT_ADDITIVE_PERMS: frozenset[str] = frozenset(
    {
        "android.permission.ACCESS_LOCAL_NETWORK",
        "android.permission.POST_NOTIFICATIONS",
    }
)


def _is_catdroid_namespace_pkg(pkg: str) -> bool:
    return pkg == DEFAULT_BASE_PKG or pkg.startswith(f"{DEFAULT_BASE_PKG}.")


def is_mutable_slot_package(pkg: str | None) -> bool:
    """Return True if ``pkg`` follows the dedicated mutable slot naming convention."""
    if not pkg:
        return False
    return bool(_MUTABLE_SLOT_PKG_RE.match(pkg.strip()))


def is_mutable_slot_alias(alias: str | None) -> bool:
    """Return True if ``alias`` follows the dedicated mutable slot alias convention."""
    if not alias:
        return False
    return bool(_MUTABLE_SLOT_ALIAS_RE.match(alias.strip().lower()))


def _norm_process_name(raw_proc: str | None, pkg: str) -> str | None:
    if not raw_proc:
        return None
    proc = str(raw_proc).strip()
    if not proc or proc == pkg:
        return None
    return proc


def _effective_process_name(raw_proc: str | None, pkg: str) -> str:
    proc = _norm_process_name(raw_proc, pkg)
    if not proc:
        return pkg
    if proc.startswith(":"):
        return f"{pkg}{proc}"
    return proc


def is_protected_probe(
    cand: dict[str, Any],
    *,
    all_candidates: list[dict[str, Any]] | None = None,
) -> bool:
    """Return True when ``cand`` is a protected baseline or non-CatDroid probe that must not be clobbered."""
    pkg = str(cand.get("package_name") or "").strip()
    if not pkg or not _is_catdroid_namespace_pkg(pkg):
        return True
    if pkg in PROTECTED_PROBE_PACKAGES:
        return True
    if cand.get("mutable_slot") is False:
        return True
    aliases: set[str] = set()
    raw_alias = cand.get("alias")
    if isinstance(raw_alias, str) and raw_alias.strip():
        aliases.add(raw_alias.strip().lower())
    for other in all_candidates or ():
        if isinstance(other, dict) and str(other.get("package_name") or "").strip() == pkg:
            if other.get("mutable_slot") is False:
                return True
            oa = other.get("alias")
            if isinstance(oa, str) and oa.strip():
                aliases.add(oa.strip().lower())
    return any(al in PROTECTED_PROBE_ALIASES for al in aliases)


def select_mutable_slot(
    candidates: list[dict[str, Any]],
    *,
    requested_alias: str = "default",
    slot: str | bool | None = "auto",
    active_lease_pkgs: set[str] | None = None,
) -> dict[str, Any] | None:
    """Select an already-installed mutable probe slot eligible for in-place ``adb install -r``."""
    if slot is False:
        return None
    if isinstance(slot, str):
        low = slot.strip().lower()
        if low in {"", "never", "off", "false", "none"}:
            return None
        is_auto = low in {"auto", "true", "on"}
        explicit_target = None if is_auto else slot.strip()
    elif slot is None or slot is True:
        is_auto = True
        explicit_target = None
    else:
        raise ValueError(f"Unsupported reuse_slot value: {slot!r}")

    by_pkg: dict[str, dict[str, Any]] = {}
    aliases_by_pkg: dict[str, set[str]] = {}
    for cand in candidates or []:
        if not isinstance(cand, dict) or cand.get("installed") is False:
            continue
        pkg = str(cand.get("package_name") or "").strip()
        if not pkg:
            continue
        al = str(cand.get("alias") or "").strip()
        if al:
            aliases_by_pkg.setdefault(pkg, set()).add(al)
        if pkg not in by_pkg:
            by_pkg[pkg] = dict(cand)
        else:
            if cand.get("mutable_slot") is True:
                by_pkg[pkg]["mutable_slot"] = True
            elif cand.get("mutable_slot") is False:
                by_pkg[pkg]["mutable_slot"] = False

    if explicit_target is not None:
        matched: dict[str, Any] | None = None
        for pkg, cand in by_pkg.items():
            if pkg == explicit_target or explicit_target in aliases_by_pkg.get(pkg, set()):
                matched = cand
                break
        if matched is None:
            raise ValueError(
                f"Requested mutable slot {explicit_target!r} is not installed on this device"
            )
        if is_protected_probe(matched, all_candidates=candidates):
            raise ValueError(
                f"Refusing to overwrite protected baseline probe {matched['package_name']!r} via slot replace"
            )
        return matched

    req_alias_low = (requested_alias or "").strip().lower()
    if req_alias_low in BASELINE_SPAWN_ALIASES:
        return None

    leased = active_lease_pkgs or set()
    eligible: list[tuple[tuple[int, int, int, str], dict[str, Any]]] = []
    for pkg, cand in by_pkg.items():
        if is_protected_probe(cand, all_candidates=candidates):
            continue
        is_marked = cand.get("mutable_slot") is True or is_mutable_slot_package(pkg)
        if not is_marked:
            continue
        pkg_aliases = aliases_by_pkg.get(pkg, set())
        sort_key = (
            0 if requested_alias in pkg_aliases else 1,
            0 if pkg not in leased else 1,
            0 if pkg == f"{DEFAULT_BASE_PKG}.slot" else 1,
            pkg,
        )
        eligible.append((sort_key, cand))

    if not eligible:
        return None
    eligible.sort(key=lambda item: item[0])
    return eligible[0][1]


def _norm_perm_set(items: Any) -> set[str]:
    out: set[str] = set()
    for raw in items or []:
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            out.add(normalize_permission_name(raw))
        except ValueError:
            continue
    return out


def probe_install_signature(live_probe: dict[str, Any]) -> dict[str, Any]:
    """Compute a compact signature representing an installed probe's current binary state."""
    perms = sorted(_norm_perm_set(live_probe.get("permissions")))
    digest = hashlib.sha256("\n".join(perms).encode("utf-8")).hexdigest()[:16]
    return {
        "version_code": live_probe.get("version_code"),
        "target_sdk": live_probe.get("target_sdk"),
        "process_name": live_probe.get("process_name"),
        "last_update_time": live_probe.get("last_update_time"),
        "permissions_sha256": digest,
    }


def _data_key(item: DataSpec | dict[str, Any]) -> tuple[tuple[str, str | None], ...]:
    if isinstance(item, DataSpec):
        d = item.model_dump()
    elif isinstance(item, dict):
        d = item
    else:
        return ()
    keys = (
        "scheme",
        "host",
        "port",
        "path",
        "path_prefix",
        "path_pattern",
        "path_suffix",
        "path_advanced_pattern",
        "ssp",
        "ssp_prefix",
        "ssp_pattern",
        "mime_type",
    )
    return tuple((k, d.get(k)) for k in keys)


def normalize_intent_filter(flt: IntentFilterSpec | dict[str, Any]) -> tuple[Any, ...]:
    """Build a canonical immutable key for an ``IntentFilterSpec`` or serialized dict."""
    if isinstance(flt, IntentFilterSpec):
        raw = flt.model_dump()
    elif isinstance(flt, dict):
        raw = flt
    else:
        return ((), (), (), None, False)
    actions = tuple(sorted(str(a) for a in (raw.get("actions") or [])))
    categories = tuple(sorted(str(c) for c in (raw.get("categories") or [])))
    data = tuple(sorted(_data_key(d) for d in (raw.get("data") or [])))
    priority = raw.get("priority")
    auto_verify = bool(raw.get("auto_verify", False))
    return (actions, categories, data, priority, auto_verify)


def _norm_custom_perm_set(items: Any) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for item in items or []:
        if isinstance(item, CustomPermissionSpec):
            out.add((item.name, item.protection_level))
        elif isinstance(item, dict) and item.get("name"):
            level = item.get("protection_level") or item.get("protection") or "normal"
            out.add((str(item["name"]), str(level)))
    return out


def _norm_meta_data_set(items: Any) -> set[tuple[str, str | None, int | None]]:
    out: set[tuple[str, str | None, int | None]] = set()
    for item in items or []:
        if isinstance(item, MetaDataSpec):
            out.add((item.name, item.value, item.resource))
        elif isinstance(item, dict) and item.get("name"):
            res = item.get("resource")
            out.add(
                (
                    str(item["name"]),
                    None if item.get("value") is None else str(item.get("value")),
                    int(res) if isinstance(res, int) else None,
                )
            )
    return out


def _candidate_has_resolver_filters(cand: dict[str, Any], kind: str, component_suffix: str) -> bool:
    resolvers = cand.get("resolver_components")
    if not isinstance(resolvers, dict):
        return False
    for entry in resolvers.get(kind) or []:
        if not isinstance(entry, dict):
            continue
        comp = str(entry.get("component") or "")
        if comp.endswith(component_suffix) and entry.get("intent_filters"):
            return True
    return False


def _load_candidate_spec(cand: dict[str, Any]) -> ManifestSpec | None:
    raw = cand.get("manifest_spec")
    if not isinstance(raw, dict):
        return None
    try:
        return ManifestSpec(**raw)
    except Exception:
        return None


def _effective_sink_authority(cand_pkg: str, cand_spec: ManifestSpec | None, cand: dict[str, Any]) -> str:
    if cand_spec is not None:
        return cand_spec.effective_sink_authority
    auths = cand.get("authorities")
    if isinstance(auths, dict) and auths.get("sink"):
        return str(auths["sink"])
    return f"{cand_pkg}.catdroid.sink"


def evaluate_probe_reuse(
    req: ManifestSpec,
    candidates: list[dict[str, Any]],
    *,
    package_pinned: bool = False,
) -> list[tuple[dict[str, Any], str]]:
    """Return installed probes compatible with ``req``, ranked best-first with reuse reason."""
    req_pkg = req.package_name
    require_exact_pkg = package_pinned or not _is_catdroid_namespace_pkg(req_pkg)
    req_perms = _norm_perm_set(req.permissions)
    req_custom_perms = _norm_custom_perm_set(req.custom_permissions)
    req_meta = _norm_meta_data_set(req.meta_data)
    req_queries_pkgs = set(req.queries_packages or [])
    req_queries_acts = set(req.queries_actions or [])
    req_queries_auths = set(req.queries_authorities or [])
    has_queries = bool(req_queries_pkgs or req_queries_acts or req_queries_auths)
    req_act_filters = {normalize_intent_filter(f) for f in (req.activity_filters or [])}
    req_rcv_filters = {normalize_intent_filter(f) for f in (req.receiver_filters or [])}
    req_svc_filters = {normalize_intent_filter(f) for f in (req.service_filters or [])}

    ranked: list[tuple[tuple[int, int, int], dict[str, Any], str]] = []

    for cand in candidates:
        if not isinstance(cand, dict):
            continue
        if cand.get("installed") is False:
            continue
        cand_pkg = str(cand.get("package_name") or "").strip()
        if not cand_pkg:
            continue

        # 1. Package scope
        if require_exact_pkg:
            if cand_pkg != req_pkg:
                continue
        else:
            if not (_is_catdroid_namespace_pkg(cand_pkg) or cand_pkg == req_pkg):
                continue

        cand_spec = _load_candidate_spec(cand)
        synced_from_device = bool(cand.get("synced_from_device"))

        # 2. target_sdk / min_sdk compatibility (never silently downgrade/upgrade explicit SDK tests)
        raw_target_sdk = cand.get("target_sdk")
        if raw_target_sdk is None and cand_spec is not None:
            raw_target_sdk = cand_spec.target_sdk
        if not isinstance(raw_target_sdk, int) or raw_target_sdk != req.target_sdk:
            continue
        cand_target_sdk = raw_target_sdk

        raw_min_sdk = cand.get("min_sdk")
        if raw_min_sdk is None and cand_spec is not None:
            raw_min_sdk = cand_spec.min_sdk
        if req.min_sdk != 29 and isinstance(raw_min_sdk, int) and raw_min_sdk != req.min_sdk:
            continue

        # 3. <queries> visibility handling
        queries_skipped = False
        if cand_target_sdk <= 29:
            # On targetSdk <= 29 Android grants unrestricted package visibility without <queries>.
            queries_skipped = has_queries
        else:
            if has_queries:
                if cand_spec is None or synced_from_device:
                    continue
                if not (
                    req_queries_pkgs <= set(cand_spec.queries_packages)
                    and req_queries_acts <= set(cand_spec.queries_actions)
                    and req_queries_auths <= set(cand_spec.queries_authorities)
                ):
                    continue
            else:
                # Zero-<queries> request on targetSdk >= 30 tests Android 11+ visibility restriction;
                # never reuse a probe that declares <queries> (or an unverified synced probe).
                if cand_spec is None or synced_from_device:
                    continue
                if (
                    cand_spec.queries_packages
                    or cand_spec.queries_actions
                    or cand_spec.queries_authorities
                ):
                    continue
                raw_queries = cand.get("queries")
                if isinstance(raw_queries, dict) and (
                    raw_queries.get("packages")
                    or raw_queries.get("actions")
                    or raw_queries.get("authorities")
                ):
                    continue

        # 4. Declared permissions (strict zero-perm fidelity!)
        if synced_from_device or cand_spec is None:
            cand_perms = _norm_perm_set(cand.get("permissions"))
            declared_perms = cand_perms
        else:
            declared_perms = _norm_perm_set(cand_spec.permissions)
            cand_perms = set(declared_perms)
            # Include any live-reported permissions if present so non-empty checks see them too.
            if cand.get("permissions") is not None:
                cand_perms |= _norm_perm_set(cand.get("permissions"))

        if not req_perms:
            if len(declared_perms) != 0:
                continue
            if cand_perms - _OS_IMPLICIT_ADDITIVE_PERMS:
                continue
        else:
            if not (req_perms <= cand_perms):
                continue
        extra_perm_count = len(declared_perms - req_perms)

        # 5. Custom permissions
        cand_custom_perms: set[tuple[str, str]] = set()
        if cand_spec is not None and not synced_from_device:
            cand_custom_perms |= _norm_custom_perm_set(cand_spec.custom_permissions)
        if cand.get("defined_permissions"):
            cand_custom_perms |= _norm_custom_perm_set(cand.get("defined_permissions"))
        if req_custom_perms:
            if not (req_custom_perms <= cand_custom_perms):
                continue
        elif cand_custom_perms:
            continue

        # 6. Meta-data (requires authoritative stored manifest_spec)
        if req_meta:
            if cand_spec is None or synced_from_device:
                continue
            cand_meta = _norm_meta_data_set(cand_spec.meta_data)
            if not (req_meta <= cand_meta):
                continue
        else:
            if cand_spec is not None and not synced_from_device:
                if _norm_meta_data_set(cand_spec.meta_data):
                    continue
            elif cand.get("meta_data"):
                continue

        # 7. Intent filters on ProbeActivity / ProbeReceiver / ProbeService
        filter_checks = (
            ("activities", "ProbeActivity", req_act_filters, "activity_filters"),
            ("receivers", "ProbeReceiver", req_rcv_filters, "receiver_filters"),
            ("services", "ProbeService", req_svc_filters, "service_filters"),
        )
        filters_ok = True
        for resolver_kind, comp_suffix, req_flts, attr in filter_checks:
            if req_flts:
                if cand_spec is None or synced_from_device:
                    filters_ok = False
                    break
                cand_flts = {normalize_intent_filter(f) for f in (getattr(cand_spec, attr) or [])}
                if not (req_flts <= cand_flts):
                    filters_ok = False
                    break
            else:
                if cand_spec is not None and not synced_from_device:
                    if getattr(cand_spec, attr):
                        filters_ok = False
                        break
                elif _candidate_has_resolver_filters(cand, resolver_kind, comp_suffix):
                    filters_ok = False
                    break
        if not filters_ok:
            continue

        # 8. debuggable, shared_user_id, version_code, version_name, label
        cand_debuggable = cand.get("debuggable")
        if cand_debuggable is None and cand_spec is not None:
            cand_debuggable = cand_spec.debuggable
        if cand_debuggable is not None and bool(cand_debuggable) != bool(req.debuggable):
            continue
        if cand_debuggable is None and req.debuggable:
            continue

        if cand_spec is not None and not synced_from_device:
            cand_shared_uid = (
                cand_spec.shared_user_id
                if cand_spec.shared_user_id is not None
                else cand.get("shared_user_id")
            )
        else:
            cand_shared_uid = cand.get("shared_user_id")
            if cand_shared_uid is None and cand_spec is not None:
                cand_shared_uid = cand_spec.shared_user_id
        if cand_shared_uid != req.shared_user_id:
            continue

        # 8b. Application android:process compatibility
        req_proc = _norm_process_name(req.process_name, req_pkg)
        cand_raw_proc: str | None = None
        if cand_spec is not None and not synced_from_device:
            cand_raw_proc = cand_spec.process_name
        else:
            raw_p = cand.get("process_name")
            cand_raw_proc = str(raw_p).strip() if isinstance(raw_p, str) and raw_p.strip() else None
        cand_proc = _norm_process_name(cand_raw_proc, cand_pkg)
        if req_proc is None:
            if cand_proc is not None:
                continue
        elif req_proc.startswith(":"):
            if cand_proc != req_proc:
                continue
        else:
            if _effective_process_name(cand_raw_proc, cand_pkg) != req_proc:
                continue

        if req.version_code != 1:
            cand_vc = cand.get("version_code")
            if cand_vc is None and cand_spec is not None:
                cand_vc = cand_spec.version_code
            if cand_vc != req.version_code:
                continue

        if req.version_name != "0.1.0":
            cand_vn = cand.get("version_name")
            if cand_vn is None and cand_spec is not None:
                cand_vn = cand_spec.version_name
            if cand_vn != req.version_name:
                continue

        if req.label != "CatDroid":
            cand_lbl = (
                cand_spec.label
                if (cand_spec is not None and not synced_from_device)
                else cand.get("label")
            )
            if cand_lbl != req.label:
                continue

        # 9. Sink authority & component attributes
        cand_sink_auth = _effective_sink_authority(cand_pkg, cand_spec, cand)
        default_cand_sink = f"{cand_pkg}.catdroid.sink"
        if req.sink_authority is not None:
            if cand_sink_auth != req.sink_authority:
                continue
        else:
            if cand_sink_auth != default_cand_sink:
                continue

        attr_checks = (
            ("sink_exported", True),
            ("sink_grant_uri_permissions", True),
            ("sink_read_permission", None),
            ("sink_write_permission", None),
            ("probe_activity_task_affinity", None),
            ("probe_activity_launch_mode", None),
        )
        attrs_ok = True
        for attr_name, default_val in attr_checks:
            req_val = getattr(req, attr_name)
            if cand_spec is not None and not synced_from_device:
                cand_val = getattr(cand_spec, attr_name)
                if cand_val != req_val:
                    attrs_ok = False
                    break
            elif req_val != default_val:
                # Without an authoritative manifest_spec, we cannot confirm non-default attrs match.
                attrs_ok = False
                break
        if not attrs_ok:
            continue

        if queries_skipped:
            reason = "queries_skipped_for_target_sdk_le_29"
        elif cand_pkg == req_pkg and extra_perm_count == 0:
            reason = "exact_probe_match"
        else:
            reason = "existing_probe_covers_spec"

        sort_key = (
            extra_perm_count,
            0 if cand_pkg == req_pkg else 1,
            0 if cand_pkg == DEFAULT_BASE_PKG else 1,
        )
        ranked.append((sort_key, cand, reason))

    ranked.sort(key=lambda item: item[0])
    return [(cand, reason) for _, cand, reason in ranked]
