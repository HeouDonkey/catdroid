"""Zero-permission sandbox reconnaissance: env, package visibility, filesystem, attack surface."""

from __future__ import annotations

import re
import time
from typing import Any

VIEW_ACTION = "android.intent.action.VIEW"
SAMPLE_TOKEN = "catdroid"
DEFAULT_DEEPLINK_LIMIT = 25

# Standard opaque URI schemes that use `scheme:ssp` rather than `scheme://host`.
_OPAQUE_SCHEMES: frozenset[str] = frozenset(
    {
        "mailto",
        "tel",
        "sms",
        "smsto",
        "mms",
        "mmsto",
        "geo",
        "package",
        "about",
        "data",
        "urn",
        "sip",
    }
)

_DUMPSYS_PATH_TYPES = {
    "LITERAL": "path",
    "PREFIX": "path_prefix",
    "PATTERN": "path_pattern",
    "ADVANCED": "path_advanced_pattern",
    "SUFFIX": "path_suffix",
}
_PATTERN_MATCHER_RE = re.compile(r"PatternMatcher\s*\{\s*([A-Z_]+)\s*[:\s]\s*(.*?)\s*\}", re.S)
_QUOTED_AUTHORITY_RE = re.compile(r'^"([^"]+)"(?:\s*:\s*(-?\d+))?')
_TRAILING_PORT_RE = re.compile(r'^(.*?)\s*:\s*(-?\d+)\s*$')


def _unquote_dumpsys(raw: str) -> str:
    raw = (raw or "").strip()
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1]
    return raw


def parse_dumpsys_path(raw: str) -> tuple[str, str]:
    """Normalize a dumpsys ``Path:`` entry to ``(path_kind, value)``.

    Handles ``"PatternMatcher{PREFIX: /secret}"`` and the older ``PatternMatcher{PREFIX "/secret"}``
    spellings as well as bare paths.
    """
    text = _unquote_dumpsys(raw)
    m = _PATTERN_MATCHER_RE.match(text)
    if m:
        kind = _DUMPSYS_PATH_TYPES.get(m.group(1).upper(), "path")
        value = _unquote_dumpsys(m.group(2))
        return kind, value
    if ":" in text and text.split(":", 1)[0].upper() in _DUMPSYS_PATH_TYPES:
        kind, value = text.split(":", 1)
        return _DUMPSYS_PATH_TYPES[kind.upper()], _unquote_dumpsys(value)
    return "path", text


def parse_dumpsys_authority(raw: str) -> tuple[str, str]:
    """Normalize a dumpsys ``Authority:`` entry (``"open": -1`` / ``open": -1``) to ``(host, port)``."""
    text = _unquote_dumpsys(raw)
    # dumpsys quotes the host and appends ": <port>"; the surface parser may have stripped only
    # the leading quote, so match on whatever is left of the quoted-host form first.
    m = _QUOTED_AUTHORITY_RE.match(text)
    if m:
        port = m.group(2) or ""
        return m.group(1), "" if port in ("", "-1") else port
    text = _unquote_dumpsys(text)
    m = _TRAILING_PORT_RE.search(text)
    if m:
        return m.group(1).strip().strip('"'), "" if m.group(2) in ("", "-1") else m.group(2)
    return text.strip().strip('"'), ""


def sample_from_pattern(pattern: str) -> str:
    """Turn a regex ``pathPattern`` into a concrete, harmless sample path."""
    out = pattern
    # Greedy/lazy dot wildcards and character classes collapse to a fixed token.
    out = re.sub(r"\.[*+]\??", SAMPLE_TOKEN, out)
    out = re.sub(r"\\[dwsDSW]", SAMPLE_TOKEN, out)
    out = re.sub(r"\[[^\]]*\][*+?]?", SAMPLE_TOKEN, out)
    # Remaining regex syntax is dropped; alternation keeps its first branch.
    if "|" in out:
        parts = [p for p in out.split("|") if p]
        out = parts[0] if parts else out
    out = re.sub(r"[\\^$.|?*+()\[\]{}]", "", out)
    out = re.sub(rf"{SAMPLE_TOKEN}(?:/{SAMPLE_TOKEN})+", SAMPLE_TOKEN, out)
    return out.strip()


def _sample_path(row: dict[str, Any]) -> str:
    """Derive a concrete path sample from a deeplink row's path keys (empty when unconstrained)."""
    if row.get("path"):
        return _ensure_leading_slash(str(row["path"]))
    if row.get("path_prefix"):
        prefix = _ensure_leading_slash(str(row["path_prefix"]))
        return prefix.rstrip("/") + "/test"
    if row.get("path_suffix"):
        return "/catdroid" + str(row["path_suffix"])
    for key in ("path_pattern", "path_advanced_pattern"):
        if row.get(key):
            sample = sample_from_pattern(str(row[key]))
            return _ensure_leading_slash(sample) if sample else ""
    return ""


def _ensure_leading_slash(path: str) -> str:
    return path if path.startswith("/") else "/" + path


def _sample_from_row(
    scheme: str,
    host: str,
    port: str,
    row: dict[str, Any],
    *,
    probe_pkg: str = "",
) -> tuple[str | None, bool]:
    """Return ``(sample_uri, is_scheme_only_fallback)`` for one deeplink filter row."""
    scheme = (scheme or "").strip()
    if not scheme:
        return None, False
    if row.get("ssp"):
        return f"{scheme}:{row['ssp']}", False
    if row.get("ssp_prefix"):
        return f"{scheme}:{str(row['ssp_prefix']).rstrip('/')}test", False
    if row.get("ssp_pattern"):
        sample = sample_from_pattern(str(row["ssp_pattern"]))
        return (f"{scheme}:{sample}" if sample else None), False
    authority = (host or "").strip()
    port_clean = (port or "").strip()
    if port_clean and port_clean not in ("-1",):
        if not authority:
            return None, False
        authority = f"{authority}:{port_clean}"
    if authority:
        return f"{scheme}://{authority}{_sample_path(row)}", False
    # Scheme-only `<data android:scheme="..."/>` (common in system apps such as `package:` or
    # `tel:`/`mailto:`): synthesize a minimal valid sample instead of silently dropping it.
    scheme_low = scheme.lower()
    if scheme_low == "package":
        return f"package:{probe_pkg or 'dev.catdroid.agent'}", True
    if scheme_low in _OPAQUE_SCHEMES:
        return f"{scheme}:{SAMPLE_TOKEN}", True
    return f"{scheme}://{SAMPLE_TOKEN}{_sample_path(row)}", True


def _synthesize_deeplink_candidates(
    surface_data: dict[str, Any] | None,
    *,
    limit: int = DEFAULT_DEEPLINK_LIMIT,
    probe_pkg: str = "",
) -> tuple[list[dict[str, str]], int]:
    """Collect sample deep-link URIs plus count of rows skipped without scheme/authority.

    Explicit host/ssp deep links are ordered ahead of scheme-only fallbacks so concrete routes
    are never crowded out under ``limit``.
    """
    cap = max(1, int(limit))
    specific: list[dict[str, str]] = []
    scheme_only: list[dict[str, str]] = []
    seen: set[str] = set()
    skipped_without_authority = 0

    def push(
        uri: str | None,
        *,
        is_fallback: bool,
        mime_type: str = "",
        component: str = "",
    ) -> None:
        nonlocal skipped_without_authority
        if not uri:
            skipped_without_authority += 1
            return
        if uri in seen:
            return
        seen.add(uri)
        bucket = scheme_only if is_fallback else specific
        bucket.append({"uri": uri, "mime_type": mime_type or "", "component": component or ""})

    for row in (surface_data or {}).get("deeplinks") or []:
        if not isinstance(row, dict):
            continue
        uri, is_fallback = _sample_from_row(
            str(row.get("scheme") or ""),
            str(row.get("host") or ""),
            str(row.get("port") or ""),
            row,
            probe_pkg=probe_pkg,
        )
        push(
            uri,
            is_fallback=is_fallback,
            mime_type=str(row.get("mime_type") or ""),
            component=str(row.get("component") or ""),
        )

    activities = ((surface_data or {}).get("resolver_components") or {}).get("activities") or []
    for comp in activities:
        component = str(comp.get("component") or "")
        for flt in comp.get("intent_filters") or []:
            actions = [str(a).strip('"') for a in flt.get("actions") or []]
            if VIEW_ACTION not in actions:
                continue
            schemes = [_unquote_dumpsys(str(s)) for s in flt.get("schemes") or []]
            hosts: list[tuple[str, str]] = [parse_dumpsys_authority(str(a)) for a in flt.get("authorities") or []]
            path_specs: list[tuple[str, str]] = [parse_dumpsys_path(str(p)) for p in flt.get("paths") or []]
            mimes = [_unquote_dumpsys(str(m)) for m in flt.get("mime_types") or []]
            if not hosts:
                hosts = [("", "")]
            if not path_specs:
                path_specs = [("", "")]
            for scheme in schemes:
                for host, port in hosts:
                    for kind, value in path_specs:
                        row = {kind: value} if kind else {}
                        for mime in mimes or [""]:
                            uri, is_fallback = _sample_from_row(
                                scheme, host, port, row, probe_pkg=probe_pkg
                            )
                            push(uri, is_fallback=is_fallback, mime_type=mime, component=component)
    return (specific + scheme_only)[:cap], skipped_without_authority


def synthesize_deeplink_uris(
    surface_data: dict[str, Any] | None,
    *,
    limit: int = DEFAULT_DEEPLINK_LIMIT,
    probe_pkg: str = "",
) -> list[dict[str, str]]:
    """Collect concrete sample URIs from ``deeplinks`` rows and dumpsys activity intent filters.

    Returns an ordered, de-duplicated list of ``{uri, mime_type, component}`` candidates (bounded
    by ``limit``) that can be probed with an ``android.intent.action.VIEW`` Intent.
    """
    candidates, _ = _synthesize_deeplink_candidates(
        surface_data, limit=limit, probe_pkg=probe_pkg
    )
    return candidates


class _ReconMixin:
    """What the sandbox can see, resolve, read, and reach on the target device."""

    def env(self, *, observe: bool = False, observe_pkg: str | None = None) -> dict[str, Any]:
        return self._call("env.info", {}, observe=observe, observe_pkg=observe_pkg)

    def vis_packages(
        self,
        *,
        filter_str: str = "",
        third_party_only: bool = False,
        limit: int = 200,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "vis.packages",
            {"filter": filter_str, "third_party_only": third_party_only, "limit": limit},
            observe=observe,
            observe_pkg=observe_pkg,
        )

    def vis_package(
        self,
        target_pkg: str,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "vis.package",
            {"package": target_pkg},
            observe=observe,
            observe_pkg=observe_pkg or target_pkg,
        )

    def vis_resolve(
        self,
        *,
        kind: str = "activity",
        action: str = "",
        data_uri: str = "",
        mime_type: str = "",
        categories: list[str] | None = None,
        target_pkg: str = "",
        component: str = "",
        match_default_only: bool = False,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "vis.resolve",
            {
                "kind": kind,
                "action": action,
                "data_uri": data_uri,
                "mime_type": mime_type,
                "categories": categories or [],
                "package": target_pkg,
                "component": component,
                "match_default_only": match_default_only,
            },
            observe=observe,
            observe_pkg=observe_pkg or (target_pkg or None),
        )

    def fs_check(
        self,
        paths: list[str],
        *,
        read_bytes: int = 0,
        list_dir: bool = False,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "fs.check",
            {"paths": paths, "read_bytes": read_bytes, "list_dir": list_dir},
            observe=observe,
            observe_pkg=observe_pkg,
        )

    def spike_hidden_api(
        self,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call("spike.hidden_api", {}, observe=observe, observe_pkg=observe_pkg)

    def surface(
        self,
        target_pkg: str,
        *,
        with_agent: bool = True,
        with_manifest: bool = True,
        exported_only: bool | None = None,
        unprotected_only: bool = False,
        kinds: list[str] | None = None,
        filter_str: str = "",
        offset: int = 0,
        limit: int | None = None,
    ) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod
        from catdroid.adb.surface_filter import filter_and_compact_surface, normalize_kinds

        if offset < 0:
            raise ValueError("surface offset must be >= 0")
        if limit is not None and limit < 1:
            raise ValueError("surface limit must be >= 1")
        selected_kinds = normalize_kinds(kinds) if kinds is not None else None

        t0 = time.monotonic()
        raw_dump = self.adb.dumpsys_package(target_pkg)
        parsed = _session_mod.parse_dumpsys_package(raw_dump, target_pkg)

        sandbox_probe_pkg: str | None = None
        if with_agent and parsed.get("exists_on_device"):
            vis_res = self.vis_package(target_pkg)
            sandbox_probe_pkg = self.pkg
            parsed = _session_mod.merge_sandbox_visibility(parsed, vis_res.get("data"))

        if with_manifest and parsed.get("exists_on_device"):
            pull_manifest = getattr(self.adb, "pull_package_manifest_axml", None)
            manifest_data = pull_manifest(target_pkg) if callable(pull_manifest) else None
            parsed = _session_mod.merge_manifest_surface(parsed, manifest_data)

        result: dict[str, Any] = {
            "ok": True,
            "outcome": "allowed" if parsed.get("exists_on_device") else "not_found",
            "serial": self.serial,
            "probe_package": sandbox_probe_pkg,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": parsed,
            "error": None,
        }
        has_filter_query = (
            exported_only is not None
            or unprotected_only
            or selected_kinds is not None
            or bool(filter_str.strip())
            or offset > 0
            or limit is not None
        )
        if not has_filter_query:
            return result
        return filter_and_compact_surface(
            result,
            mode_kind="surface",
            exported_only=exported_only,
            unprotected_only=unprotected_only,
            selected_kinds=selected_kinds,
            filter_str=filter_str,
            offset=offset,
            limit=limit if limit is not None else 10_000,
            include_permissions=True,
            default_limit_used=False,
        )

    def deeplink_probe(
        self,
        target_pkg: str,
        *,
        launch: bool = False,
        limit: int = DEFAULT_DEEPLINK_LIMIT,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        """Resolve (and optionally launch) concrete sample URIs for a package's exported deep links.

        URI candidates come from the manifest ``deeplinks`` rows and the dumpsys activity resolver
        table; each is probed with an ``android.intent.action.VIEW`` ``vis_resolve`` against the
        target package, and with ``launch=True`` also started through the trampoline.
        """
        t0 = time.monotonic()
        surface_res = self.surface(target_pkg, with_agent=True, with_manifest=True)
        surface_data = surface_res.get("data") or {}
        candidates, skipped_without_authority = _synthesize_deeplink_candidates(
            surface_data,
            limit=limit,
            probe_pkg=str(getattr(self, "pkg", "") or ""),
        )

        eff_observe_pkg = observe_pkg or target_pkg
        results: list[dict[str, Any]] = []
        for cand in candidates:
            uri = cand["uri"]
            entry: dict[str, Any] = {"uri": uri, "source_component": cand.get("component") or None}
            try:
                resolved = self.vis_resolve(
                    kind="activity",
                    action=VIEW_ACTION,
                    data_uri=uri,
                    mime_type=cand.get("mime_type") or "",
                    target_pkg=target_pkg,
                    observe=observe,
                    observe_pkg=eff_observe_pkg,
                )
                matches = (resolved.get("data") or {}).get("matches") or []
                entry["resolve_outcome"] = resolved.get("outcome")
                entry["resolved"] = bool(matches)
                entry["resolves_to"] = [
                    {"component": m.get("name"), "exported": m.get("exported"), "launch_mode": m.get("launch_mode")}
                    for m in matches
                    if isinstance(m, dict)
                ]
                if resolved.get("error"):
                    entry["resolve_error"] = resolved.get("error")
                if observe and resolved.get("observation") is not None:
                    entry["resolve_observation"] = resolved["observation"]
            except Exception as exc:
                entry["resolve_outcome"] = "error"
                entry["resolved"] = False
                entry["resolve_error"] = {"code": "ERR_DEEPLINK_RESOLVE", "message": str(exc)}
            if launch:
                try:
                    launched = self.activity_start(
                        {"action": VIEW_ACTION, "data_uri": uri, "package": target_pkg},
                        mode="trampoline",
                        observe=observe,
                        observe_pkg=eff_observe_pkg,
                    )
                    entry["launch_outcome"] = launched.get("outcome")
                    if launched.get("error"):
                        entry["launch_error"] = launched.get("error")
                    if observe and launched.get("observation") is not None:
                        entry["launch_observation"] = launched["observation"]
                except Exception as exc:
                    entry["launch_outcome"] = "error"
                    entry["launch_error"] = {"code": "ERR_DEEPLINK_LAUNCH", "message": str(exc)}
            results.append(entry)

        return {
            "ok": True,
            "outcome": "allowed" if surface_data.get("exists_on_device") else "not_found",
            "serial": self.serial,
            "target_pkg": target_pkg,
            "count": len(results),
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "target_pkg": target_pkg,
                "uris_probed": [r["uri"] for r in results],
                "launch": bool(launch),
                "limit": int(limit),
                "skipped_without_authority": skipped_without_authority,
                "results": results,
            },
            "error": None,
        }
