"""Evidence export: a defensive, reproducible audit report plus its raw JSON evidence file.

The report is intentionally an audit artifact -- it summarizes what the sandbox could observe and
reach, what was denied, and how to reproduce each probe. It never emits exploit code, payload
APKs, or weaponized Intents; the reproducible commands are the very CatDroid probes that produced
the findings.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

DEFAULT_TITLE = "CatDroid Defensive Security Audit Report"


# ---------------------------------------------------------------------------
# Small defensive accessors
# ---------------------------------------------------------------------------


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value if v not in (None, "")) or "-"
    if isinstance(value, dict):
        return ", ".join(f"{k}={_scalar(v)}" for k, v in value.items() if v not in (None, "")) or "-"
    return str(value)


def _result_data(section: Any) -> dict[str, Any]:
    """Accept either a canonical result envelope or a bare data dict."""
    value = _as_dict(section)
    if isinstance(value.get("data"), dict):
        return value["data"]
    return value


def _target_pkg(payload: dict[str, Any]) -> str:
    for candidate in (
        payload.get("target"),
        _result_data(payload.get("surface")).get("package_name"),
        _as_dict(payload.get("manifest_summary")).get("package_name"),
        _result_data(payload.get("sweep")).get("target_pkg"),
        _result_data(payload.get("diff")).get("target_pkg"),
        _as_dict(payload.get("probe")).get("pkg"),
    ):
        text = str(candidate or "").strip()
        if text:
            return text
    return ""


def _kv_table(rows: list[tuple[str, Any]]) -> list[str]:
    lines = ["| Field | Value |", "| --- | --- |"]
    for key, value in rows:
        escaped = _scalar(value).replace("|", "\\|") or "-"
        lines.append(f"| {key} | {escaped} |")
    return lines


def _list_section(title: str, values: list[Any]) -> list[str]:
    lines = [f"**{title}** ({len(values)})", ""]
    if not values:
        lines.append("- none")
    else:
        for value in values:
            if isinstance(value, dict):
                rendered = ", ".join(
                    f"{k}={_scalar(v)}" for k, v in value.items() if v not in (None, "", [], {})
                )
                lines.append(f"- {rendered or value}")
            else:
                lines.append(f"- {value}")
    lines.append("")
    return lines


# ---------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------


def _probe_scope_description(payload: dict[str, Any]) -> tuple[str, str]:
    """Return ``(probe_desc, mode_desc)`` from actual ``env`` / ``sweep`` evidence."""
    env_data = _result_data(payload.get("env"))
    if "requested_permissions" in env_data:
        declared_raw = env_data["requested_permissions"]
    else:
        declared_raw = env_data.get("declared")
    if "granted_permissions" in env_data:
        granted_raw = env_data["granted_permissions"]
    else:
        granted_raw = env_data.get("granted")
    declared_n = (
        len(declared_raw)
        if isinstance(declared_raw, list)
        else env_data.get("requested_permissions_count", env_data.get("declared_count"))
    )
    granted_n = (
        len(granted_raw)
        if isinstance(granted_raw, list)
        else env_data.get("granted_permissions_count", env_data.get("granted_count"))
    )
    if isinstance(declared_n, int) and declared_n > 0:
        g_part = f" / {granted_n} granted" if isinstance(granted_n, int) else ""
        probe_desc = f"installed probe ({declared_n} declared{g_part} permissions)"
    elif declared_n == 0:
        probe_desc = "installed zero-permission probe"
    else:
        probe_desc = "installed probe"

    sweep_data = _result_data(payload.get("sweep"))
    active = bool(sweep_data.get("active"))
    launch = bool(sweep_data.get("launch_activities"))
    if active and launch:
        mode_desc = "Active probing (bind/broadcast/activity launch)"
    elif active:
        mode_desc = "Active probing (bind/broadcast)"
    elif launch:
        mode_desc = "Active activity launch probing"
    else:
        mode_desc = "Read-only observation"
    return probe_desc, mode_desc


def _overview(payload: dict[str, Any], target: str) -> list[str]:
    probe = _as_dict(payload.get("probe"))
    rows: list[tuple[str, Any]] = [
        ("Target package", target or "(unspecified)"),
        ("Probe package", probe.get("pkg")),
        ("Device serial", probe.get("serial")),
        ("Probe alias", probe.get("alias")),
        ("Android user id", probe.get("user_id")),
        ("Report generated", payload.get("generated_at") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
    ]
    sections = [
        name
        for name in ("env", "surface", "sweep", "diff", "sink")
        if _as_dict(payload.get(name)) or payload.get(name)
    ]
    rows.append(("Sections collected", sections or ["none"]))
    probe_desc, mode_desc = _probe_scope_description(payload)
    rows.append(
        (
            "Scope",
            f"{mode_desc} from the {probe_desc}. "
            "No exploit code, payload APK, or persistent modification is produced.",
        )
    )
    return ["## Overview", "", *_kv_table(rows), ""]


def _identity_section(payload: dict[str, Any]) -> list[str]:
    env = payload.get("env")
    if not env:
        return []
    data = _result_data(env)
    detail = _as_dict(data.get("identity")) or data
    rows: list[tuple[str, Any]] = [
        ("Package", detail.get("package_name") or data.get("package_name")),
        ("UID", detail.get("uid") or data.get("uid")),
        ("PID", detail.get("pid") or data.get("pid")),
        ("SELinux context", detail.get("selinux") or detail.get("selinux_context")),
        ("Android user id", detail.get("user_id")),
        ("Enumeration outcome", _as_dict(env).get("outcome")),
    ]
    granted = _as_list(data.get("granted_permissions") or data.get("granted"))
    declared = _as_list(data.get("requested_permissions") or data.get("declared"))
    lines = ["## Sandbox Identity", "", *_kv_table(rows), ""]
    if declared:
        lines += [f"**Declared permissions** ({len(declared)})", ""]
        lines += [f"- `{perm}`" for perm in declared]
        lines.append("")
    if granted:
        lines += [f"**Granted permissions** ({len(granted)})", ""]
        lines += [f"- `{perm}`" for perm in granted]
        lines.append("")
    return lines


def _surface_section(payload: dict[str, Any]) -> list[str]:
    surface = payload.get("surface")
    if not surface:
        return []
    data = _result_data(surface)
    comparison = _as_dict(data.get("sandbox_comparison"))
    exported = _as_dict(comparison.get("exported_components_sandbox"))
    manifest_components = _as_dict(data.get("manifest_components"))
    resolver_components = _as_dict(data.get("resolver_components"))
    rows: list[tuple[str, Any]] = [
        ("Exists on device", data.get("exists_on_device", _as_dict(surface).get("outcome") != "not_found")),
        ("Visible from sandbox", comparison.get("visible_from_sandbox")),
        ("Sandbox note", comparison.get("summary")),
        ("Manifest decoded", bool(manifest_components)),
        ("ContentProvider authorities", len(_as_list(data.get("content_provider_authorities")))),
        ("Deep links discovered", len(_as_list(data.get("deeplinks")))),
    ]
    for kind in ("activities", "services", "receivers", "providers"):
        exported_count = len(_as_list(exported.get(kind)))
        manifest_count = len(_as_list(manifest_components.get(kind)))
        resolver_count = len(_as_list(resolver_components.get(kind)))
        rows.append((f"{kind.capitalize()} (sandbox / manifest / dumpsys)", f"{exported_count} / {manifest_count} / {resolver_count}"))

    lines = ["## Attack Surface", "", *_kv_table(rows), ""]
    for kind in ("activities", "services", "receivers", "providers"):
        names: list[str] = []
        for row in _as_list(exported.get(kind)):
            if isinstance(row, dict) and row.get("name"):
                names.append(str(row["name"]))
        if not names:
            for row in _as_list(manifest_components.get(kind)):
                if isinstance(row, dict) and row.get("name") and row.get("exported"):
                    names.append(str(row["name"]))
        lines += _list_section(f"Exported {kind}", names)
    authorities = [
        _scalar(row.get("authority"))
        for row in _as_list(data.get("content_provider_authorities"))
        if isinstance(row, dict) and row.get("authority")
    ]
    if authorities:
        lines += _list_section("Provider authorities", authorities)
    return lines


def _sweep_section(payload: dict[str, Any]) -> list[str]:
    sweep = payload.get("sweep")
    if not sweep:
        return []
    data = _result_data(sweep)
    summary = _as_dict(data.get("summary"))
    rows: list[tuple[str, Any]] = [
        ("Outcome", _as_dict(sweep).get("outcome")),
        ("Total probed", data.get("total_probed", summary.get("total_probed"))),
        ("Sandbox visible", data.get("sandbox_visible")),
        ("Active probes (bind / broadcast)", data.get("active")),
        ("Activity launches", data.get("launch_activities")),
        ("Permission-protected included", data.get("include_protected")),
    ]
    for key in ("accessible", "denied", "exceptions", "not_found", "errors"):
        bucket = _as_dict(summary.get(key))
        rows.append((f"{key.replace('_', ' ').capitalize()} count", bucket.get("count", 0)))

    lines = ["## Sweep Findings", "", *_kv_table(rows), ""]
    for key, heading in (
        ("accessible", "Accessible components (reached from the sandbox)"),
        ("denied", "Denied components (permission enforced)"),
        ("exceptions", "Target exceptions / crashes observed"),
        ("not_found", "Unresolvable components"),
        ("errors", "Probe errors (transport / protocol)"),
    ):
        bucket = _as_dict(summary.get(key))
        components = _as_list(bucket.get("components"))
        uris = _as_list(bucket.get("uris"))
        if components or uris:
            lines += _list_section(heading, [*components, *uris])
    return lines


def _diff_section(payload: dict[str, Any]) -> list[str]:
    diff = payload.get("diff")
    if not diff:
        return []
    data = _result_data(diff)
    summary = _as_dict(data.get("summary"))
    left = _as_dict(data.get("left"))
    right = _as_dict(data.get("right"))
    rows: list[tuple[str, Any]] = [
        ("Mode", data.get("mode")),
        ("Left identity", f"{left.get('alias')} @ {left.get('serial')} (pkg {left.get('pkg')})"),
        ("Right identity", f"{right.get('alias')} @ {right.get('serial')} (pkg {right.get('pkg')})"),
        ("Sandbox visibility left / right", f"{_scalar(_as_dict(data.get('sandbox_visibility')).get('left'))} / {_scalar(_as_dict(data.get('sandbox_visibility')).get('right'))}"),
        ("Only left accessible", summary.get("only_left_accessible", len(_as_list(data.get("only_left_accessible"))))),
        ("Only right accessible", summary.get("only_right_accessible", len(_as_list(data.get("only_right_accessible"))))),
        ("Outcome diffs", summary.get("outcome_diffs", len(_as_list(data.get("outcome_diffs"))))),
        ("Visibility diffs", summary.get("visibility_diffs", len(_as_list(data.get("visibility_diffs"))))),
        ("Identical", summary.get("identical")),
    ]
    lines = ["## Diff Summary", "", *_kv_table(rows), ""]
    lines += _list_section("Only left accessible", _as_list(data.get("only_left_accessible")))
    lines += _list_section("Only right accessible", _as_list(data.get("only_right_accessible")))
    lines += _list_section("Per-component outcome differences", _as_list(data.get("outcome_diffs")))
    lines += _list_section("Visibility differences", _as_list(data.get("visibility_diffs")))
    return lines


def _sink_section(payload: dict[str, Any]) -> list[str]:
    sink = payload.get("sink") or payload.get("sink_events")
    if not sink:
        return []
    data = _result_data(sink)
    events = _as_list(data.get("events"))
    pending = _as_list(data.get("pending_intents") or data.get("pending_intents_captured"))
    lines = ["## Sink / PendingIntent Captures", ""]
    lines += _list_section("Captured sink events", events[:25])
    lines += _list_section("Captured PendingIntents", pending[:25])
    if len(events) > 25:
        lines += [f"_Only the first 25 of {len(events)} events are shown; see evidence.json for the full set._", ""]
    return lines


def _command_section(payload: dict[str, Any], target: str) -> list[str]:
    sweep_data = _result_data(payload.get("sweep"))
    surface_data = _result_data(payload.get("surface"))
    diff_data = _result_data(payload.get("diff"))
    summary = _as_dict(sweep_data.get("summary"))
    commands: list[str] = ["```bash", "catdroid env --json"]
    if target:
        commands.append(f"catdroid surface {target} --json")
    if sweep_data:
        kinds = _as_list(sweep_data.get("kinds"))
        kinds_arg = f"--kinds {','.join(str(k) for k in kinds)} " if kinds else ""
        commands.append(f"catdroid sweep {target} {kinds_arg}--limit {sweep_data.get('limit', 30)} --json")
    if surface_data.get("sandbox_comparison"):
        commands.append(f"catdroid report --target {target} --out catdroid-evidence --include-sweep --json")
    if diff_data:
        left = _as_dict(diff_data.get("left"))
        right = _as_dict(diff_data.get("right"))
        commands.append(
            f"catdroid diff {target} --mode {diff_data.get('mode', 'surface')} "
            f"--left-alias {left.get('alias')} --right-alias {right.get('alias')} --json"
        )
    for uri in _as_list(_as_dict(summary.get("accessible")).get("uris"))[:10]:
        commands.append(f"catdroid provider query {uri} --limit 5 --json")
    for component in _as_list(_as_dict(summary.get("accessible")).get("components"))[:10]:
        kind = "activity"
        for candidate in ("activities", "services", "receivers", "providers"):
            if str(component) in {
                str(item.get("component"))
                for item in _as_list(sweep_data.get("results"))
                if isinstance(item, dict) and item.get("kind") == candidate
            }:
                kind = candidate[:-1] if candidate.endswith("s") else candidate
                break
        commands.append(
            f"catdroid vis resolve --kind {kind} --target-pkg {target} --component {component} --json"
        )
    commands.append("```")
    lines = ["## Reproducible CLI Commands", "", "Every command below is a benign, read-only CatDroid probe.", ""]
    lines += commands
    lines.append("")
    probe_desc, _ = _probe_scope_description(payload)
    lines += [
        "## Notes and Limitations",
        "",
        f"- Findings describe reachability from the {probe_desc}'s sandbox and are",
        "  bounded by package-visibility rules (Android 11+) and by the probe's granted permissions.",
        "- A `denied` or `target_exception` outcome is a defensive signal, not a confirmed vulnerability.",
        "- No exploit code, weaponized Intent chain, or standalone payload APK is generated by this report.",
        "",
    ]
    return lines


# ---------------------------------------------------------------------------
# Export entrypoint
# ---------------------------------------------------------------------------


def render_report(payload: dict[str, Any], *, title: str | None = None) -> str:
    """Render the Markdown defensive audit report for an evidence payload."""
    safe_payload = _as_dict(payload)
    target = _target_pkg(safe_payload)
    report_title = str(title or DEFAULT_TITLE).strip() or DEFAULT_TITLE
    lines: list[str] = [
        f"# {report_title}",
        "",
        f"_Generated by CatDroid on {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}._",
        "",
    ]
    lines += _overview(safe_payload, target)
    lines += _identity_section(safe_payload)
    lines += _surface_section(safe_payload)
    lines += _sweep_section(safe_payload)
    lines += _diff_section(safe_payload)
    lines += _sink_section(safe_payload)
    lines += _command_section(safe_payload, target)
    return "\n".join(lines).rstrip() + "\n"


def export_evidence_report(
    payload: dict[str, Any],
    out_dir: str | Path,
    *,
    title: str | None = None,
) -> dict[str, Any]:
    """Write ``evidence.json`` and a defensive ``report.md`` into ``out_dir``."""
    out_path = Path(out_dir).expanduser()
    out_path.mkdir(parents=True, exist_ok=True)
    evidence_path = out_path / "evidence.json"
    report_path = out_path / "report.md"

    evidence_text = json.dumps(_as_dict(payload), indent=2, ensure_ascii=False, default=str) + "\n"
    report_text = render_report(payload, title=title)

    evidence_path.write_text(evidence_text, encoding="utf-8")
    report_path.write_text(report_text, encoding="utf-8")
    bytes_written = len(evidence_text.encode("utf-8")) + len(report_text.encode("utf-8"))

    return {
        "ok": True,
        "outcome": "allowed",
        "data": {
            "out_dir": str(out_path),
            "report_path": str(report_path),
            "evidence_path": str(evidence_path),
            "bytes_written": bytes_written,
        },
        "error": None,
    }
