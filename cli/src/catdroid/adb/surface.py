"""Lightweight host-side `dumpsys package` parser paired with sandbox visibility comparison."""

from __future__ import annotations

import re
from typing import Any

from catdroid.spawn.axml_parser import parse_manifest_axml

RESOLVER_SECTIONS = {
    "Activity Resolver Table:": "activities",
    "Service Resolver Table:": "services",
    "Receiver Resolver Table:": "receivers",
    "Provider Resolver Table:": "providers",
}

COMPONENT_LINE_RE = re.compile(r"^\s+[0-9a-fA-F]+\s+([A-Za-z0-9_.]+/[A-Za-z0-9_.$]+)(?:\s+filter\s+([0-9a-fA-F]+))?")
_PACKAGE_HEADER_RE = re.compile(r"^\s*Package\s+\[([^\]]+)\]")


def parse_dumpsys_package(raw: str, target_pkg: str) -> dict[str, Any]:
    """Extract structured attack-surface metadata from `adb shell dumpsys package <pkg>`."""
    lines = raw.splitlines()
    result: dict[str, Any] = {
        "package_name": target_pkg,
        "exists_on_device": False,
        "metadata": {},
        "defined_permissions": [],
        "requested_permissions": [],
        "content_provider_authorities": [],
        "resolver_components": {
            "activities": [],
            "services": [],
            "receivers": [],
            "providers": [],
        },
    }

    if not raw.strip() or f"Unable to find package: {target_pkg}" in raw:
        return result

    # Verify that an actual Package [<target_pkg>] header exists (avoid false positives from unrelated Resolver Tables).
    if not re.search(rf"^\s*Package\s+\[{re.escape(target_pkg)}\]", raw, re.MULTILINE):
        return result
    result["exists_on_device"] = True

    resolver_map: dict[str, dict[str, dict[str, Any]]] = {
        "activities": {},
        "services": {},
        "receivers": {},
        "providers": {},
    }

    current_resolver: str | None = None
    current_comp: dict[str, Any] | None = None
    current_filter: dict[str, Any] | None = None
    in_permissions = False
    in_authorities = False
    in_package_block = False
    in_hidden_system_packages = False
    in_requested_perms = False
    in_install_perms = False

    for line in lines:
        stripped = line.strip()

        if stripped == "Hidden system packages:":
            current_resolver = None
            in_permissions = False
            in_authorities = False
            in_package_block = False
            in_hidden_system_packages = True
            in_requested_perms = False
            in_install_perms = False
            continue

        # Detect top-level sections
        matched_section = False
        for header, kind in RESOLVER_SECTIONS.items():
            if line.startswith(header):
                current_resolver = kind
                current_comp = None
                current_filter = None
                in_permissions = False
                in_authorities = False
                in_package_block = False
                in_requested_perms = False
                in_install_perms = False
                matched_section = True
                break
        if matched_section:
            continue

        if line.startswith("Permissions:"):
            current_resolver = None
            in_permissions = True
            in_authorities = False
            in_package_block = False
            in_requested_perms = False
            in_install_perms = False
            continue

        if line.startswith("ContentProvider Authorities:"):
            current_resolver = None
            in_permissions = False
            in_authorities = True
            in_package_block = False
            in_requested_perms = False
            in_install_perms = False
            continue

        m_pkg = _PACKAGE_HEADER_RE.match(line)
        if m_pkg:
            current_resolver = None
            in_permissions = False
            in_authorities = False
            in_package_block = (m_pkg.group(1) == target_pkg) and not in_hidden_system_packages
            in_requested_perms = False
            in_install_perms = False
            continue

        if line.startswith(("Domain verification status:", "Registered ContentProviders:", "Key Set Manager:", "Dexopt state:")):
            current_resolver = None
            in_permissions = False
            in_authorities = False
            in_requested_perms = False
            in_install_perms = False
            if line.startswith(("Dexopt state:", "Key Set Manager:")):
                in_package_block = False
            continue

        # Parse Resolver Table entries
        if current_resolver is not None:
            m = COMPONENT_LINE_RE.match(line)
            if m:
                comp_name = m.group(1)
                flt_id = m.group(2)
                bucket = resolver_map[current_resolver]
                current_comp = bucket.setdefault(
                    comp_name,
                    {"component": comp_name, "filters": {}},
                )
                key = flt_id or f"anon_{len(current_comp['filters'])}"
                current_filter = current_comp["filters"].setdefault(
                    key,
                    {
                        "actions": [],
                        "categories": [],
                        "schemes": [],
                        "authorities": [],
                        "paths": [],
                        "mime_types": [],
                    },
                )
                continue
            if current_filter is not None:
                if stripped.startswith("Action:"):
                    _append_unique(current_filter["actions"], _unquote(stripped.removeprefix("Action:")))
                elif stripped.startswith("Category:"):
                    _append_unique(current_filter["categories"], _unquote(stripped.removeprefix("Category:")))
                elif stripped.startswith("Scheme:"):
                    _append_unique(current_filter["schemes"], _unquote(stripped.removeprefix("Scheme:")))
                elif stripped.startswith("Authority:"):
                    _append_unique(current_filter["authorities"], _unquote(stripped.removeprefix("Authority:")))
                elif stripped.startswith("Path:"):
                    _append_unique(current_filter["paths"], stripped.removeprefix("Path:").strip())
                elif stripped.startswith("StaticType:"):
                    _append_unique(current_filter["mime_types"], _unquote(stripped.removeprefix("StaticType:")))
                elif stripped.startswith("Type:"):
                    _append_unique(current_filter["mime_types"], _unquote(stripped.removeprefix("Type:")))
            continue

        # Parse Permissions section
        if in_permissions:
            m_perm = re.match(r"^\s*Permission\s+\[([^\]]+)\]", line)
            if m_perm:
                result["defined_permissions"].append({"name": m_perm.group(1)})
            elif result["defined_permissions"] and "prot=" in stripped:
                m_prot = re.search(r"prot=([^\s]+)", stripped)
                if m_prot:
                    result["defined_permissions"][-1]["protection"] = m_prot.group(1)
            continue

        # Parse ContentProvider Authorities
        if in_authorities:
            m_auth = re.match(r"^\s*\[([^\]]+)\]:", line)
            if m_auth:
                result["content_provider_authorities"].append({"authority": m_auth.group(1)})
            elif result["content_provider_authorities"] and "Provider{" in stripped:
                m_prov = re.search(r"Provider\{[0-9a-fA-F]+\s+([^\}]+)\}", stripped)
                if m_prov:
                    result["content_provider_authorities"][-1]["provider"] = m_prov.group(1)
            continue

        # Parse Package [...] metadata block
        if in_package_block:
            if stripped == "requested permissions:":
                in_requested_perms = True
                in_install_perms = False
                continue
            if stripped == "install permissions:":
                in_requested_perms = False
                in_install_perms = True
                continue
            if stripped.startswith(("User ", "declared permissions:")):
                in_requested_perms = False
                in_install_perms = False
                continue

            if in_requested_perms:
                if (
                    not stripped
                    or stripped.endswith(":")
                    or stripped.startswith("User ")
                    or any(ch in stripped for ch in (" ", "=", "[", "\t"))
                ):
                    in_requested_perms = False
                else:
                    _append_unique(result["requested_permissions"], stripped)
                    continue

            if in_install_perms:
                if stripped.startswith(("firstInstallTime=", "lastUpdateTime=", "versionCode=", "versionName=", "codePath=", "sharedUser=", "processName=", "flags=[")):
                    in_install_perms = False
                elif stripped.startswith("User ") or stripped.endswith(":"):
                    in_install_perms = False
                    continue
                else:
                    continue

            if "processName=" in stripped and "process_name" not in result["metadata"]:
                m_proc = re.search(r"\bprocessName=([^\s]+)", stripped)
                if m_proc:
                    result["metadata"]["process_name"] = m_proc.group(1).strip()

            if stripped.startswith("versionCode="):
                for key in ("versionCode", "minSdk", "targetSdk"):
                    mk = re.search(rf"{key}=(\d+)", stripped)
                    if mk:
                        snake = {"versionCode": "version_code", "minSdk": "min_sdk", "targetSdk": "target_sdk"}[key]
                        result["metadata"][snake] = int(mk.group(1))
            elif stripped.startswith("versionName="):
                result["metadata"]["version_name"] = stripped.removeprefix("versionName=").strip()
            elif stripped.startswith("codePath="):
                result["metadata"]["code_path"] = stripped.removeprefix("codePath=").strip()
            elif stripped.startswith("sharedUser="):
                result["metadata"]["shared_user"] = stripped.removeprefix("sharedUser=").strip()
            elif stripped.startswith("firstInstallTime="):
                result["metadata"]["first_install_time"] = stripped.removeprefix("firstInstallTime=").strip()
            elif stripped.startswith("lastUpdateTime="):
                result["metadata"]["last_update_time"] = stripped.removeprefix("lastUpdateTime=").strip()
            elif stripped.startswith("flags=["):
                flags_str = stripped.removeprefix("flags=[").rstrip("]").strip()
                flags = flags_str.split()
                result["metadata"]["flags"] = flags
                result["metadata"]["system"] = "SYSTEM" in flags
                result["metadata"]["debuggable"] = "DEBUGGABLE" in flags
                result["metadata"]["allow_backup"] = "ALLOW_BACKUP" in flags

    for kind, comp_map in resolver_map.items():
        items: list[dict[str, Any]] = []
        for comp_name, entry in sorted(comp_map.items()):
            items.append(
                {
                    "component": comp_name,
                    "intent_filters": list(entry["filters"].values()),
                }
            )
        result["resolver_components"][kind] = items

    return result


def merge_sandbox_visibility(surface: dict[str, Any], vis_pkg: dict[str, Any] | None) -> dict[str, Any]:
    """Attach zero-permission sandbox comparison onto parsed shell-side surface."""
    if vis_pkg is None:
        return surface

    visible = bool(vis_pkg.get("visible"))
    comparison: dict[str, Any] = {
        "visible_from_sandbox": visible,
    }
    if not visible:
        comparison["summary"] = (
            "Package is visible to adb shell but HIDDEN from the zero-permission sandbox "
            "(blocked by Android 11+ package visibility; use `spawn --queries-pkg` or implicit intent tests)."
        )
        surface["sandbox_comparison"] = comparison
        return surface

    exported_summary: dict[str, list[dict[str, Any]]] = {}
    for kind in ("activities", "services", "receivers", "providers"):
        exported_items: list[dict[str, Any]] = []
        for comp in vis_pkg.get(kind, []):
            if comp.get("exported"):
                exported_items.append(
                    {
                        "name": comp.get("name"),
                        "enabled": comp.get("enabled"),
                        "permission": comp.get("permission"),
                        **({"authority": comp.get("authority")} if "authority" in comp else {}),
                        **(
                            {"grant_uri_permissions": comp.get("grant_uri_permissions")}
                            if "grant_uri_permissions" in comp
                            else {}
                        ),
                        **({"read_permission": comp.get("read_permission")} if "read_permission" in comp else {}),
                        **({"write_permission": comp.get("write_permission")} if "write_permission" in comp else {}),
                    }
                )
        exported_summary[kind] = exported_items

    comparison["exported_components_sandbox"] = exported_summary
    surface["sandbox_comparison"] = comparison
    return surface


def merge_manifest_surface(surface: dict[str, Any], manifest_data: bytes | None) -> dict[str, Any]:
    """Overlay decoded ``AndroidManifest.xml`` facts onto a parsed dumpsys surface.

    Adds ``manifest_summary``, ``defined_permissions_detail``, ``path_permissions``, ``deeplinks``
    and ``manifest_components`` without touching existing keys. When ``manifest_data`` is missing
    or cannot be decoded the surface is returned unchanged.
    """
    if not manifest_data:
        return surface
    try:
        manifest = parse_manifest_axml(manifest_data)
    except Exception:
        return surface

    surface["manifest_summary"] = {
        key: manifest.get(key)
        for key in (
            "package_name",
            "version_code",
            "version_name",
            "min_sdk",
            "target_sdk",
            "process_name",
            "debuggable",
            "allow_backup",
            "shared_user_id",
        )
    }
    surface["defined_permissions_detail"] = list(manifest.get("defined_permissions") or [])
    surface["path_permissions"] = [
        {"component": provider.get("name"), **path_perm}
        for provider in manifest.get("providers") or []
        for path_perm in provider.get("path_permissions") or []
    ]
    surface["deeplinks"] = list(manifest.get("deeplinks") or [])
    surface["manifest_components"] = {
        kind: list(manifest.get(kind) or [])
        for kind in ("activities", "activity_aliases", "services", "receivers", "providers")
    }
    return surface


def _unquote(val: str) -> str:
    return val.strip().strip('"')


def _append_unique(lst: list[str], val: str) -> None:
    if val and val not in lst:
        lst.append(val)
