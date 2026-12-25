"""Persistent local state tracking spawned CatDroid probes per device serial and alias.

Records are keyed ``<alias>`` for the device owner (``user_id=None``) and ``u<user_id>:<alias>`` when
scoped to an Android user / work profile, so the same package can coexist across users.
"""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
from typing import Any


def state_file_path() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "catdroid" / "state.json"


def _scoped_key(alias: str, user_id: int | None) -> str:
    return alias if user_id is None else f"u{user_id}:{alias}"


def _in_scope(rec: dict[str, Any], user_id: int | None) -> bool:
    return rec.get("user_id") == user_id


def _load_raw(path: Path | None = None) -> dict[str, Any]:
    p = path or state_file_path()
    if not p.is_file():
        return {"devices": {}}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("devices"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"devices": {}}


def _save_raw(data: dict[str, Any], path: Path | None = None) -> None:
    p = path or state_file_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def record_spawn(
    serial: str,
    alias: str,
    meta: dict[str, Any],
    path: Path | None = None,
    *,
    user_id: int | None = None,
    preserve_existing_aliases: bool = False,
) -> dict[str, Any]:
    data = _load_raw(path)
    dev = data["devices"].setdefault(serial, {})
    pkg = str(meta["package_name"])
    key = _scoped_key(alias, user_id)
    # Ensure a package isn't duplicated under another stale alias on the same device and user
    if not preserve_existing_aliases:
        stale_aliases = [
            k
            for k, v in dev.items()
            if isinstance(v, dict) and v.get("package_name") == pkg and _in_scope(v, user_id) and k != key
        ]
        for k in stale_aliases:
            del dev[k]

    record: dict[str, Any] = {
        "alias": alias,
        "package_name": pkg,
        "target_sdk": meta.get("target_sdk"),
        "min_sdk": meta.get("min_sdk"),
        "permissions": meta.get("permissions", []),
        "authorities": meta.get("authorities", {}),
        "cert_sha256": meta.get("cert_sha256"),
        "spawned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    if user_id is not None:
        record["user_id"] = user_id
    if isinstance(meta.get("manifest_spec"), dict):
        record["manifest_spec"] = meta["manifest_spec"]
    for opt_key in (
        "version_code",
        "last_update_time",
        "synced_from_device",
        "defined_permissions",
        "resolver_components",
        "reused_alias",
        "reused_from_alias",
    ):
        if opt_key in meta and meta[opt_key] is not None:
            record[opt_key] = meta[opt_key]
    dev[key] = record
    _save_raw(data, path)
    return record


def aliases_for_package(
    serial: str,
    pkg: str,
    *,
    path: Path | None = None,
    user_id: int | None = None,
) -> list[str]:
    """Return all registered aliases pointing to ``pkg`` on ``(serial, user_id)``."""
    data = _load_raw(path)
    dev = data["devices"].get(serial, {})
    aliases: list[str] = []
    for key, rec in sorted(dev.items()):
        if isinstance(rec, dict) and rec.get("package_name") == pkg and _in_scope(rec, user_id):
            aliases.append(str(rec.get("alias") or key))
    return aliases


def sync_probe_record(
    serial: str,
    alias: str,
    live_meta: dict[str, Any],
    *,
    path: Path | None = None,
    user_id: int | None = None,
    preserve_existing_aliases: bool = False,
) -> dict[str, Any]:
    """Synchronize a tracked probe record with live on-device ``dumpsys`` metadata.

    Preserves the stored ``manifest_spec`` when ``target_sdk``, ``version_code``, and
    ``last_update_time`` have not drifted out-of-band; otherwise refreshes the record and marks
    ``synced_from_device=True`` so stale specs cannot cause false Reuse-First hits.
    """
    data = _load_raw(path)
    dev = data["devices"].setdefault(serial, {})
    pkg = str(live_meta["package_name"])
    key = _scoped_key(alias, user_id)

    existing: dict[str, Any] | None = None
    cur = dev.get(key)
    if isinstance(cur, dict) and _in_scope(cur, user_id) and cur.get("package_name") == pkg:
        existing = dict(cur)
    else:
        for v in dev.values():
            if isinstance(v, dict) and _in_scope(v, user_id) and v.get("package_name") == pkg:
                existing = dict(v)
                break

    if not preserve_existing_aliases:
        stale_aliases = [
            k
            for k, v in dev.items()
            if isinstance(v, dict) and v.get("package_name") == pkg and _in_scope(v, user_id) and k != key
        ]
        for k in stale_aliases:
            del dev[k]

    drifted = False
    if existing is None:
        drifted = True
    else:
        for field in ("target_sdk", "version_code", "last_update_time"):
            live_val = live_meta.get(field)
            prev_val = existing.get(field)
            if live_val is not None and prev_val is not None and live_val != prev_val:
                drifted = True
                break
        live_perms = sorted(str(p) for p in (live_meta.get("permissions") or []))
        prev_perms = sorted(str(p) for p in (existing.get("permissions") or []))
        if live_meta.get("exists_on_device") and prev_perms and not (set(prev_perms) <= set(live_perms)):
            # Missing a previously declared permission indicates out-of-band binary replacement.
            # OS-synthesized additive permissions (when target_sdk/version_code/last_update_time
            # are unchanged) must not wipe the authoritative stored manifest_spec.
            drifted = True

    live_perms_list = list(live_meta.get("permissions") or [])
    record: dict[str, Any] = dict(existing) if existing is not None else {}
    record["alias"] = alias
    record["package_name"] = pkg
    if live_meta.get("target_sdk") is not None:
        record["target_sdk"] = live_meta["target_sdk"]
    if live_meta.get("min_sdk") is not None:
        record["min_sdk"] = live_meta["min_sdk"]
    if live_meta.get("version_code") is not None:
        record["version_code"] = live_meta["version_code"]
    if live_meta.get("last_update_time") is not None:
        record["last_update_time"] = live_meta["last_update_time"]
    if live_meta.get("exists_on_device"):
        record["permissions"] = live_perms_list
        if live_meta.get("authorities"):
            record["authorities"] = live_meta["authorities"]
        if live_meta.get("defined_permissions") is not None:
            record["defined_permissions"] = live_meta["defined_permissions"]
        if live_meta.get("resolver_components") is not None:
            record["resolver_components"] = live_meta["resolver_components"]
    else:
        record.setdefault("permissions", live_perms_list)
        record.setdefault("authorities", live_meta.get("authorities") or {})

    record.setdefault("cert_sha256", existing.get("cert_sha256") if existing else None)
    record.setdefault("spawned_at", datetime.datetime.now(datetime.timezone.utc).isoformat())
    if user_id is not None:
        record["user_id"] = user_id

    if not drifted and isinstance(existing, dict) and isinstance(existing.get("manifest_spec"), dict):
        record["manifest_spec"] = existing["manifest_spec"]
        record["synced_from_device"] = bool(existing.get("synced_from_device", False))
    else:
        spec_min = int(record.get("min_sdk") or 29)
        spec_target = int(record.get("target_sdk") or 29)
        record["manifest_spec"] = {
            "package_name": pkg,
            "min_sdk": spec_min,
            "target_sdk": spec_target,
            "version_code": int(record.get("version_code") or 1),
            "version_name": str(live_meta.get("version_name") or "0.1.0"),
            "debuggable": bool(live_meta.get("debuggable", False)),
            "permissions": list(record.get("permissions") or []),
        }
        record["synced_from_device"] = True

    dev[key] = record
    _save_raw(data, path)
    return dict(record)


def get_probe_record(
    serial: str,
    *,
    alias: str | None = None,
    pkg: str | None = None,
    path: Path | None = None,
    user_id: int | None = None,
) -> dict[str, Any] | None:
    data = _load_raw(path)
    dev = data["devices"].get(serial, {})
    if alias:
        rec = dev.get(_scoped_key(alias, user_id))
        if (
            isinstance(rec, dict)
            and _in_scope(rec, user_id)
            and (pkg is None or rec.get("package_name") == pkg)
        ):
            return dict(rec)
    if pkg:
        for rec in dev.values():
            if isinstance(rec, dict) and rec.get("package_name") == pkg and _in_scope(rec, user_id):
                return dict(rec)
        return None
    if alias:
        return None
    rec = dev.get(_scoped_key("default", user_id))
    return dict(rec) if isinstance(rec, dict) else None


def remove_probe(
    serial: str,
    *,
    alias: str | None = None,
    pkg: str | None = None,
    path: Path | None = None,
    user_id: int | None = None,
) -> dict[str, Any] | None:
    data = _load_raw(path)
    dev = data["devices"].get(serial, {})
    removed: dict[str, Any] | None = None
    key = _scoped_key(alias, user_id) if alias else ""
    if alias and key in dev:
        removed = dev.pop(key)
    elif pkg:
        for k, v in list(dev.items()):
            if isinstance(v, dict) and v.get("package_name") == pkg and _in_scope(v, user_id):
                removed = dev.pop(k)
                break
    if not dev and serial in data["devices"]:
        del data["devices"][serial]
    _save_raw(data, path)
    return removed


def list_probes(serial: str, path: Path | None = None, *, user_id: int | None = None) -> list[dict[str, Any]]:
    data = _load_raw(path)
    dev = data["devices"].get(serial, {})
    out: list[dict[str, Any]] = []
    for alias, rec in sorted(dev.items()):
        if isinstance(rec, dict) and _in_scope(rec, user_id):
            item = dict(rec)
            item.setdefault("alias", alias)
            out.append(item)
    return out


def resolve_package(
    serial: str,
    *,
    pkg: str | None = None,
    alias: str | None = None,
    path: Path | None = None,
    user_id: int | None = None,
) -> str:
    if pkg:
        return pkg
    data = _load_raw(path)
    dev = data["devices"].get(serial, {})
    rec = dev.get(_scoped_key(alias or "default", user_id))
    if isinstance(rec, dict) and rec.get("package_name"):
        return str(rec["package_name"])
    if alias is not None:
        from catdroid.core.errors import UnknownAliasError

        available = sorted(
            str(v.get("alias") or k)
            for k, v in dev.items()
            if isinstance(v, dict) and _in_scope(v, user_id)
        )
        raise UnknownAliasError(
            alias,
            serial,
            available_aliases=available,
            user_id=user_id,
        )
    return "dev.catdroid.agent"
