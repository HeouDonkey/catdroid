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
    serial: str, alias: str, meta: dict[str, Any], path: Path | None = None, *, user_id: int | None = None
) -> dict[str, Any]:
    data = _load_raw(path)
    dev = data["devices"].setdefault(serial, {})
    pkg = str(meta["package_name"])
    key = _scoped_key(alias, user_id)
    # Ensure a package isn't duplicated under another stale alias on the same device and user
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
    dev[key] = record
    _save_raw(data, path)
    return record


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
        raise KeyError(f"No spawned probe registered with alias {alias!r} on device {serial}")
    return "dev.catdroid.agent"
