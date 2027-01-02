"""Persistent local state tracking spawned CatDroid probes per device serial and alias.

Records are keyed ``<alias>`` for the device owner (``user_id=None``) and ``u<user_id>:<alias>`` when
scoped to an Android user / work profile, so the same package can coexist across users.
Also provides lifecycle hooks (e.g. ``clear_probe_leases``) that keep ``perm_leases.json`` in sync
whenever a probe is replaced in-place or uninstalled.
"""

from __future__ import annotations

import datetime
import fcntl
import json
import os
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_STATE_LOCK = threading.RLock()
_HELD_LOCKS = threading.local()


def state_file_path() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "catdroid" / "state.json"


def state_lock_path(path: Path | None = None) -> Path:
    target = path or state_file_path()
    return Path(f"{target}.lock")


@contextmanager
def _locked_state_file(path: Path | None = None) -> Iterator[Path]:
    target = path or state_file_path()
    lock_path = state_lock_path(target)
    key = str(lock_path.resolve(strict=False))
    held: set[str] | None = getattr(_HELD_LOCKS, "paths", None)
    if held is None:
        held = set()
        _HELD_LOCKS.paths = held

    with _STATE_LOCK:
        if key in held:
            yield target
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            except OSError:
                pass
            held.add(key)
            try:
                yield target
            finally:
                held.discard(key)
                try:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass


def _scoped_key(alias: str, user_id: int | None) -> str:
    return alias if user_id is None else f"u{user_id}:{alias}"


def _in_scope(rec: dict[str, Any], user_id: int | None) -> bool:
    return rec.get("user_id") == user_id


def _load_raw_unlocked(target: Path) -> dict[str, Any]:
    if not target.is_file():
        return {"devices": {}}
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("devices"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"devices": {}}


def _save_raw_unlocked(data: dict[str, Any], target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".state_", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_raw(path: Path | None = None) -> dict[str, Any]:
    target = path or state_file_path()
    lock_path = state_lock_path(target)
    with _STATE_LOCK:
        if not target.is_file() and not lock_path.is_file():
            return {"devices": {}}
    with _locked_state_file(target) as locked_target:
        return _load_raw_unlocked(locked_target)


def _save_raw(data: dict[str, Any], path: Path | None = None) -> None:
    with _locked_state_file(path) as locked_target:
        _save_raw_unlocked(data, locked_target)


def _is_slot_anchor_alias(
    alias: str,
    pkg: str,
    rec: dict[str, Any],
    meta: dict[str, Any],
    explicit_anchors: set[str],
) -> bool:
    """Return True when an existing alias is a persistent mutable-slot anchor rather than a borrower."""
    from catdroid.spawn.reuse import is_mutable_slot_alias, is_mutable_slot_package

    if rec.get("slot_anchor") is True:
        return True
    if alias in explicit_anchors:
        return True
    is_slot_pkg_or_marked = bool(
        meta.get("mutable_slot") or rec.get("mutable_slot") or is_mutable_slot_package(pkg)
    )
    return bool(is_slot_pkg_or_marked and is_mutable_slot_alias(alias))


def record_spawn(
    serial: str,
    alias: str,
    meta: dict[str, Any],
    path: Path | None = None,
    *,
    user_id: int | None = None,
    preserve_existing_aliases: bool = False,
    preserve_anchor_aliases: set[str] | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    with _locked_state_file(path) as target:
        data = _load_raw_unlocked(target)
        dev = data["devices"].setdefault(serial, {})
        pkg = str(meta["package_name"])
        key = _scoped_key(alias, user_id)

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
            "process_name",
            "mutable_slot",
            "slot_anchor",
        ):
            if opt_key in meta and meta[opt_key] is not None:
                record[opt_key] = meta[opt_key]

        # When replacing a package in-place, prune stale borrowing aliases on the same device/user
        # but preserve persistent mutable-slot anchors and synchronize their metadata with the
        # newly installed binary so `despawn --alias <borrower>` never uninstalls the slot itself.
        if not preserve_existing_aliases:
            explicit_anchors = {
                str(a).strip() for a in (preserve_anchor_aliases or ()) if str(a).strip()
            }
            for k, v in list(dev.items()):
                if not (
                    isinstance(v, dict)
                    and v.get("package_name") == pkg
                    and _in_scope(v, user_id)
                    and k != key
                ):
                    continue
                rec_alias = str(v.get("alias") or k)
                if _is_slot_anchor_alias(rec_alias, pkg, v, meta, explicit_anchors):
                    synced_anchor = dict(record)
                    synced_anchor["alias"] = rec_alias
                    synced_anchor["mutable_slot"] = True
                    synced_anchor["slot_anchor"] = True
                    synced_anchor.pop("reused_alias", None)
                    synced_anchor.pop("reused_from_alias", None)
                    dev[k] = synced_anchor
                else:
                    del dev[k]

        dev[key] = record
        _save_raw_unlocked(data, target)
        return record


def _aliases_for_package_in_dev(
    dev: dict[str, Any],
    pkg: str,
    user_id: int | None,
) -> list[str]:
    aliases: list[str] = []
    for key, rec in sorted(dev.items()):
        if isinstance(rec, dict) and rec.get("package_name") == pkg and _in_scope(rec, user_id):
            aliases.append(str(rec.get("alias") or key))
    return aliases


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
    aliases = _aliases_for_package_in_dev(dev, pkg, user_id)
    if not aliases and user_id == 0:
        aliases = _aliases_for_package_in_dev(dev, pkg, None)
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
    with _locked_state_file(path) as target:
        data = _load_raw_unlocked(target)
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
            if not drifted:
                live_proc = live_meta.get("process_name")
                prev_proc = existing.get("process_name")
                if live_proc is not None and live_proc != prev_proc:
                    drifted = True
                elif (
                    live_proc is None
                    and prev_proc is not None
                    and live_meta.get("process_name_verified") is True
                ):
                    drifted = True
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
        if live_meta.get("process_name") is not None:
            record["process_name"] = live_meta["process_name"]
        elif live_meta.get("process_name_verified") is True:
            record.pop("process_name", None)
        if live_meta.get("mutable_slot") is not None:
            record["mutable_slot"] = bool(live_meta["mutable_slot"])
        elif existing is not None and existing.get("mutable_slot") is not None:
            record["mutable_slot"] = bool(existing["mutable_slot"])
        if existing is not None and existing.get("slot_anchor") is not None:
            record["slot_anchor"] = bool(existing["slot_anchor"])
        elif record.get("mutable_slot"):
            from catdroid.spawn.reuse import is_mutable_slot_alias

            if is_mutable_slot_alias(alias):
                record["slot_anchor"] = True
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
            spec_payload: dict[str, Any] = {
                "package_name": pkg,
                "min_sdk": spec_min,
                "target_sdk": spec_target,
                "version_code": int(record.get("version_code") or 1),
                "version_name": str(live_meta.get("version_name") or "0.1.0"),
                "debuggable": bool(live_meta.get("debuggable", False)),
                "permissions": list(record.get("permissions") or []),
            }
            if record.get("process_name"):
                spec_payload["process_name"] = record["process_name"]
            record["manifest_spec"] = spec_payload
            record["synced_from_device"] = True

        dev[key] = record
        _save_raw_unlocked(data, target)
        return dict(record)


def _lookup_probe_record(
    dev: dict[str, Any],
    *,
    alias: str | None,
    pkg: str | None,
    user_id: int | None,
) -> dict[str, Any] | None:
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
    return dict(rec) if isinstance(rec, dict) and _in_scope(rec, user_id) else None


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
    rec = _lookup_probe_record(dev, alias=alias, pkg=pkg, user_id=user_id)
    if rec is None and user_id == 0:
        rec = _lookup_probe_record(dev, alias=alias, pkg=pkg, user_id=None)
    return rec


def _remove_probe_in_dev(
    dev: dict[str, Any],
    *,
    alias: str | None,
    pkg: str | None,
    user_id: int | None,
    remove_all_for_pkg: bool = False,
) -> dict[str, Any] | None:
    key = _scoped_key(alias, user_id) if alias else ""
    primary: dict[str, Any] | None = None
    if alias and key in dev and isinstance(dev[key], dict) and _in_scope(dev[key], user_id):
        primary = dev.pop(key)
        if not remove_all_for_pkg:
            return primary
    if pkg:
        # Remove every alias bound to the uninstalled package so no dangling state remains.
        for k, v in list(dev.items()):
            if isinstance(v, dict) and v.get("package_name") == pkg and _in_scope(v, user_id):
                popped = dev.pop(k)
                if primary is None:
                    primary = popped
                if not remove_all_for_pkg and alias is not None:
                    break
    return primary


def remove_probe(
    serial: str,
    *,
    alias: str | None = None,
    pkg: str | None = None,
    path: Path | None = None,
    user_id: int | None = None,
    remove_all_for_pkg: bool = False,
) -> dict[str, Any] | None:
    with _locked_state_file(path) as target:
        data = _load_raw_unlocked(target)
        dev = data["devices"].get(serial, {})
        removed = _remove_probe_in_dev(
            dev,
            alias=alias,
            pkg=pkg,
            user_id=user_id,
            remove_all_for_pkg=remove_all_for_pkg or (alias is None and pkg is not None),
        )
        if removed is None and user_id == 0:
            removed = _remove_probe_in_dev(
                dev,
                alias=alias,
                pkg=pkg,
                user_id=None,
                remove_all_for_pkg=remove_all_for_pkg or (alias is None and pkg is not None),
            )
        if not dev and serial in data["devices"]:
            del data["devices"][serial]
        if removed is not None or target.is_file():
            _save_raw_unlocked(data, target)
        return removed


def _list_probes_in_dev(dev: dict[str, Any], user_id: int | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for alias, rec in sorted(dev.items()):
        if isinstance(rec, dict) and _in_scope(rec, user_id):
            item = dict(rec)
            item.setdefault("alias", alias)
            out.append(item)
    return out


def list_probes(serial: str, path: Path | None = None, *, user_id: int | None = None) -> list[dict[str, Any]]:
    data = _load_raw(path)
    dev = data["devices"].get(serial, {})
    out = _list_probes_in_dev(dev, user_id)
    if not out and user_id == 0:
        out = _list_probes_in_dev(dev, None)
    return out


def clear_probe_leases(
    serial: str,
    package_name: str,
    *,
    user_id: int | None = None,
) -> int:
    """Release all active Permission Leases for ``(serial, user_id, package_name)``.

    Single lifecycle hook bridging ``state.json`` and ``perm_leases.json`` so in-place slot
    replacement and probe uninstallation never leave orphaned active leases behind.
    """
    if not serial or not package_name:
        return 0
    try:
        from catdroid.sdk import perm_lease

        with perm_lease.locked_lease_scope(serial, user_id, package_name):
            with perm_lease.locked_lease_file():
                store = perm_lease.load_store()
                cleared = perm_lease.clear_active_in_scope(
                    store,
                    serial=serial,
                    user_id=user_id,
                    package_name=package_name,
                    now=perm_lease.current_timestamp(),
                )
                if cleared:
                    perm_lease.prune_historical_leases(store)
                    perm_lease.save_store_atomic(store)
                return len(cleared)
    except Exception:
        return 0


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
    lookup_alias = alias or "default"
    rec = dev.get(_scoped_key(lookup_alias, user_id))
    if isinstance(rec, dict) and _in_scope(rec, user_id) and rec.get("package_name"):
        return str(rec["package_name"])
    if user_id == 0:
        unscoped_rec = dev.get(_scoped_key(lookup_alias, None))
        if isinstance(unscoped_rec, dict) and _in_scope(unscoped_rec, None) and unscoped_rec.get("package_name"):
            return str(unscoped_rec["package_name"])
    if alias is not None:
        from catdroid.core.errors import UnknownAliasError

        scopes = (user_id, None) if user_id == 0 else (user_id,)
        available = sorted(
            {
                str(v.get("alias") or k)
                for k, v in dev.items()
                if isinstance(v, dict) and any(_in_scope(v, sc) for sc in scopes)
            }
        )
        raise UnknownAliasError(
            alias,
            serial,
            available_aliases=available,
            user_id=user_id,
        )
    scoped = _list_probes_in_dev(dev, user_id)
    if not scoped and user_id == 0:
        scoped = _list_probes_in_dev(dev, None)
    unique_pkgs = {str(v["package_name"]) for v in scoped if v.get("package_name")}
    if len(unique_pkgs) == 1:
        return next(iter(unique_pkgs))
    return "dev.catdroid.agent"
