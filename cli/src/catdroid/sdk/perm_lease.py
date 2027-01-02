"""Zero-reinstall Permission Lease persistence, refcounting, TTL expiry, and context manager.

Leases are persisted atomically to a JSON file guarded by an in-process ``threading.RLock``
and cross-process ``fcntl.flock`` lockfile (``<path>.lock``) so concurrent CLI, MCP, and SDK
callers share consistent reference counts per ``(serial, user_id, package_name)``.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import tempfile
import threading
import time
import uuid
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from catdroid import state
from catdroid.core.errors import ProtocolError

if TYPE_CHECKING:  # pragma: no cover - static type checking only
    from catdroid.sdk._perm import _PermMixin

MIN_LEASE_TTL_S = 1.0
MAX_LEASE_TTL_S = 3600.0
DEFAULT_LEASE_TTL_S = 120.0
LEASE_STORE_VERSION = 1
_MAX_HISTORICAL_LEASES = 200

_LEASE_LOCK = threading.RLock()
_SCOPE_LOCKS_GUARD = threading.Lock()
_SCOPE_LOCKS: dict[str, threading.RLock] = {}
_HELD_LOCKS = threading.local()


def current_timestamp() -> float:
    """Return current Unix epoch seconds (isolated for deterministic testing)."""
    return time.time()


def generate_lease_id() -> str:
    """Generate a unique permission lease identifier."""
    return f"lease_{uuid.uuid4().hex[:12]}"


def validate_ttl_s(ttl_s: float) -> float:
    """Validate that ``ttl_s`` is a finite number in ``[1.0, 3600.0]`` seconds."""
    if isinstance(ttl_s, bool) or not isinstance(ttl_s, (int, float)):
        raise ValueError(
            f"ttl_s must be a number between {MIN_LEASE_TTL_S} and {MAX_LEASE_TTL_S} seconds"
        )
    value = float(ttl_s)
    if not math.isfinite(value) or value < MIN_LEASE_TTL_S or value > MAX_LEASE_TTL_S:
        raise ValueError(
            f"ttl_s must be between {MIN_LEASE_TTL_S} and {MAX_LEASE_TTL_S} seconds (got {ttl_s!r})"
        )
    return value


def normalize_user_id(user_id: int | None) -> int | None:
    """Normalize optional Android user_id for scope matching.

    User 0 is Android's primary owner user (equivalent to omitting ``--user`` in ``state.py``);
    collapsing ``0 -> None`` ensures default and ``--user 0`` share one scope lock and refcount.
    """
    if user_id is None:
        return None
    uid = int(user_id)
    return None if uid == 0 else uid


def lease_file_path() -> Path:
    """Return the persisted permission lease store file path."""
    override = (os.environ.get("CATDROID_PERM_LEASE_FILE") or "").strip()
    if override:
        return Path(override).expanduser()
    return state.state_file_path().with_name("perm_leases.json")


def lease_lock_path(path: Path | None = None) -> Path:
    """Return the ``<path>.lock`` file used to coordinate short JSON store I/O."""
    target = path if path is not None else lease_file_path()
    return Path(f"{target}.lock")


def lease_scope_hash(serial: str, user_id: int | None, package_name: str) -> str:
    """Return a stable 12-hex-char hash identifying ``(serial, user_id, package_name)``."""
    norm_uid = normalize_user_id(user_id)
    raw = f"{serial}\x00{'' if norm_uid is None else norm_uid}\x00{package_name}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def lease_scope_lock_path(
    serial: str,
    user_id: int | None,
    package_name: str,
    path: Path | None = None,
) -> Path:
    """Return the per-scope lock file ``<path>.<sha256(scope)[:12]>.lock``."""
    target = path if path is not None else lease_file_path()
    return Path(f"{target}.{lease_scope_hash(serial, user_id, package_name)}.lock")


def _get_scope_rlock(lock_key: str) -> threading.RLock:
    with _SCOPE_LOCKS_GUARD:
        lock = _SCOPE_LOCKS.get(lock_key)
        if lock is None:
            lock = threading.RLock()
            _SCOPE_LOCKS[lock_key] = lock
        return lock


@contextmanager
def _acquire_file_lock(
    *,
    rlock: threading.RLock,
    lock_path: Path,
    target: Path,
) -> Iterator[Path]:
    key = str(lock_path.resolve(strict=False))
    held: set[str] | None = getattr(_HELD_LOCKS, "paths", None)
    if held is None:
        held = set()
        _HELD_LOCKS.paths = held

    with rlock:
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


@contextmanager
def locked_lease_scope(
    serial: str,
    user_id: int | None,
    package_name: str,
    path: Path | None = None,
) -> Iterator[Path]:
    """Acquire a per-scope reentrant ``RLock`` + ``flock`` so unrelated devices never block each other.

    Strict lock ordering: ``locked_lease_scope`` (outer) -> ``locked_lease_file`` (inner).
    """
    target = path if path is not None else lease_file_path()
    lock_path = lease_scope_lock_path(serial, user_id, package_name, target)
    scope_rlock = _get_scope_rlock(str(lock_path.resolve(strict=False)))
    with _acquire_file_lock(rlock=scope_rlock, lock_path=lock_path, target=target) as resolved:
        yield resolved


@contextmanager
def locked_lease_file(path: Path | None = None) -> Iterator[Path]:
    """Acquire the short store-I/O ``RLock`` + ``flock`` protecting JSON read/write transactions."""
    target = path if path is not None else lease_file_path()
    lock_path = lease_lock_path(target)
    with _acquire_file_lock(rlock=_LEASE_LOCK, lock_path=lock_path, target=target) as resolved:
        yield resolved


def _empty_store() -> dict[str, Any]:
    return {"version": LEASE_STORE_VERSION, "leases": {}}


_VALID_LEASE_STATUSES = frozenset({"active", "released", "expired"})
_LEASE_LIST_FIELDS = (
    "requested_permissions",
    "acquired_permissions",
    "acquired_appops",
    "preexisting_permissions",
    "preexisting_appops",
)


def _coerce_finite_float(val: Any) -> float | None:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _safe_float(val: Any, default: float = 0.0) -> float:
    parsed = _coerce_finite_float(val)
    return default if parsed is None else parsed


def _coerce_optional_user_id(val: Any) -> tuple[bool, int | None]:
    if val is None:
        return True, None
    if isinstance(val, bool) or not isinstance(val, int):
        return False, None
    return True, normalize_user_id(val)


def _sanitize_lease_record(raw: Any) -> dict[str, Any] | None:
    """Validate and normalize a persisted lease record, returning None if malformed."""
    if not isinstance(raw, dict):
        return None
    lease_id = raw.get("lease_id")
    serial = raw.get("serial")
    package_name = raw.get("package_name")
    if (
        not isinstance(lease_id, str)
        or not lease_id.strip()
        or not isinstance(serial, str)
        or not serial.strip()
        or not isinstance(package_name, str)
        or not package_name.strip()
    ):
        return None
    status = raw.get("status")
    if not isinstance(status, str) or status not in _VALID_LEASE_STATUSES:
        return None
    uid_ok, norm_uid = _coerce_optional_user_id(raw.get("user_id"))
    if not uid_ok:
        return None
    expires_at = _coerce_finite_float(raw.get("expires_at"))
    if expires_at is None:
        return None
    raw_created = raw.get("created_at")
    if raw_created is None:
        created_at = 0.0
    else:
        parsed_created = _coerce_finite_float(raw_created)
        if parsed_created is None:
            return None
        created_at = parsed_created
    raw_ttl = raw.get("ttl_s")
    ttl_s: float | None = None
    if raw_ttl is not None:
        ttl_s = _coerce_finite_float(raw_ttl)
        if ttl_s is None:
            return None
    clean = dict(raw)
    for list_field in _LEASE_LIST_FIELDS:
        if list_field in clean and clean[list_field] is not None:
            if not isinstance(clean[list_field], list):
                return None
    clean["lease_id"] = lease_id
    clean["serial"] = serial
    clean["package_name"] = package_name
    clean["user_id"] = norm_uid
    clean["status"] = status
    clean["expires_at"] = expires_at
    clean["created_at"] = created_at
    if ttl_s is not None:
        clean["ttl_s"] = ttl_s
    return clean


def load_store(path: Path | None = None) -> dict[str, Any]:
    """Load the lease store JSON, skipping malformed lease records instead of crashing."""
    target = path if path is not None else lease_file_path()
    if not target.is_file():
        return _empty_store()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("leases"), dict):
            clean_leases: dict[str, dict[str, Any]] = {}
            for k, v in raw["leases"].items():
                sanitized = _sanitize_lease_record(v)
                if sanitized is not None:
                    clean_leases[str(k)] = sanitized
            raw_ver = raw.get("version")
            version = (
                int(raw_ver)
                if isinstance(raw_ver, int) and not isinstance(raw_ver, bool) and raw_ver > 0
                else LEASE_STORE_VERSION
            )
            return {
                "version": version,
                "leases": clean_leases,
            }
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        pass
    return _empty_store()


def save_store_atomic(data: dict[str, Any], path: Path | None = None) -> None:
    """Persist the lease store atomically via temporary file, fsync, and ``os.replace``."""
    target = path if path is not None else lease_file_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".perm_leases_", suffix=".tmp", dir=str(target.parent))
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


def clear_all_leases(path: Path | None = None) -> None:
    """Remove the persisted lease store file (primarily for test isolation)."""
    target = path if path is not None else lease_file_path()
    if not target.is_file():
        return
    with locked_lease_file(target):
        if target.is_file():
            target.unlink(missing_ok=True)


def matches_scope(
    lease: dict[str, Any],
    *,
    serial: str,
    user_id: int | None,
    package_name: str,
) -> bool:
    """Return True when ``lease`` belongs to ``(serial, user_id, package_name)``."""
    uid_ok, lease_uid = _coerce_optional_user_id(lease.get("user_id"))
    if not uid_ok:
        return False
    return (
        lease.get("serial") == serial
        and lease_uid == normalize_user_id(user_id)
        and lease.get("package_name") == package_name
    )


def all_leases_for_scope(
    store: dict[str, Any],
    *,
    serial: str,
    user_id: int | None,
    package_name: str,
) -> list[dict[str, Any]]:
    """Return all leases in ``(serial, user_id, package_name)``, ordered by ``created_at``."""
    leases = store.get("leases") or {}
    scoped = [
        lease
        for lease in leases.values()
        if isinstance(lease, dict)
        and matches_scope(lease, serial=serial, user_id=user_id, package_name=package_name)
    ]
    scoped.sort(key=lambda item: (_safe_float(item.get("created_at"), 0.0), str(item.get("lease_id") or "")))
    return scoped


def active_leases_for_scope(
    store: dict[str, Any],
    *,
    serial: str,
    user_id: int | None,
    package_name: str,
) -> list[dict[str, Any]]:
    """Return leases with ``status == 'active'`` in ``(serial, user_id, package_name)``."""
    return [
        lease
        for lease in all_leases_for_scope(
            store, serial=serial, user_id=user_id, package_name=package_name
        )
        if lease.get("status") == "active"
    ]


def held_permissions_for_leases(
    leases: Iterable[dict[str, Any]],
) -> tuple[set[str], set[str]]:
    """Return ``(runtime_perms, appops_perms)`` currently held by ``leases``."""
    runtime_perms: set[str] = set()
    appops_perms: set[str] = set()
    for lease in leases:
        for perm in lease.get("acquired_permissions") or []:
            if perm:
                runtime_perms.add(str(perm))
        for perm in lease.get("acquired_appops") or []:
            if perm:
                appops_perms.add(str(perm))
    return runtime_perms, appops_perms


def collected_acquired_for_leases(leases: Iterable[dict[str, Any]]) -> list[str]:
    """Return deduplicated ordered union of runtime and AppOps permissions across ``leases``."""
    seen: set[str] = set()
    out: list[str] = []
    for lease in leases:
        for key in ("acquired_permissions", "acquired_appops"):
            for perm in lease.get(key) or []:
                p = str(perm)
                if p and p not in seen:
                    seen.add(p)
                    out.append(p)
    return out


def mark_expired_in_scope(
    store: dict[str, Any],
    *,
    serial: str,
    user_id: int | None,
    package_name: str,
    now: float,
) -> list[dict[str, Any]]:
    """Mark active leases with ``expires_at <= now`` in scope as ``'expired'`` in place."""
    expired: list[dict[str, Any]] = []
    for lease in active_leases_for_scope(
        store, serial=serial, user_id=user_id, package_name=package_name
    ):
        expires_at = _safe_float(lease.get("expires_at"), 0.0)
        if expires_at <= now:
            lease["status"] = "expired"
            expired.append(lease)
    return expired


def clear_active_in_scope(
    store: dict[str, Any],
    *,
    serial: str,
    user_id: int | None,
    package_name: str,
    now: float,
) -> list[str]:
    """Mark all active leases in scope as expired/released and return their lease IDs."""
    cleared_ids: list[str] = []
    for lease in active_leases_for_scope(
        store, serial=serial, user_id=user_id, package_name=package_name
    ):
        expires_at = _safe_float(lease.get("expires_at"), 0.0)
        lease["status"] = "expired" if expires_at <= now else "released"
        cleared_ids.append(str(lease["lease_id"]))
    return cleared_ids


def prune_historical_leases(
    store: dict[str, Any],
    *,
    max_historical: int = _MAX_HISTORICAL_LEASES,
) -> None:
    """Keep all active leases plus at most ``max_historical`` most recent non-active leases."""
    leases = store.get("leases")
    if not isinstance(leases, dict):
        return
    inactive = [
        (lid, lease)
        for lid, lease in leases.items()
        if isinstance(lease, dict) and lease.get("status") != "active"
    ]
    if len(inactive) <= max_historical:
        return
    inactive.sort(
        key=lambda item: (
            _safe_float(
                item[1].get("expires_at")
                if item[1].get("expires_at") is not None
                else item[1].get("created_at"),
                0.0,
            ),
            item[0],
        )
    )
    to_drop = len(inactive) - max_historical
    for lid, _ in inactive[:to_drop]:
        leases.pop(lid, None)


def annotate_lease(lease: dict[str, Any], *, now: float) -> dict[str, Any]:
    """Return a copy of ``lease`` annotated with ``remaining_s``."""
    out = dict(lease)
    if out.get("status") == "active":
        expires_at = _safe_float(out.get("expires_at"), 0.0)
        out["remaining_s"] = round(max(0.0, expires_at - now), 3)
    else:
        out["remaining_s"] = 0.0
    return out


class PermissionLeaseContext:
    """Context manager acquiring a zero-reinstall permission lease and releasing it on exit."""

    def __init__(
        self,
        session: _PermMixin,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        ttl_s: float = DEFAULT_LEASE_TTL_S,
        owner: str | None = None,
        reason: str | None = None,
        auto_confirm: bool = True,
        auto_morph: bool = False,
        install_timeout: float = 35.0,
    ) -> None:
        self._session = session
        self._perms = perms
        self._presets = presets
        self._ttl_s = ttl_s
        self._owner = owner
        self._reason = reason
        self._auto_confirm = auto_confirm
        self._auto_morph = auto_morph
        self._install_timeout = install_timeout
        self.lease_id: str | None = None
        self.lease: dict[str, Any] | None = None
        self.acquire_result: dict[str, Any] | None = None
        self.release_result: dict[str, Any] | None = None

    def __enter__(self) -> PermissionLeaseContext:
        res = self._session.perm_lease_acquire(
            self._perms,
            presets=self._presets,
            ttl_s=self._ttl_s,
            owner=self._owner,
            reason=self._reason,
            auto_confirm=self._auto_confirm,
            auto_morph=self._auto_morph,
            install_timeout=self._install_timeout,
        )
        self.acquire_result = res
        if not res.get("ok") or res.get("outcome") != "allowed":
            err = res.get("error") if isinstance(res.get("error"), dict) else {}
            code = str(err.get("code") or "ERR_LEASE_ACQUIRE_FAILED")
            message = str(
                err.get("message")
                or f"Failed to acquire permission lease (outcome={res.get('outcome')})"
            )
            details = dict(err.get("details") or {})
            details.setdefault("acquire_result", res)
            raise ProtocolError(code, message, details)
        data = res.get("data") or {}
        self.lease_id = data.get("lease_id")
        self.lease = dict(data["lease"]) if isinstance(data.get("lease"), dict) else None
        return self

    def renew(self, *, ttl_s: float | None = None) -> dict[str, Any]:
        """Extend this active lease's TTL."""
        if not self.lease_id:
            raise ProtocolError("ERR_LEASE_NOT_ACTIVE", "Permission lease is not currently active")
        res = self._session.perm_lease_renew(
            self.lease_id,
            ttl_s=self._ttl_s if ttl_s is None else ttl_s,
        )
        data = res.get("data") or {}
        if isinstance(data.get("lease"), dict):
            self.lease = dict(data["lease"])
        return res

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self.lease_id:
            self.release_result = self._session.perm_lease_release(self.lease_id)


__all__ = [
    "DEFAULT_LEASE_TTL_S",
    "LEASE_STORE_VERSION",
    "MAX_LEASE_TTL_S",
    "MIN_LEASE_TTL_S",
    "PermissionLeaseContext",
    "active_leases_for_scope",
    "all_leases_for_scope",
    "annotate_lease",
    "clear_active_in_scope",
    "clear_all_leases",
    "collected_acquired_for_leases",
    "current_timestamp",
    "generate_lease_id",
    "held_permissions_for_leases",
    "lease_file_path",
    "lease_lock_path",
    "lease_scope_hash",
    "lease_scope_lock_path",
    "load_store",
    "locked_lease_file",
    "locked_lease_scope",
    "mark_expired_in_scope",
    "matches_scope",
    "normalize_user_id",
    "prune_historical_leases",
    "save_store_atomic",
    "validate_ttl_s",
]
