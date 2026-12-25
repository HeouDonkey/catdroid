"""Generic per-device circuit breaker for ``ERR_INSTALL_REQUIRES_AUTH``.

When a device installer demands interactive authentication/CAPTCHA/account verification,
CatDroid records a bounded cooldown window keyed by device serial so concurrent CLI/MCP calls
do not repeatedly spam ``adb install`` prompts. State is persisted atomically under a POSIX
file lock so separate MCP/CLI processes share the same cooldown window.
"""

from __future__ import annotations

import fcntl
import json
import math
import os
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from catdroid import state

DEFAULT_INSTALL_AUTH_COOLDOWN_S = 600.0
_GUARD_LOCK = threading.RLock()


def get_install_auth_cooldown_s() -> float:
    """Return the configured cooldown duration in seconds (``0.0`` disables the breaker)."""
    raw = (os.environ.get("CATDROID_INSTALL_AUTH_COOLDOWN_S") or "").strip()
    if not raw:
        return DEFAULT_INSTALL_AUTH_COOLDOWN_S
    low = raw.lower()
    if low in {"0", "false", "off", "no"}:
        return 0.0
    try:
        val = float(raw)
    except ValueError:
        return DEFAULT_INSTALL_AUTH_COOLDOWN_S
    if not math.isfinite(val):
        return DEFAULT_INSTALL_AUTH_COOLDOWN_S
    return max(0.0, val) if val > 0 else 0.0


def is_auto_morph_disabled_by_env() -> bool:
    """Return True when ``CATDROID_NO_AUTO_MORPH`` forbids silent Manifest morph reinstalls."""
    raw = (os.environ.get("CATDROID_NO_AUTO_MORPH") or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def guard_file_path() -> Path:
    """Return the persisted cooldown state file path."""
    override = (os.environ.get("CATDROID_INSTALL_GUARD_FILE") or "").strip()
    if not override:
        override = (os.environ.get("CATDROID_INSTALL_AUTH_FILE") or "").strip()
    if override:
        return Path(override).expanduser()
    return state.state_file_path().with_name("install_auth_cooldown.json")


@contextmanager
def _locked_guard_file(path: Path) -> Iterator[Path]:
    with _GUARD_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = path.with_suffix(".lock")
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            except OSError:
                pass
            try:
                yield path
            finally:
                try:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass


def _load_raw(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"devices": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("devices"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"devices": {}}


def _save_raw_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".install_guard_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def record_auth_failure(
    serial: str,
    *,
    reason: str | None = None,
    activity: str | None = None,
    package_name: str | None = None,
    lockscreen_detected: bool = False,
    was_installed: bool | None = None,
    previous_install_signature: dict[str, Any] | None = None,
    pending_alias: str | None = None,
    pending_target_sdk: int | None = None,
    user_id: int | None = None,
    now: float | None = None,
) -> dict[str, Any] | None:
    """Record an ``ERR_INSTALL_REQUIRES_AUTH`` event and start/refresh the device cooldown."""
    cooldown_s = get_install_auth_cooldown_s()
    if cooldown_s <= 0 or not serial:
        return None
    now_ts = time.time() if now is None else float(now)
    entry: dict[str, Any] = {
        "serial": serial,
        "triggered_at": now_ts,
        "expires_at": now_ts + cooldown_s,
        "cooldown_s": cooldown_s,
        "reason": reason,
        "blocking_activity": activity,
        "package_name": package_name,
        "lockscreen_detected": bool(lockscreen_detected),
        "was_installed": was_installed,
        "previous_install_signature": (
            dict(previous_install_signature) if isinstance(previous_install_signature, dict) else None
        ),
        "pending_alias": pending_alias,
        "pending_target_sdk": pending_target_sdk,
        "user_id": user_id,
    }
    path = guard_file_path()
    with _locked_guard_file(path):
        data = _load_raw(path)
        data["devices"][serial] = entry
        _save_raw_atomic(path, data)
    return dict(entry)


def update_pending_spawn(
    serial: str,
    *,
    alias: str,
    package_name: str,
    target_sdk: int | None = None,
    user_id: int | None = None,
) -> dict[str, Any] | None:
    """Attach pending spawn metadata to an active cooldown entry for post-manual-install healing."""
    if not serial:
        return None
    path = guard_file_path()
    with _locked_guard_file(path):
        data = _load_raw(path)
        entry = data["devices"].get(serial)
        if not isinstance(entry, dict):
            return None
        entry["pending_alias"] = alias
        if not entry.get("package_name"):
            entry["package_name"] = package_name
        if target_sdk is not None:
            entry["pending_target_sdk"] = int(target_sdk)
        if user_id is not None:
            entry["user_id"] = user_id
        data["devices"][serial] = entry
        _save_raw_atomic(path, data)
        return dict(entry)


def get_active_cooldown(serial: str, *, now: float | None = None) -> dict[str, Any] | None:
    """Return active cooldown entry with ``remaining_cooldown_s`` or ``None`` if inactive/expired."""
    cooldown_s = get_install_auth_cooldown_s()
    if cooldown_s <= 0 or not serial:
        return None
    path = guard_file_path()
    if not path.is_file():
        return None
    now_ts = time.time() if now is None else float(now)
    with _locked_guard_file(path):
        data = _load_raw(path)
        entry = data["devices"].get(serial)
        if not isinstance(entry, dict):
            return None
        expires_at = float(entry.get("expires_at") or 0.0)
        if expires_at <= now_ts:
            data["devices"].pop(serial, None)
            _save_raw_atomic(path, data)
            return None
        out = dict(entry)
        out["remaining_cooldown_s"] = round(max(0.0, expires_at - now_ts), 1)
        return out


def clear_cooldown(serial: str, *, only_if_lockscreen: bool = False) -> bool:
    """Clear the cooldown entry for ``serial``; returns True if an entry was removed."""
    if not serial:
        return False
    path = guard_file_path()
    if not path.is_file():
        return False
    with _locked_guard_file(path):
        data = _load_raw(path)
        entry = data["devices"].get(serial)
        if not isinstance(entry, dict):
            return False
        if only_if_lockscreen and not entry.get("lockscreen_detected"):
            return False
        data["devices"].pop(serial, None)
        _save_raw_atomic(path, data)
        return True


def clear_all_cooldowns() -> None:
    """Remove all persisted cooldown entries (primarily for test isolation)."""
    path = guard_file_path()
    if not path.is_file():
        return
    with _locked_guard_file(path):
        if path.is_file():
            path.unlink(missing_ok=True)


def summarize_installed_probes(
    installed_probes: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Build compact JSON-friendly summaries of installed probes for error hints."""
    summaries: list[dict[str, Any]] = []
    for probe in installed_probes or []:
        if not isinstance(probe, dict):
            continue
        perms = [str(p) for p in (probe.get("permissions") or [])]
        spec = probe.get("manifest_spec")
        if not perms and isinstance(spec, dict):
            perms = [str(p) for p in (spec.get("permissions") or [])]
        summaries.append(
            {
                "alias": probe.get("alias"),
                "package_name": probe.get("package_name"),
                "target_sdk": probe.get("target_sdk"),
                "permissions_count": len(perms),
                "permissions": perms[:20],
            }
        )
    return summaries


def format_cooldown_error_details(
    entry: dict[str, Any],
    *,
    installed_probes: list[dict[str, Any]] | None = None,
    serial: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build a structured message and details dict for ``ERR_INSTALL_AUTH_COOLDOWN``."""
    target_serial = serial or entry.get("serial")
    remaining = float(entry.get("remaining_cooldown_s") or 0.0)
    summaries = summarize_installed_probes(installed_probes)
    probe_names = [
        f"{p['package_name']} (targetSdk={p['target_sdk']}, perms={p['permissions_count']})"
        for p in summaries
        if p.get("package_name")
    ]
    probe_hint = (
        f" Available probes to reuse: {', '.join(probe_names)}."
        if probe_names
        else " No installed CatDroid probes were detected on this device."
    )
    message = (
        f"Skipping adb install on {target_serial}: ERR_INSTALL_REQUIRES_AUTH cooldown active "
        f"({remaining:.1f}s remaining). Reuse an existing installed probe or complete installation "
        f"manually on the device.{probe_hint}"
    )
    hint = (
        "Reuse an already-installed probe (targetSdk<=29 avoids <queries> reinstalls), "
        "complete any pending install manually and run reconcile, or set "
        "CATDROID_INSTALL_AUTH_COOLDOWN_S=0 to disable the circuit breaker."
    )
    details: dict[str, Any] = {
        "serial": target_serial,
        "cooldown_active": True,
        "circuit_breaker": True,
        "original_error_code": "ERR_INSTALL_REQUIRES_AUTH",
        "remaining_cooldown_s": round(max(0.0, remaining), 1),
        "cooldown_s": entry.get("cooldown_s"),
        "triggered_at": entry.get("triggered_at"),
        "expires_at": entry.get("expires_at"),
        "reason": entry.get("reason"),
        "blocking_activity": entry.get("blocking_activity"),
        "blocked_package": entry.get("package_name"),
        "installed_probes": summaries,
        "hint": hint,
    }
    return message, details
