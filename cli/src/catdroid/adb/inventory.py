"""Device enumeration, system properties, users, installed packages, and manifest pulling."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
import threading
import zipfile
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from catdroid import state
from catdroid.adb import install_guard
from catdroid.adb.surface import parse_dumpsys_package
from catdroid.adb.transport import AdbTransport, _resolve_adb, parse_adb_devices_output
from catdroid.core.errors import AdbError
from catdroid.spawn.axml_parser import parse_manifest_axml
from catdroid.spawn.reuse import is_mutable_slot_package, probe_install_signature

_PM_USER_RE = re.compile(r"UserInfo\{(\d+):([^}]*):([0-9a-fA-F]+)\}")
_DUMPSYS_USER_RE = re.compile(r"^\s*User\s+(\d+):")
_DUMPSYS_RUNTIME_PERM_RE = re.compile(
    r"^\s*([A-Za-z0-9_.$]+):\s*granted=(true|false)(?:,\s*flags=\[\s*([^\]]*)\])?"
)
_DEFAULT_PROBE_PKG = "dev.catdroid.agent"
_MANIFEST_CACHE_LOCK = threading.Lock()
_MANIFEST_CACHE: OrderedDict[tuple[str, int | None, str, str], bytes] = OrderedDict()
_MANIFEST_CACHE_MAX_ENTRIES = 32
_MANIFEST_DISK_CACHE_MAX_ENTRIES = 64


def manifest_cache_dir() -> Path:
    """Return the cross-process on-disk cache directory for extracted ``AndroidManifest.xml`` AXML."""
    base = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache"))
    return base / "catdroid" / "manifests"


def _norm_manifest_user_id(user_id: int | None) -> int | None:
    if user_id is None:
        return None
    uid = int(user_id)
    return None if uid == 0 else uid


def _manifest_disk_cache_path(
    serial: str,
    user_id: int | None,
    pkg: str,
    apk_path: str,
) -> Path:
    norm_uid = _norm_manifest_user_id(user_id)
    raw_key = f"{serial}\x00{'' if norm_uid is None else norm_uid}\x00{pkg}\x00{apk_path}"
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return manifest_cache_dir() / f"{digest}.axml"


def _read_disk_manifest(path: Path) -> bytes | None:
    try:
        if not path.is_file():
            return None
        data = path.read_bytes()
        if not data:
            return None
        try:
            os.utime(path, None)
        except OSError:
            pass
        return data
    except OSError:
        return None


def _write_disk_manifest(path: Path, data: bytes) -> None:
    """Persist extracted AXML bytes atomically and evict oldest entries beyond 64 files."""
    if not data:
        return
    cache_dir = path.parent
    tmp_name: str | None = None
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".axml_", suffix=".tmp", dir=str(cache_dir))
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_name, path)
        tmp_name = None
        entries = [p for p in cache_dir.glob("*.axml") if p.is_file()]
        if len(entries) > _MANIFEST_DISK_CACHE_MAX_ENTRIES:
            def _mtime_key(entry: Path) -> tuple[float, str]:
                try:
                    return (entry.stat().st_mtime, entry.name)
                except OSError:
                    return (0.0, entry.name)

            entries.sort(key=_mtime_key)
            for victim in entries[: len(entries) - _MANIFEST_DISK_CACHE_MAX_ENTRIES]:
                victim.unlink(missing_ok=True)
    except OSError:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def clear_manifest_cache(*, include_disk: bool = False) -> None:
    """Clear the bounded in-memory AndroidManifest.xml AXML cache (and optionally disk cache)."""
    with _MANIFEST_CACHE_LOCK:
        _MANIFEST_CACHE.clear()
    if include_disk:
        cache_dir = manifest_cache_dir()
        if cache_dir.is_dir():
            for entry in cache_dir.glob("*.axml"):
                try:
                    entry.unlink(missing_ok=True)
                except OSError:
                    pass
_RESTRICTIVE_PROTECTION_FLAGS = frozenset(
    {
        "signature",
        "signatureorsystem",
        "privileged",
        "system",
        "development",
        "oem",
        "vendorprivileged",
        "installer",
        "verifier",
        "preinstalled",
        "setup",
        "knownsigner",
        "internal",
        "role",
        "module",
    }
)


def is_normal_protection_level(level: str) -> bool:
    """Return True iff ``level`` represents a ``normal`` install-time permission with no restrictive flags."""
    raw = (level or "").strip().lower()
    if not raw:
        return False
    tokens = [tok.strip() for tok in raw.split("|") if tok.strip()]
    if not tokens:
        return False
    base = tokens[0]
    if base not in {"normal", "0", "0x0"}:
        return False
    return not any(tok in _RESTRICTIVE_PROTECTION_FLAGS for tok in tokens[1:])


def is_dangerous_protection_level(level: str) -> bool:
    """Return True iff ``level`` represents a ``dangerous`` runtime permission with no restrictive flags."""
    raw = (level or "").strip().lower()
    if not raw:
        return False
    tokens = [tok.strip() for tok in raw.split("|") if tok.strip()]
    if not tokens:
        return False
    base = tokens[0]
    if base not in {"dangerous", "1", "0x1"}:
        return False
    return not any(tok in _RESTRICTIVE_PROTECTION_FLAGS for tok in tokens[1:])


def parse_pm_list_permissions(raw: str) -> list[dict[str, Any]]:
    """Parse ``adb shell pm list permissions -f`` output into structured entries."""
    by_name: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("+ permission:"):
            name = stripped.removeprefix("+ permission:").strip()
            if name:
                current = by_name.setdefault(
                    name,
                    {"name": name, "package": None, "protection_level": ""},
                )
            else:
                current = None
        elif current is not None and stripped.startswith("package:"):
            current["package"] = stripped.removeprefix("package:").strip() or None
        elif current is not None and stripped.startswith("protectionLevel:"):
            level = stripped.removeprefix("protectionLevel:").strip()
            current["protection_level"] = level
            current["is_normal"] = is_normal_protection_level(level)
            current["is_dangerous"] = is_dangerous_protection_level(level)

    out: list[dict[str, Any]] = []
    for name in sorted(by_name):
        entry = by_name[name]
        lvl = str(entry.get("protection_level") or "")
        entry.setdefault("is_normal", is_normal_protection_level(lvl))
        entry.setdefault("is_dangerous", is_dangerous_protection_level(lvl))
        out.append(entry)
    return out


def parse_dumpsys_permissions(raw: str) -> list[dict[str, Any]]:
    """Parse ``adb shell dumpsys package permissions`` output into structured entries."""
    by_name: dict[str, dict[str, Any]] = {}
    current: dict[str, Any] | None = None
    for line in raw.splitlines():
        stripped = line.strip()
        m_perm = re.match(r"Permission\s+\[([^\]]+)\]", stripped)
        if m_perm:
            name = m_perm.group(1).strip()
            if name:
                current = by_name.setdefault(
                    name,
                    {"name": name, "package": None, "protection_level": ""},
                )
            else:
                current = None
            continue
        if current is None:
            continue
        if stripped.startswith("sourcePackage="):
            current["package"] = stripped.removeprefix("sourcePackage=").strip() or None
        if "prot=" in stripped:
            m_prot = re.search(r"prot=([^\s]+)", stripped)
            if m_prot:
                level = m_prot.group(1).strip()
                current["protection_level"] = level
                current["is_normal"] = is_normal_protection_level(level)
                current["is_dangerous"] = is_dangerous_protection_level(level)

    out: list[dict[str, Any]] = []
    for name in sorted(by_name):
        entry = by_name[name]
        lvl = str(entry.get("protection_level") or "")
        entry.setdefault("is_normal", is_normal_protection_level(lvl))
        entry.setdefault("is_dangerous", is_dangerous_protection_level(lvl))
        out.append(entry)
    return out


def parse_dumpsys_runtime_permissions(
    raw: str,
    *,
    user_id: int | None = None,
) -> dict[str, dict[str, Any]]:
    """Parse per-user ``runtime permissions:`` flags inside ``dumpsys package <pkg>``."""
    in_package_block = False
    current_user: int | None = None
    in_runtime_perms = False
    by_user: dict[int, dict[str, dict[str, Any]]] = {}
    users_with_section: list[int] = []

    for line in raw.splitlines():
        stripped = line.strip()
        if stripped == "Hidden system packages:" or line.startswith(
            (
                "Queries:",
                "Dexopt state:",
                "Key Set Manager:",
                "Domain verification status:",
                "Hidden system packages:",
            )
        ):
            if in_package_block:
                break
            continue
        if line.startswith("Package [") or line.startswith("  Package ["):
            in_package_block = True
            current_user = None
            in_runtime_perms = False
            continue
        if not in_package_block:
            continue

        m_user = _DUMPSYS_USER_RE.match(line)
        if m_user:
            current_user = int(m_user.group(1))
            in_runtime_perms = False
            continue

        if current_user is None:
            continue

        if stripped == "runtime permissions:":
            in_runtime_perms = True
            by_user.setdefault(current_user, {})
            if current_user not in users_with_section:
                users_with_section.append(current_user)
            continue

        if not in_runtime_perms:
            continue

        m_perm = _DUMPSYS_RUNTIME_PERM_RE.match(line)
        if not m_perm:
            in_runtime_perms = False
            continue

        perm_name = m_perm.group(1).strip()
        granted = m_perm.group(2) == "true"
        flags_raw = (m_perm.group(3) or "").strip()
        flags = [tok.strip() for tok in flags_raw.split("|") if tok.strip()] if flags_raw else []
        by_user[current_user][perm_name] = {"granted": granted, "flags": flags}

    if user_id is not None:
        return dict(by_user.get(user_id, {}))
    if 0 in by_user:
        return dict(by_user[0])
    if users_with_section:
        return dict(by_user.get(users_with_section[0], {}))
    return {}


def _normalize_probe_process_name(raw_proc: str | None, pkg: str) -> str | None:
    """Normalize an observed ``android:process`` name into ManifestSpec form.

    Default process names equal to ``pkg`` normalize to ``None``, and ``dumpsys``-expanded
    private suffixes (``<pkg>:worker``) normalize back to ``:worker`` so Reuse-First matches
    regardless of whether the value came from ``dumpsys package`` or decoded AXML.
    """
    if not isinstance(raw_proc, str):
        return None
    proc = raw_proc.strip()
    if not proc or proc == pkg:
        return None
    if proc.startswith(f"{pkg}:"):
        return proc[len(pkg):]
    return proc


def _derive_alias_from_pkg(pkg: str, taken: set[str]) -> str:
    if pkg == _DEFAULT_PROBE_PKG and "default" not in taken:
        return "default"
    if pkg.startswith(f"{_DEFAULT_PROBE_PKG}."):
        suffix = pkg.removeprefix(f"{_DEFAULT_PROBE_PKG}.")
        if suffix and suffix not in taken:
            return suffix
    if pkg not in taken:
        return pkg
    idx = 2
    while f"{pkg}_{idx}" in taken:
        idx += 1
    return f"{pkg}_{idx}"


@dataclass(frozen=True)
class DeviceRecord:
    serial: str
    state: str
    model: str | None = None
    product: str | None = None
    device: str | None = None
    release: str | None = None
    sdk: int | None = None
    abi: str | None = None
    build_type: str | None = None
    probes: list[dict[str, Any]] | None = None
    users: list[dict[str, Any]] | None = None
    install_auth_cooldown: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "serial": self.serial,
            "state": self.state,
            "model": self.model,
            "product": self.product,
            "device": self.device,
            "release": self.release,
            "sdk": self.sdk,
            "abi": self.abi,
            "build_type": self.build_type,
            "probes": self.probes or [],
        }
        if self.users is not None:
            out["users"] = self.users
        if self.install_auth_cooldown is not None:
            out["install_auth_cooldown"] = self.install_auth_cooldown
        return out


def parse_pm_list_users_output(text: str) -> list[dict[str, Any]]:
    """Parse ``pm list users`` lines such as ``UserInfo{10:Work profile:1030} running``."""
    users: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        m = _PM_USER_RE.search(raw_line)
        if m:
            users.append(
                {
                    "id": int(m.group(1)),
                    "name": m.group(2),
                    "flags": m.group(3),
                    "running": "running" in raw_line[m.end():],
                }
            )
    return users


class DeviceInventory:
    """Read-only inspection of device properties, users, packages, and base manifests."""

    def __init__(self, transport: AdbTransport) -> None:
        self.transport = transport

    def read_props(self) -> dict[str, str]:
        proc = self.transport.shell(
            'echo "model=$(getprop ro.product.model)"; '
            'echo "release=$(getprop ro.build.version.release)"; '
            'echo "sdk=$(getprop ro.build.version.sdk)"; '
            'echo "abi=$(getprop ro.product.cpu.abi)"; '
            'echo "build_type=$(getprop ro.build.type)"',
            timeout=8.0,
        )
        out: dict[str, str] = {}
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    out[k.strip()] = v.strip()
        return out

    def sdk_int(self) -> int:
        props = self.read_props()
        raw = props.get("sdk", "")
        return int(raw) if raw.isdigit() else 0

    def list_users(self) -> list[dict[str, Any]]:
        """List Android users / profiles (``pm list users``): ``[{id, name, flags, running}]``."""
        proc = self.transport.run(["shell", "pm", "list", "users"], timeout=8.0)
        if proc.returncode != 0:
            return []
        return parse_pm_list_users_output(proc.stdout)

    def is_package_installed(self, pkg: str) -> bool:
        proc = self.transport.run(["shell", "pm", "path", *self.transport._user_args(), pkg], timeout=8.0)
        return proc.returncode == 0 and "package:" in proc.stdout

    def list_device_permissions(
        self,
        *,
        normal_only: bool = False,
        dangerous_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Enumerate permissions declared on the target device (``dumpsys`` first for grouped perms)."""
        entries: list[dict[str, Any]] = []
        dump = self.transport.run(["shell", "dumpsys", "package", "permissions"], timeout=20.0)
        if dump.returncode == 0 and dump.stdout.strip():
            entries = parse_dumpsys_permissions(dump.stdout)
        if not entries:
            proc = self.transport.run(["shell", "pm", "list", "permissions", "-f"], timeout=15.0)
            if proc.returncode == 0 and proc.stdout.strip():
                entries = parse_pm_list_permissions(proc.stdout)
        if normal_only:
            return [e for e in entries if e.get("is_normal")]
        if dangerous_only:
            return [e for e in entries if e.get("is_dangerous")]
        return entries

    def list_normal_permissions(self) -> list[str]:
        """Return sorted ``protectionLevel=normal`` permission names discovered on this device."""
        return [str(e["name"]) for e in self.list_device_permissions(normal_only=True) if e.get("name")]

    def list_dangerous_permissions(self) -> list[str]:
        """Return sorted ``protectionLevel=dangerous`` permission names discovered on this device."""
        return [str(e["name"]) for e in self.list_device_permissions(dangerous_only=True) if e.get("name")]

    def inspect_installed_probe(self, pkg: str) -> dict[str, Any]:
        """Inspect an installed probe package via ``dumpsys package`` and build a live metadata dict."""
        try:
            raw = self.dumpsys_package(pkg)
        except AdbError:
            return {
                "package_name": pkg,
                "exists_on_device": False,
                "is_catdroid_probe": pkg == _DEFAULT_PROBE_PKG or pkg.startswith(f"{_DEFAULT_PROBE_PKG}."),
                "target_sdk": None,
                "min_sdk": None,
                "version_code": None,
                "version_name": None,
                "debuggable": None,
                "last_update_time": None,
                "first_install_time": None,
                "process_name": None,
                "permissions": [],
                "defined_permissions": [],
                "authorities": {},
                "resolver_components": {},
                "install_signature": probe_install_signature({"permissions": []}),
            }

        parsed = parse_dumpsys_package(raw, pkg)
        meta = parsed.get("metadata") or {}
        authorities: dict[str, str] = {}
        for item in parsed.get("content_provider_authorities") or []:
            auth = str(item.get("authority") or "").strip()
            prov = str(item.get("provider") or "")
            if not auth:
                continue
            if auth.endswith(".catdroid.bootstrap") or "BootstrapProvider" in prov:
                authorities["bootstrap"] = auth
            elif auth.endswith(".catdroid.sink") or "ProbeProvider" in prov:
                authorities["sink"] = auth
        is_probe = (
            pkg == _DEFAULT_PROBE_PKG
            or pkg.startswith(f"{_DEFAULT_PROBE_PKG}.")
            or "bootstrap" in authorities
            or "dev.catdroid.agent.BootstrapProvider" in raw
        )
        raw_perms = list(parsed.get("requested_permissions") or [])
        runtime_perms = parse_dumpsys_runtime_permissions(raw, user_id=self.transport.user_id)
        # Android 13+ implicitly injects ungranted POST_NOTIFICATIONS into requested permissions
        # for every package with targetSdk <= 32 even when AndroidManifest.xml declares zero perms.
        if (
            isinstance(meta.get("target_sdk"), int)
            and meta["target_sdk"] <= 32
            and raw_perms == ["android.permission.POST_NOTIFICATIONS"]
            and not bool((runtime_perms.get("android.permission.POST_NOTIFICATIONS") or {}).get("granted"))
        ):
            raw_perms = []
        raw_proc = meta.get("process_name")
        process_name_verified = raw_proc is not None
        # Modern Android `dumpsys package` often omits `processName=`; for verified CatDroid
        # probes, fall back to the cached binary AndroidManifest.xml so `reconcile` without
        # `state.json` still recovers `android:process` and preserves Reuse-First matching.
        if raw_proc is None and is_probe and parsed.get("exists_on_device"):
            manifest_bytes = self.pull_package_manifest_axml(pkg)
            if manifest_bytes:
                try:
                    manifest_info = parse_manifest_axml(manifest_bytes)
                    raw_proc = manifest_info.get("process_name")
                    process_name_verified = True
                except Exception:
                    pass
        process_name = _normalize_probe_process_name(raw_proc, pkg)

        live: dict[str, Any] = {
            "package_name": pkg,
            "exists_on_device": bool(parsed.get("exists_on_device")),
            "is_catdroid_probe": is_probe,
            "target_sdk": meta.get("target_sdk"),
            "min_sdk": meta.get("min_sdk"),
            "version_code": meta.get("version_code"),
            "version_name": meta.get("version_name"),
            "debuggable": meta.get("debuggable"),
            "last_update_time": meta.get("last_update_time"),
            "first_install_time": meta.get("first_install_time"),
            "process_name": process_name,
            "permissions": raw_perms,
            "defined_permissions": list(parsed.get("defined_permissions") or []),
            "authorities": authorities,
            "resolver_components": dict(parsed.get("resolver_components") or {}),
        }
        if process_name_verified:
            live["process_name_verified"] = True
        if is_mutable_slot_package(pkg):
            live["mutable_slot"] = True
        live["install_signature"] = probe_install_signature(live)
        return live

    def reconcile_probes(
        self,
        *,
        persist: bool = True,
        state_path: Path | None = None,
    ) -> list[dict[str, Any]]:
        """Reconcile ``state.json`` with live installed CatDroid probes and clear recovered cooldowns."""
        tracked = state.list_probes(
            self.transport.serial, path=state_path, user_id=self.transport.user_id
        )
        tracked_by_pkg: dict[str, list[dict[str, Any]]] = {}
        for rec in tracked:
            pkg = str(rec.get("package_name") or "").strip()
            if pkg:
                tracked_by_pkg.setdefault(pkg, []).append(rec)

        proc = self.transport.run(
            ["shell", "pm", "list", "packages", *self.transport._user_args(), "catdroid"],
            timeout=8.0,
        )
        list_ok = proc.returncode == 0
        discovered_pkgs: set[str] = set()
        if list_ok:
            for line in proc.stdout.splitlines():
                stripped = line.strip()
                if stripped.startswith("package:"):
                    discovered_pkgs.add(stripped.removeprefix("package:").strip())

        if not list_ok:
            # Avoid mutating persisted state when `pm list packages` itself fails.
            fallback: list[dict[str, Any]] = []
            for rec in tracked:
                pkg = str(rec.get("package_name") or "").strip()
                if pkg and self.is_package_installed(pkg):
                    item = dict(rec)
                    item["installed"] = True
                    fallback.append(item)
            return fallback

        installed_tracked_pkgs: set[str] = set()
        for pkg, recs in list(tracked_by_pkg.items()):
            if pkg in discovered_pkgs or self.is_package_installed(pkg):
                installed_tracked_pkgs.add(pkg)
            elif persist:
                for rec in recs:
                    state.remove_probe(
                        self.transport.serial,
                        alias=str(rec.get("alias") or "") or None,
                        pkg=pkg,
                        path=state_path,
                        user_id=self.transport.user_id,
                    )

        candidate_pkgs = sorted(installed_tracked_pkgs | discovered_pkgs)
        live_by_pkg: dict[str, dict[str, Any]] = {}
        for pkg in candidate_pkgs:
            live = self.inspect_installed_probe(pkg)
            if (
                pkg not in installed_tracked_pkgs
                and live.get("exists_on_device")
                and not live.get("is_catdroid_probe")
            ):
                continue
            live_by_pkg[pkg] = live

        # Detect manual install completing a previously cooldown-blocked package.
        cooldown = install_guard.get_active_cooldown(self.transport.serial)
        recovered_pending_alias: str | None = None
        recovered_pkg: str | None = None
        if cooldown:
            blocked_pkg = cooldown.get("package_name")
            if isinstance(blocked_pkg, str) and blocked_pkg in live_by_pkg:
                live_blocked = live_by_pkg[blocked_pkg]
                was_installed = cooldown.get("was_installed")
                prev_sig = cooldown.get("previous_install_signature")
                recovered = (
                    (was_installed is False)
                    or (prev_sig is not None and live_blocked.get("install_signature") != prev_sig)
                    or (was_installed is None and prev_sig is None)
                )
                if recovered:
                    install_guard.clear_cooldown(self.transport.serial)
                    recovered_pkg = blocked_pkg
                    pending_alias = cooldown.get("pending_alias")
                    if isinstance(pending_alias, str) and pending_alias.strip():
                        recovered_pending_alias = pending_alias.strip()

        # Assign aliases deterministically, self-healing `default` when appropriate.
        alias_to_pkg: dict[str, str] = {}
        for pkg in installed_tracked_pkgs:
            if pkg not in live_by_pkg:
                continue
            for rec in tracked_by_pkg.get(pkg, []):
                al = str(rec.get("alias") or "").strip()
                if al:
                    alias_to_pkg[al] = pkg

        def _claim_alias(target_alias: str, target_pkg: str) -> None:
            prev_holder = alias_to_pkg.get(target_alias)
            if prev_holder and prev_holder != target_pkg and prev_holder in live_by_pkg:
                other_holders = {p for a, p in alias_to_pkg.items() if a != target_alias}
                if prev_holder not in other_holders:
                    taken = set(alias_to_pkg.keys())
                    new_alias = _derive_alias_from_pkg(prev_holder, taken)
                    alias_to_pkg[new_alias] = prev_holder
            alias_to_pkg[target_alias] = target_pkg

        if recovered_pkg and recovered_pending_alias:
            _claim_alias(recovered_pending_alias, recovered_pkg)

        if _DEFAULT_PROBE_PKG in live_by_pkg:
            default_holder = alias_to_pkg.get("default")
            base_is_untracked = _DEFAULT_PROBE_PKG not in installed_tracked_pkgs
            if default_holder is None or (base_is_untracked and default_holder != _DEFAULT_PROBE_PKG):
                _claim_alias("default", _DEFAULT_PROBE_PKG)

        assigned_pkgs = set(alias_to_pkg.values())
        for pkg in sorted(live_by_pkg):
            if pkg in assigned_pkgs:
                continue
            al = _derive_alias_from_pkg(pkg, set(alias_to_pkg.keys()))
            alias_to_pkg[al] = pkg
            assigned_pkgs.add(pkg)

        # Build output & sync state.json
        results: list[dict[str, Any]] = []
        pkg_alias_counts: dict[str, int] = {}
        for p in alias_to_pkg.values():
            pkg_alias_counts[p] = pkg_alias_counts.get(p, 0) + 1

        # Track whether any primary alias moved away from a package so stale aliases can be cleared.
        emitted_pkgs: set[str] = set()
        for al in sorted(alias_to_pkg):
            pkg = alias_to_pkg[al]
            live = live_by_pkg[pkg]
            preserve = pkg_alias_counts.get(pkg, 0) > 1 or pkg in emitted_pkgs
            emitted_pkgs.add(pkg)
            if persist:
                synced = state.sync_probe_record(
                    self.transport.serial,
                    al,
                    live,
                    path=state_path,
                    user_id=self.transport.user_id,
                    preserve_existing_aliases=preserve,
                )
            else:
                synced = {
                    "alias": al,
                    "package_name": pkg,
                    "target_sdk": live.get("target_sdk"),
                    "min_sdk": live.get("min_sdk"),
                    "version_code": live.get("version_code"),
                    "last_update_time": live.get("last_update_time"),
                    "process_name": live.get("process_name"),
                    "permissions": list(live.get("permissions") or []),
                    "authorities": dict(live.get("authorities") or {}),
                    "defined_permissions": list(live.get("defined_permissions") or []),
                    "resolver_components": dict(live.get("resolver_components") or {}),
                }
                if live.get("mutable_slot"):
                    synced["mutable_slot"] = True
            item = dict(synced)
            item["installed"] = True
            item["install_signature"] = live.get("install_signature")
            if live.get("exists_on_device"):
                item.setdefault("defined_permissions", list(live.get("defined_permissions") or []))
                item.setdefault("resolver_components", dict(live.get("resolver_components") or {}))
                if live.get("debuggable") is not None:
                    item["debuggable"] = live.get("debuggable")
                if live.get("version_name") is not None:
                    item["version_name"] = live.get("version_name")
            item["tracked"] = pkg in installed_tracked_pkgs
            results.append(item)
        return results

    def detect_installed_probes(self) -> list[dict[str, Any]]:
        return self.reconcile_probes(persist=True)

    def pull_package_manifest_axml(self, pkg: str) -> bytes | None:
        """Pull the base APK of ``pkg`` and return its binary ``AndroidManifest.xml`` (None on failure)."""
        temp_apk: Path | None = None
        try:
            proc = self.transport.run(["shell", "pm", "path", *self.transport._user_args(), pkg], timeout=8.0)
            if proc.returncode != 0:
                return None
            apk_path = next(
                (
                    line.strip().removeprefix("package:").strip()
                    for line in proc.stdout.splitlines()
                    if line.strip().startswith("package:")
                ),
                None,
            )
            if not apk_path:
                return None

            norm_uid = _norm_manifest_user_id(self.transport.user_id)
            cache_key = (self.transport.serial, norm_uid, pkg, apk_path)
            with _MANIFEST_CACHE_LOCK:
                cached = _MANIFEST_CACHE.get(cache_key)
                if cached is not None:
                    _MANIFEST_CACHE.move_to_end(cache_key)
                    return cached

            disk_path = _manifest_disk_cache_path(self.transport.serial, norm_uid, pkg, apk_path)
            disk_cached = _read_disk_manifest(disk_path)
            if disk_cached is not None:
                with _MANIFEST_CACHE_LOCK:
                    _MANIFEST_CACHE[cache_key] = disk_cached
                    _MANIFEST_CACHE.move_to_end(cache_key)
                    while len(_MANIFEST_CACHE) > _MANIFEST_CACHE_MAX_ENTRIES:
                        _MANIFEST_CACHE.popitem(last=False)
                return disk_cached

            fd, tmp_name = tempfile.mkstemp(prefix="catdroid_", suffix=".apk")
            os.close(fd)
            temp_apk = Path(tmp_name)
            pull = self.transport.run(["pull", apk_path, str(temp_apk)], timeout=60.0)
            if pull.returncode != 0 or not temp_apk.is_file():
                return None
            with zipfile.ZipFile(temp_apk) as apk:
                manifest_bytes = apk.read("AndroidManifest.xml")
            _write_disk_manifest(disk_path, manifest_bytes)
            with _MANIFEST_CACHE_LOCK:
                _MANIFEST_CACHE[cache_key] = manifest_bytes
                _MANIFEST_CACHE.move_to_end(cache_key)
                while len(_MANIFEST_CACHE) > _MANIFEST_CACHE_MAX_ENTRIES:
                    _MANIFEST_CACHE.popitem(last=False)
            return manifest_bytes
        except Exception:
            return None
        finally:
            if temp_apk is not None:
                temp_apk.unlink(missing_ok=True)

    def dumpsys_package(self, pkg: str) -> str:
        proc = self.transport.run(["shell", "dumpsys", "package", pkg], timeout=15.0)
        if proc.returncode != 0:
            raise AdbError("ERR_DUMPSYS_FAILED", proc.stderr.strip() or f"dumpsys package {pkg} failed")
        return proc.stdout

    def get_runtime_permissions(self, pkg: str) -> dict[str, dict[str, Any]]:
        raw = self.dumpsys_package(pkg)
        return parse_dumpsys_runtime_permissions(raw, user_id=self.transport.user_id)


def list_devices(
    adb_path: str | None = None,
    *,
    include_details: bool = True,
    include_users: bool = False,
    serial: str | None = None,
    all_devices: bool = False,
) -> list[DeviceRecord]:
    """List connected devices, probing only the selected one."""
    adb = _resolve_adb(adb_path)
    env_serial = (os.environ.get("CATDROID_SERIAL") or "").strip() or None
    effective_serial = serial if serial else (None if all_devices else env_serial)
    proc = subprocess.run(
        [adb, "devices", "-l"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    if proc.returncode != 0:
        raise AdbError("ERR_ADB_FAILED", proc.stderr.strip() or "adb devices failed")

    raw_list = parse_adb_devices_output(proc.stdout)
    if effective_serial:
        raw_list = [entry for entry in raw_list if entry.get("serial") == effective_serial]
    records: list[DeviceRecord] = []
    for entry in raw_list:
        dev_serial = entry["serial"] or ""
        dev_state = entry["state"] or "unknown"
        if dev_state != "device" or not include_details:
            records.append(
                DeviceRecord(
                    serial=dev_serial,
                    state=dev_state,
                    model=entry.get("model"),
                    product=entry.get("product"),
                    device=entry.get("device"),
                )
            )
            continue

        inventory = DeviceInventory(AdbTransport(serial=dev_serial, adb_path=adb))
        props = inventory.read_props()
        installed_probes = inventory.detect_installed_probes()
        cooldown = install_guard.get_active_cooldown(dev_serial)
        sdk_val: int | None = None
        if props.get("sdk") and props["sdk"].isdigit():
            sdk_val = int(props["sdk"])
        records.append(
            DeviceRecord(
                serial=dev_serial,
                state=dev_state,
                model=props.get("model") or entry.get("model"),
                product=entry.get("product"),
                device=entry.get("device"),
                release=props.get("release"),
                sdk=sdk_val,
                abi=props.get("abi"),
                build_type=props.get("build_type"),
                probes=installed_probes,
                users=inventory.list_users() if include_users else None,
                install_auth_cooldown=cooldown,
            )
        )
    return records
