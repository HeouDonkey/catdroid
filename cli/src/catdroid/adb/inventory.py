"""Device enumeration, system properties, users, installed packages, and manifest pulling."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from catdroid import state
from catdroid.adb.transport import AdbTransport, _resolve_adb, parse_adb_devices_output
from catdroid.core.errors import AdbError

_PM_USER_RE = re.compile(r"UserInfo\{(\d+):([^:]*):([0-9a-fA-F]+)\}")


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

    def detect_installed_probes(self) -> list[dict[str, Any]]:
        tracked = state.list_probes(self.transport.serial, user_id=self.transport.user_id)
        by_pkg: dict[str, dict[str, Any]] = {}
        for rec in tracked:
            pkg = str(rec.get("package_name", ""))
            if pkg and self.is_package_installed(pkg):
                item = dict(rec)
                item["installed"] = True
                by_pkg[pkg] = item

        # Also catch default or catdroid-named probes installed outside state.json
        proc = self.transport.run(
            ["shell", "pm", "list", "packages", *self.transport._user_args(), "catdroid"],
            timeout=8.0,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line.startswith("package:"):
                    pkg = line.removeprefix("package:")
                    if pkg not in by_pkg:
                        by_pkg[pkg] = {
                            "alias": "default" if pkg == "dev.catdroid.agent" else None,
                            "package_name": pkg,
                            "installed": True,
                            "tracked": False,
                        }
        return list(by_pkg.values())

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

            fd, tmp_name = tempfile.mkstemp(prefix="catdroid_", suffix=".apk")
            os.close(fd)
            temp_apk = Path(tmp_name)
            pull = self.transport.run(["pull", apk_path, str(temp_apk)], timeout=60.0)
            if pull.returncode != 0 or not temp_apk.is_file():
                return None
            with zipfile.ZipFile(temp_apk) as apk:
                return apk.read("AndroidManifest.xml")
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
    proc = subprocess.run([adb, "devices", "-l"], capture_output=True, text=True, timeout=10)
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
            )
        )
    return records
