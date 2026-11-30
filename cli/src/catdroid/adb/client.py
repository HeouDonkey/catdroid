"""Multi-device ADB wrapper for APK installation, forwarding, wakeup, and device inspection."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from catdroid import state
from catdroid.toolchain import find_tool

INTERACTIVE_INSTALLER_MARKERS = (
    "PlayProtectDialogsActivity",
    "com.oplus.appdetail",
    "PackageParsingV2Activity",
    "com.miui.securitycenter",
    "com.android.packageinstaller",
)


class AdbError(RuntimeError):
    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            **({"details": self.details} if self.details else {}),
        }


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

    def to_dict(self) -> dict[str, Any]:
        return {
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


def _resolve_adb(adb_path: str | None = None) -> str:
    resolved = adb_path or find_tool("adb")
    if not resolved:
        raise AdbError("ERR_ADB_NOT_FOUND", "Could not locate 'adb' binary in PATH or SDK roots")
    return resolved


def parse_adb_devices_output(text: str) -> list[dict[str, str | None]]:
    devices: list[dict[str, str | None]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial = parts[0]
        dev_state = parts[1]
        kv: dict[str, str] = {}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                kv[k] = v
        devices.append(
            {
                "serial": serial,
                "state": dev_state,
                "product": kv.get("product"),
                "model": kv.get("model"),
                "device": kv.get("device"),
            }
        )
    return devices


def list_devices(adb_path: str | None = None, *, include_details: bool = True) -> list[DeviceRecord]:
    adb = _resolve_adb(adb_path)
    proc = subprocess.run([adb, "devices", "-l"], capture_output=True, text=True, timeout=10)
    if proc.returncode != 0:
        raise AdbError("ERR_ADB_FAILED", proc.stderr.strip() or "adb devices failed")

    raw_list = parse_adb_devices_output(proc.stdout)
    records: list[DeviceRecord] = []
    for entry in raw_list:
        serial = entry["serial"] or ""
        dev_state = entry["state"] or "unknown"
        if dev_state != "device" or not include_details:
            records.append(
                DeviceRecord(
                    serial=serial,
                    state=dev_state,
                    model=entry.get("model"),
                    product=entry.get("product"),
                    device=entry.get("device"),
                )
            )
            continue

        client = AdbClient(serial=serial, adb_path=adb)
        props = client.read_props()
        installed_probes = client.detect_installed_probes()
        sdk_val: int | None = None
        if props.get("sdk") and props["sdk"].isdigit():
            sdk_val = int(props["sdk"])
        records.append(
            DeviceRecord(
                serial=serial,
                state=dev_state,
                model=props.get("model") or entry.get("model"),
                product=entry.get("product"),
                device=entry.get("device"),
                release=props.get("release"),
                sdk=sdk_val,
                abi=props.get("abi"),
                build_type=props.get("build_type"),
                probes=installed_probes,
            )
        )
    return records


class AdbClient:
    """Device-bound ADB client. Always passes `-s <serial>` on every command."""

    def __init__(self, serial: str | None = None, adb_path: str | None = None) -> None:
        self.adb = _resolve_adb(adb_path)
        self.serial = self._resolve_serial(serial)

    def _resolve_serial(self, serial: str | None) -> str:
        chosen = serial or os.environ.get("CATDROID_SERIAL")
        if chosen:
            return chosen
        devs = list_devices(self.adb, include_details=False)
        online = [d.serial for d in devs if d.state == "device"]
        if len(online) == 1:
            return online[0]
        if len(online) == 0:
            raise AdbError("ERR_NO_DEVICE", "No online Android device connected via adb")
        raise AdbError(
            "ERR_MULTIPLE_DEVICES",
            f"Multiple devices online ({', '.join(online)}); pass -s/--serial or set CATDROID_SERIAL",
            {"online_devices": online},
        )

    def run(self, args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        cmd = [self.adb, "-s", self.serial, *args]
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise AdbError(
                "ERR_ADB_TIMEOUT",
                f"ADB command timed out after {timeout}s: {' '.join(args)}",
            ) from exc

    def shell(self, command: str, *, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        return self.run(["shell", command], timeout=timeout)

    def read_props(self) -> dict[str, str]:
        proc = self.shell(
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

    def is_package_installed(self, pkg: str) -> bool:
        proc = self.run(["shell", "pm", "path", pkg], timeout=8.0)
        return proc.returncode == 0 and "package:" in proc.stdout

    def detect_installed_probes(self) -> list[dict[str, Any]]:
        tracked = state.list_probes(self.serial)
        by_pkg: dict[str, dict[str, Any]] = {}
        for rec in tracked:
            pkg = str(rec.get("package_name", ""))
            if pkg and self.is_package_installed(pkg):
                item = dict(rec)
                item["installed"] = True
                by_pkg[pkg] = item

        # Also catch default or catdroid-named probes installed outside state.json
        proc = self.run(["shell", "pm", "list", "packages", "catdroid"], timeout=8.0)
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

    def install_apk(
        self,
        apk_bytes: bytes,
        *,
        target_sdk: int,
        bypass_low_target_sdk: bool | None = None,
        install_timeout: float = 25.0,
    ) -> dict[str, Any]:
        dev_sdk = self.sdk_int()
        use_bypass = (
            bypass_low_target_sdk
            if bypass_low_target_sdk is not None
            else (dev_sdk >= 34 and target_sdk < 28)
        )

        with tempfile.NamedTemporaryFile(prefix="catdroid_", suffix=".apk", delete=False) as tf:
            tf.write(apk_bytes)
            apk_path = Path(tf.name)

        try:
            args = ["install", "-r"]
            if use_bypass:
                args.append("--bypass-low-target-sdk-block")
            args.append(str(apk_path))
            try:
                proc = self.run(args, timeout=install_timeout)
                combined = f"{proc.stdout}\n{proc.stderr}".strip()

                if proc.returncode != 0 and "INSTALL_FAILED_DEPRECATED_SDK_VERSION" in combined and not use_bypass:
                    use_bypass = True
                    args = ["install", "-r", "--bypass-low-target-sdk-block", str(apk_path)]
                    proc = self.run(args, timeout=install_timeout)
                    combined = f"{proc.stdout}\n{proc.stderr}".strip()
            except AdbError as exc:
                if exc.code == "ERR_ADB_TIMEOUT":
                    top = self.top_activity()
                    if top and any(marker in top for marker in INTERACTIVE_INSTALLER_MARKERS):
                        raise AdbError(
                            "ERR_INSTALL_BLOCKED_BY_UI",
                            f"Installation blocked by on-device interactive confirmation UI ({top}). "
                            "Approve the prompt on the device or disable ADB install verification in device/Play Protect settings.",
                            {
                                "blocking_activity": top,
                                "device_sdk": dev_sdk,
                                "bypass_low_target_sdk": use_bypass,
                                "install_timeout": install_timeout,
                            },
                        ) from exc
                raise

            if proc.returncode != 0 or "Success" not in combined:
                raise AdbError(
                    "ERR_INSTALL_FAILED",
                    f"adb install failed: {combined or f'exit={proc.returncode}'}",
                    {
                        "device_sdk": dev_sdk,
                        "bypass_low_target_sdk": use_bypass,
                        "install_timeout": install_timeout,
                    },
                )
            return {
                "installed": True,
                "device_sdk": dev_sdk,
                "bypass_low_target_sdk": use_bypass,
                "install_timeout": install_timeout,
                "adb_output": combined,
            }
        finally:
            apk_path.unlink(missing_ok=True)

    def uninstall(self, pkg: str) -> dict[str, Any]:
        proc = self.run(["uninstall", pkg], timeout=25.0)
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        if proc.returncode != 0 and "DELETE_FAILED_INTERNAL_ERROR" not in combined and "Unknown package" not in combined:
            raise AdbError("ERR_UNINSTALL_FAILED", f"adb uninstall failed: {combined}")
        return {"package_name": pkg, "uninstalled": "Success" in combined, "adb_output": combined}

    def list_forwards(self) -> list[tuple[str, str, str]]:
        proc = subprocess.run([self.adb, "forward", "--list"], capture_output=True, text=True, timeout=8.0)
        if proc.returncode != 0:
            return []
        entries: list[tuple[str, str, str]] = []
        for line in proc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 3:
                entries.append((parts[0], parts[1], parts[2]))
        return entries

    def ensure_forward(self, socket_name: str) -> int:
        remote = f"localabstract:{socket_name}"
        for ser, local, rem in self.list_forwards():
            if ser == self.serial and rem == remote and local.startswith("tcp:"):
                port_str = local.removeprefix("tcp:")
                if port_str.isdigit():
                    return int(port_str)

        proc = self.run(["forward", "tcp:0", remote], timeout=8.0)
        if proc.returncode != 0:
            raise AdbError(
                "ERR_FORWARD_FAILED",
                f"adb forward failed for {remote}: {proc.stderr.strip() or proc.stdout.strip()}",
            )
        port_raw = proc.stdout.strip().splitlines()[-1].strip()
        if not port_raw.isdigit():
            raise AdbError("ERR_FORWARD_FAILED", f"Unexpected adb forward output: {proc.stdout!r}")
        return int(port_raw)

    def remove_forward_for_socket(self, socket_name: str) -> int:
        remote = f"localabstract:{socket_name}"
        removed = 0
        for ser, local, rem in self.list_forwards():
            if ser == self.serial and rem == remote:
                proc = self.run(["forward", "--remove", local], timeout=8.0)
                if proc.returncode == 0:
                    removed += 1
        return removed

    def wakeup_provider(self, pkg: str) -> dict[str, Any]:
        uri = f"content://{pkg}.catdroid.bootstrap"
        proc = self.run(
            ["shell", "content", "call", "--uri", uri, "--method", "wakeup"],
            timeout=10.0,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        if proc.returncode != 0 or "Error" in combined or "Exception" in combined or "Result: null" in combined:
            raise AdbError(
                "ERR_WAKEUP_FAILED",
                f"Failed to wake probe via {uri}: {combined}",
                {"package_name": pkg},
            )
        return {"uri": uri, "raw": combined}

    def start_trampoline(
        self,
        pkg: str,
        launch_id: str,
        *,
        component: str | None = None,
    ) -> dict[str, Any]:
        """Start the exported translucent trampoline Activity with a prepared launch id.

        Runs the launch through ``adb shell am start`` (shell UID 2000) so the target Activity is
        started from a foreground Activity context, bypassing background-activity-launch limits.
        """
        comp = component or f"{pkg}/dev.catdroid.agent.TrampolineActivity"
        proc = self.run(
            [
                "shell",
                "am",
                "start",
                "-W",
                "-n",
                comp,
                "--es",
                "catdroid_launch_id",
                launch_id,
            ],
            timeout=20.0,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        lowered = combined.lower()
        started = proc.returncode == 0 and not any(
            marker in lowered
            for marker in (
                "error:",
                "exception",
                "permission denial",
                "does not exist",
                "unable to find explicit activity",
            )
        )
        return {
            "component": comp,
            "launch_id": launch_id,
            "started": started,
            "returncode": proc.returncode,
            "raw": combined,
        }

    def top_activity(self) -> str | None:
        proc = self.shell("dumpsys activity activities | grep -E 'topResumedActivity|ResumedActivity'", timeout=8.0)
        if proc.returncode != 0:
            return None
        for line in proc.stdout.splitlines():
            m = re.search(r"ActivityRecord\{[^\s]+\s+u\d+\s+([^\s\}]+)", line)
            if m:
                return m.group(1)
        return None

    def pidof(self, pkg: str) -> int | None:
        proc = self.run(["shell", "pidof", "-s", pkg], timeout=5.0)
        if proc.returncode == 0:
            tok = proc.stdout.strip().split()
            if tok and tok[0].isdigit():
                return int(tok[0])
        return None

    def dumpsys_package(self, pkg: str) -> str:
        proc = self.run(["shell", "dumpsys", "package", pkg], timeout=15.0)
        if proc.returncode != 0:
            raise AdbError("ERR_DUMPSYS_FAILED", proc.stderr.strip() or f"dumpsys package {pkg} failed")
        return proc.stdout

    def device_logcat_marker(self) -> tuple[str, set[str]]:
        proc = self.shell('date +"%m-%d %H:%M:%S.%3N"', timeout=5.0)
        ts = proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "01-01 00:00:00.000"
        tail_proc = self.run(["logcat", "-d", "-v", "threadtime", "-t", "40"], timeout=8.0)
        seen = set(tail_proc.stdout.splitlines()) if tail_proc.returncode == 0 else set()
        return ts, seen

    def logcat_since(self, marker_ts: str, previous_lines: set[str]) -> list[str]:
        proc = self.run(["logcat", "-d", "-v", "threadtime", "-T", marker_ts], timeout=8.0)
        if proc.returncode != 0:
            return []
        lines: list[str] = []
        for line in proc.stdout.splitlines():
            if line.startswith("--------- beginning of"):
                continue
            if line in previous_lines:
                continue
            lines.append(line)
        return lines[-250:]
