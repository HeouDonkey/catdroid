"""Multi-device ADB wrapper for APK installation, forwarding, wakeup, and device inspection."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from catdroid import state
from catdroid.adb.ui_confirm import (
    INSTALLER_ACTIVITY_MARKERS,
    is_lockscreen_auth_reason,
    try_auto_confirm_once,
)
from catdroid.toolchain import find_tool

INTERACTIVE_INSTALLER_MARKERS = INSTALLER_ACTIVITY_MARKERS

_INSTALL_CONFLICT_MARKERS = (
    "INSTALL_FAILED_UPDATE_INCOMPATIBLE",
    "INSTALL_FAILED_VERSION_DOWNGRADE",
    "INSTALL_FAILED_SHARED_USER_INCOMPATIBLE",
)

_LOCKSCREEN_UNLOCK_HINT = (
    "Device screen is locked. Unlock the device or retry with --unlock-pin-file <path> "
    "(PIN is read from file/stdin and never logged)."
)
# Keyguard markers emitted by `dumpsys window policy` / `dumpsys window` on stock and OEM builds.
_KEYGUARD_LOCKED_MARKERS = (
    "showing=true",
    "mshowinglockscreen=true",
    "showingkeyguard=true",
    "isstatusbarkeyguard=true",
    "iskeyguardshowing=true",
    "mdreaminglockscreen=true",
)
_ANTI_MISTOUCH_PHRASES = (
    "防误触",
    "请勿遮挡",
    "遮挡屏幕",
    "do not cover",
    "don't cover",
    "pocket mode",
    "mistouch",
)
_PROXIMITY_GUIDE_WINDOW_MARKERS = (
    "screenonproximitysensorguide",
    "miuiscreenonproximitylock",
)
_PIN_KEYPAD_ID_MARKERS = (
    "keyguard_pin_view",
    "keyguard_password_view",
    "pinentry",
    "passwordentry",
    "miui_num_pad",
    "num_pad",
    "numeric_keyboard",
)
_DIGIT_BUTTON_RE = re.compile(
    r"""(?:text|content-desc)=["']([0-9])["']|resource-id=["'][^"']*?(?:key|digit|num|pad)_?([0-9])["']""",
    re.IGNORECASE,
)
_DEFAULT_SCREEN_SIZE = (1080, 2400)


def _is_pin_keypad_visible(ui_xml: str) -> bool:
    """Return True when the UI hierarchy already shows a PIN/password entry keypad."""
    if not ui_xml or not ui_xml.strip():
        return False
    lowered = ui_xml.lower()
    if any(marker in lowered for marker in _PIN_KEYPAD_ID_MARKERS):
        return True
    digits = {m.group(1) or m.group(2) for m in _DIGIT_BUTTON_RE.finditer(ui_xml)}
    return len(digits) >= 3

# (serial, socket_name) -> host TCP port of the adb forward. Avoids one `adb forward --list`
# round trip per request; evicted by remove_forward_for_socket()/invalidate_forward_cache().
_FORWARD_CACHE: dict[tuple[str, str], int] = {}
_FORWARD_CACHE_LOCK = threading.Lock()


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


_PM_USER_RE = re.compile(r"UserInfo\{(\d+):([^:]*):([0-9a-fA-F]+)\}")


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


def list_devices(
    adb_path: str | None = None,
    *,
    include_details: bool = True,
    include_users: bool = False,
    serial: str | None = None,
    all_devices: bool = False,
) -> list[DeviceRecord]:
    """List connected devices, probing only the selected one.

    ``serial`` wins over everything; otherwise ``CATDROID_SERIAL`` scopes the probe unless
    ``all_devices=True``. Filtering happens before any per-device ADB call so ``read_props``,
    ``detect_installed_probes`` and ``list_users`` never touch a non-target device.
    """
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
                users=client.list_users() if include_users else None,
            )
        )
    return records


class AdbClient:
    """Device-bound ADB client. Always passes `-s <serial>` on every command."""

    # Class-level default keeps instances built via object.__new__ (tests) behaving like user_id=None.
    user_id: int | None = None

    def __init__(self, serial: str | None = None, adb_path: str | None = None, user_id: int | None = None) -> None:
        self.adb = _resolve_adb(adb_path)
        self.serial = self._resolve_serial(serial)
        self.user_id = user_id

    def _user_args(self) -> list[str]:
        """``["--user", <id>]`` when bound to an Android user, else nothing (byte-identical legacy argv)."""
        return ["--user", str(self.user_id)] if self.user_id is not None else []

    def _resolve_serial(self, serial: str | None) -> str:
        chosen = serial or os.environ.get("CATDROID_SERIAL")
        if chosen:
            return chosen
        devs = list_devices(self.adb, include_details=False, all_devices=True)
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

    def list_users(self) -> list[dict[str, Any]]:
        """List Android users / profiles (``pm list users``): ``[{id, name, flags, running}]``."""
        proc = self.run(["shell", "pm", "list", "users"], timeout=8.0)
        if proc.returncode != 0:
            return []
        return parse_pm_list_users_output(proc.stdout)

    def is_package_installed(self, pkg: str) -> bool:
        proc = self.run(["shell", "pm", "path", *self._user_args(), pkg], timeout=8.0)
        return proc.returncode == 0 and "package:" in proc.stdout

    def detect_installed_probes(self) -> list[dict[str, Any]]:
        tracked = state.list_probes(self.serial, user_id=self.user_id)
        by_pkg: dict[str, dict[str, Any]] = {}
        for rec in tracked:
            pkg = str(rec.get("package_name", ""))
            if pkg and self.is_package_installed(pkg):
                item = dict(rec)
                item["installed"] = True
                by_pkg[pkg] = item

        # Also catch default or catdroid-named probes installed outside state.json
        proc = self.run(["shell", "pm", "list", "packages", *self._user_args(), "catdroid"], timeout=8.0)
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

    def _run_install_command(
        self,
        args: list[str],
        *,
        dev_sdk: int,
        use_bypass: bool,
        install_timeout: float,
        auto_confirm: bool,
        unlock_pin_file: str | Path | None = None,
    ) -> tuple[int, str, str, list[dict[str, Any]]]:
        tapped_steps: list[dict[str, Any]] = []
        if not auto_confirm:
            try:
                proc = self.run(args, timeout=install_timeout)
                return proc.returncode, proc.stdout or "", proc.stderr or "", tapped_steps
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
                                "screen_locked": self.is_screen_locked(),
                                "device_sdk": dev_sdk,
                                "bypass_low_target_sdk": use_bypass,
                                "install_timeout": install_timeout,
                                "auto_confirmed_steps": tapped_steps,
                            },
                        ) from exc
                raise

        cmd = [self.adb, "-s", self.serial, *args]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        start = time.monotonic()
        deadline = start + max(1.0, install_timeout)
        last_tap: tuple[str, str, int, int, float] | None = None
        woke_once = False
        unlock_attempted = False
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    proc.kill()
                    try:
                        proc.communicate(timeout=2.0)
                    except subprocess.SubprocessError:
                        pass
                    top = self.top_activity()
                    locked = self.is_screen_locked()
                    if top and any(marker in top for marker in INTERACTIVE_INSTALLER_MARKERS):
                        raise AdbError(
                            "ERR_INSTALL_BLOCKED_BY_UI",
                            f"Installation blocked by on-device interactive confirmation UI ({top}). "
                            "Approve the prompt on the device or disable ADB install verification in device/Play Protect settings.",
                            {
                                "blocking_activity": top,
                                "screen_locked": locked,
                                "device_sdk": dev_sdk,
                                "bypass_low_target_sdk": use_bypass,
                                "install_timeout": install_timeout,
                                "auto_confirmed_steps": tapped_steps,
                            },
                        )
                    raise AdbError(
                        "ERR_ADB_TIMEOUT",
                        f"ADB install timed out after {install_timeout}s: {' '.join(args)}",
                        {
                            "screen_locked": locked,
                            "device_sdk": dev_sdk,
                            "bypass_low_target_sdk": use_bypass,
                            "install_timeout": install_timeout,
                            "auto_confirmed_steps": tapped_steps,
                        },
                    )

                slice_timeout = min(0.5, max(0.05, remaining))
                try:
                    stdout, stderr = proc.communicate(timeout=slice_timeout)
                    return proc.returncode, stdout or "", stderr or "", tapped_steps
                except subprocess.TimeoutExpired:
                    now = time.monotonic()
                    if now - start >= 0.8 and len(tapped_steps) < 10:
                        if not woke_once:
                            self.ensure_screen_awake()
                            woke_once = True
                        try:
                            res = try_auto_confirm_once(self, kind="install", last_tap=last_tap)
                        except AdbError:
                            res = {"status": "error"}
                        if res.get("status") == "auth_required":
                            locked = self.is_screen_locked()
                            lockscreen = locked or is_lockscreen_auth_reason(res.get("reason"))
                            if lockscreen and unlock_pin_file is not None and not unlock_attempted:
                                # One in-flight unlock attempt: the installer prompt stays on screen
                                # while the keyguard is dismissed, then polling resumes.
                                unlock_attempted = True
                                in_flight_unlock = self.unlock_device(unlock_pin_file)
                                if not in_flight_unlock.get("unlocked") or in_flight_unlock.get("still_locked"):
                                    proc.kill()
                                    try:
                                        proc.communicate(timeout=2.0)
                                    except subprocess.SubprocessError:
                                        pass
                                    self._raise_unlock_failed(in_flight_unlock, stage="in_flight_install")
                                continue
                            proc.kill()
                            try:
                                proc.communicate(timeout=2.0)
                            except subprocess.SubprocessError:
                                pass
                            details: dict[str, Any] = {
                                "blocking_activity": res.get("activity"),
                                "reason": res.get("reason"),
                                "device_sdk": dev_sdk,
                                "install_timeout": install_timeout,
                                "auto_confirmed_steps": tapped_steps,
                                "screen_locked": locked,
                            }
                            if lockscreen:
                                details["lockscreen_detected"] = True
                                details["hint"] = _LOCKSCREEN_UNLOCK_HINT
                                message = (
                                    f"Device screen is locked; installation confirmation requires "
                                    f"manual authentication ({res.get('reason')}). Unlock the device or "
                                    "retry with --unlock-pin-file <path>."
                                )
                            else:
                                message = (
                                    f"Installation confirmation requires manual authentication "
                                    f"({res.get('reason')})"
                                )
                            raise AdbError("ERR_INSTALL_REQUIRES_AUTH", message, details)
                        if res.get("status") == "tapped":
                            tapped_steps.append(
                                {
                                    "activity": res.get("activity"),
                                    "label": res.get("label"),
                                    "x": res.get("x"),
                                    "y": res.get("y"),
                                    "step_kind": res.get("step_kind"),
                                }
                            )
                            last_tap = (
                                str(res.get("activity") or ""),
                                str(res.get("label") or ""),
                                int(res["x"]),
                                int(res["y"]),
                                float(res["timestamp"]),
                            )
        finally:
            if proc.poll() is None:
                proc.kill()

    def _infer_apk_package_name(self, apk_path: Path) -> str | None:
        aapt2 = find_tool("aapt2")
        if not aapt2:
            return None
        try:
            proc = subprocess.run(
                [aapt2, "dump", "badging", str(apk_path)],
                capture_output=True,
                text=True,
                timeout=10.0,
            )
        except subprocess.SubprocessError:
            return None
        if proc.returncode != 0:
            return None
        m = re.search(r"package:\s+name='([^']+)'", proc.stdout)
        return m.group(1) if m else None

    def install_apk(
        self,
        apk: bytes | Path | str,
        *,
        package_name: str | None = None,
        target_sdk: int | None = None,
        bypass_low_target_sdk: bool | None = None,
        grant_permissions: bool = False,
        reinstall_on_conflict: bool = False,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
        unlock_pin_file: str | Path | None = None,
    ) -> dict[str, Any]:
        dev_sdk = self.sdk_int()
        use_bypass = (
            bypass_low_target_sdk
            if bypass_low_target_sdk is not None
            else (target_sdk is not None and dev_sdk >= 34 and target_sdk < 28)
        )

        temp_apk: Path | None = None
        if isinstance(apk, (bytes, bytearray)):
            with tempfile.NamedTemporaryFile(prefix="catdroid_", suffix=".apk", delete=False) as tf:
                tf.write(bytes(apk))
                apk_path = Path(tf.name)
            temp_apk = apk_path
        else:
            apk_path = Path(apk).expanduser()
            if not apk_path.is_file():
                raise AdbError(
                    "ERR_APK_NOT_FOUND",
                    f"APK file does not exist: {apk_path}",
                    {"apk_path": str(apk_path)},
                )

        def build_args(bypass: bool) -> list[str]:
            args = ["install", *self._user_args(), "-r"]
            if grant_permissions:
                args.append("-g")
            if bypass:
                args.append("--bypass-low-target-sdk-block")
            args.append(str(apk_path))
            return args

        unlock_res: dict[str, Any] | None = None
        if unlock_pin_file is not None:
            unlock_res = self.unlock_device(unlock_pin_file)
            if not unlock_res.get("unlocked") or unlock_res.get("still_locked"):
                self._raise_unlock_failed(unlock_res, stage="pre_install")
        all_steps: list[dict[str, Any]] = []
        reinstalled_after_conflict = False
        try:
            rc, out, err, steps = self._run_install_command(
                build_args(use_bypass),
                dev_sdk=dev_sdk,
                use_bypass=use_bypass,
                install_timeout=install_timeout,
                auto_confirm=auto_confirm,
                unlock_pin_file=unlock_pin_file,
            )
            all_steps.extend(steps)
            combined = f"{out}\n{err}".strip()

            if rc != 0 and "INSTALL_FAILED_DEPRECATED_SDK_VERSION" in combined and not use_bypass:
                use_bypass = True
                rc, out, err, steps = self._run_install_command(
                    build_args(True),
                    dev_sdk=dev_sdk,
                    use_bypass=True,
                    install_timeout=install_timeout,
                    auto_confirm=auto_confirm,
                    unlock_pin_file=unlock_pin_file,
                )
                all_steps.extend(steps)
                combined = f"{out}\n{err}".strip()

            if (
                rc != 0
                and reinstall_on_conflict
                and any(marker in combined for marker in _INSTALL_CONFLICT_MARKERS)
            ):
                conflict_pkg = package_name or (
                    self._infer_apk_package_name(apk_path) if temp_apk is None else None
                )
                if conflict_pkg:
                    self.uninstall(conflict_pkg)
                    reinstalled_after_conflict = True
                    rc, out, err, steps = self._run_install_command(
                        build_args(use_bypass),
                        dev_sdk=dev_sdk,
                        use_bypass=use_bypass,
                        install_timeout=install_timeout,
                        auto_confirm=auto_confirm,
                        unlock_pin_file=unlock_pin_file,
                    )
                    all_steps.extend(steps)
                    combined = f"{out}\n{err}".strip()

            if rc != 0 or "Success" not in combined:
                locked_now = False
                if "INSTALL_FAILED_USER_RESTRICTED" in combined:
                    try:
                        locked_now = self.is_screen_locked()
                    except Exception:
                        locked_now = False
                err_details: dict[str, Any] = {
                    "device_sdk": dev_sdk,
                    "bypass_low_target_sdk": use_bypass,
                    "grant_permissions": grant_permissions,
                    "auto_confirm": auto_confirm,
                    "auto_confirmed_steps": all_steps,
                    "reinstalled_after_conflict": reinstalled_after_conflict,
                    "install_timeout": install_timeout,
                }
                err_msg = f"adb install failed: {combined or f'exit={rc}'}"
                if locked_now:
                    err_details["screen_locked"] = True
                    err_details["lockscreen_detected"] = True
                    err_details["hint"] = _LOCKSCREEN_UNLOCK_HINT
                    err_msg = (
                        f"{err_msg} (device screen is locked; unlock it or retry with --unlock-pin-file <path>)"
                    )
                raise AdbError("ERR_INSTALL_FAILED", err_msg, err_details)
            out: dict[str, Any] = {
                "installed": True,
                "device_sdk": dev_sdk,
                "bypass_low_target_sdk": use_bypass,
                "grant_permissions": grant_permissions,
                "auto_confirm": auto_confirm,
                "auto_confirmed_steps": all_steps,
                "reinstalled_after_conflict": reinstalled_after_conflict,
                "install_timeout": install_timeout,
                "adb_output": combined,
            }
            if unlock_res is not None:
                out["unlock"] = unlock_res
            return out
        finally:
            if temp_apk is not None:
                temp_apk.unlink(missing_ok=True)

    def uninstall(self, pkg: str) -> dict[str, Any]:
        proc = self.run(["uninstall", *self._user_args(), pkg], timeout=25.0)
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        if proc.returncode != 0 and "DELETE_FAILED_INTERNAL_ERROR" not in combined and "Unknown package" not in combined:
            raise AdbError("ERR_UNINSTALL_FAILED", f"adb uninstall failed: {combined}")
        return {"package_name": pkg, "uninstalled": "Success" in combined, "adb_output": combined}

    def dump_ui_hierarchy(self) -> str:
        # On Android 17 `uiautomator dump` can write the full XML and then be SIGKILLed (exit 137)
        # during teardown, so a `&&`-chained `cat` never runs. Use `;`, a per-call path, and
        # `rm -f` beforehand so a stale file from an earlier call cannot be mistaken for this one.
        for attempt in range(2):
            compressed = " --compressed" if attempt == 1 else ""
            proc = self.shell(
                'f=/data/local/tmp/catdroid_ui_$$.xml; rm -f "$f"; '
                f'uiautomator dump{compressed} "$f" >/dev/null 2>&1; '
                '[ -s "$f" ] && cat "$f"; rm -f "$f"',
                timeout=10.0,
            )
            text = proc.stdout or ""
            idx = text.find("<?xml")
            if idx < 0:
                idx = text.find("<hierarchy")
            if idx >= 0:
                end = text.rfind("</hierarchy>")
                if end >= idx:
                    return text[idx : end + len("</hierarchy>")].strip()
                return text[idx:].strip()
            if attempt == 0:
                time.sleep(0.3)
        return ""

    def tap(self, x: int, y: int) -> None:
        self.run(["shell", "input", "tap", str(int(x)), str(int(y))], timeout=5.0)

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        dur = max(50, min(int(duration_ms), 5000))
        self.run(
            ["shell", "input", "swipe", str(int(x1)), str(int(y1)), str(int(x2)), str(int(y2)), str(dur)],
            timeout=8.0,
        )

    def keyevent(self, key: str | int) -> None:
        raw = str(key).strip()
        if not raw:
            raise ValueError("key must not be empty")
        if raw.isdigit():
            code = raw
        elif raw.upper().startswith("KEYCODE_"):
            code = raw.upper()
        else:
            code = f"KEYCODE_{raw.upper()}"
        self.run(["shell", "input", "keyevent", code], timeout=5.0)

    def input_text(self, text: str) -> None:
        if not text:
            raise ValueError("text must not be empty")
        encoded = text.replace(" ", "%s")
        self.run(["shell", "input", "text", shlex.quote(encoded)], timeout=8.0)

    def _get_wakefulness(self) -> str:
        try:
            proc = self.shell("dumpsys power | grep -E 'mWakefulness='", timeout=5.0)
        except Exception:
            return "unknown"
        if proc.returncode != 0:
            return "unknown"
        m = re.search(r"mWakefulness=(Awake|Dozing|Dreaming|Asleep)", proc.stdout or "", re.IGNORECASE)
        return m.group(1).lower() if m else "unknown"

    def _is_keyguard_showing(self) -> bool:
        try:
            proc = self.shell(
                "dumpsys window policy | grep -E 'showing=|KeyguardShowing=|isStatusBarKeyguard=|mDreamingLockscreen='",
                timeout=5.0,
            )
        except Exception:
            return False
        if proc.returncode == 0 and any(marker in proc.stdout.lower() for marker in _KEYGUARD_LOCKED_MARKERS):
            return True
        # OEM builds (MIUI/HyperOS, ColorOS) often hide the keyguard state from `window policy`
        # and only expose it in the full `dumpsys window` dump.
        try:
            proc = self.shell(
                "dumpsys window | grep -iE 'KeyguardShowing|StatusBarKeyguard|ShowingLockscreen|ShowingKeyguard|DreamingLockscreen'",
                timeout=5.0,
            )
        except Exception:
            return False
        if proc.returncode != 0:
            return False
        lowered = proc.stdout.lower()
        return any(marker in lowered for marker in _KEYGUARD_LOCKED_MARKERS[1:])

    def _is_device_locked_trust(self) -> bool | None:
        try:
            proc = self.shell("dumpsys trust | grep -i 'deviceLocked='", timeout=5.0)
        except Exception:
            return None
        if proc.returncode != 0 or not (proc.stdout or "").strip():
            return None
        uid = self.user_id if self.user_id is not None else 0
        lines = [line.strip() for line in proc.stdout.splitlines() if "devicelocked=" in line.lower()]
        if not lines:
            return None
        selected = lines[0]
        user_pat = re.compile(rf"(?:\(id={uid}\)|user\s+{uid}\b)", re.IGNORECASE)
        for line in lines:
            if user_pat.search(line):
                selected = line
                break
        m = re.search(r"deviceLocked=(1|0|true|false)", selected, re.IGNORECASE)
        if not m:
            return None
        return m.group(1).lower() in ("1", "true")

    def _detect_lockscreen_blocker(self, wakefulness: str, ui_xml: str = "") -> str | None:
        if wakefulness in ("dozing", "dreaming"):
            return "aod_or_dozing"
        if wakefulness == "asleep":
            return "screen_asleep"
        lowered = (ui_xml or "").lower()
        if any(phrase in lowered for phrase in _ANTI_MISTOUCH_PHRASES):
            return "anti_mistouch"
        return None

    def _is_proximity_guide_visible(self) -> bool:
        try:
            proc = self.shell(
                "dumpsys window windows | grep -iE 'ScreenOnProximitySensorGuide|MiuiScreenOnProximityLock'",
                timeout=5.0,
            )
        except Exception:
            return False
        if proc.returncode != 0:
            return False
        lowered = (proc.stdout or "").lower()
        return any(marker in lowered for marker in _PROXIMITY_GUIDE_WINDOW_MARKERS)

    def _dismiss_anti_mistouch(self, *, ui_xml: str = "") -> dict[str, bool]:
        detected = self._is_proximity_guide_visible() or (
            bool(ui_xml) and any(phrase in ui_xml.lower() for phrase in _ANTI_MISTOUCH_PHRASES)
        )
        if not detected:
            return {"detected": False, "attempted": False, "dismissed": False}
        try:
            self.run(["shell", "input", "keyevent", "KEYCODE_VOLUME_UP"], timeout=5.0)
        except Exception:
            return {"detected": True, "attempted": False, "dismissed": False}
        # HyperOS MiuiScreenOnProximityLock animates fade-out for ~525ms after KEYCODE_VOLUME_UP.
        still_visible = True
        deadline = time.monotonic() + 1.0
        while True:
            time.sleep(0.2)
            still_visible = self._is_proximity_guide_visible()
            if not still_visible or time.monotonic() >= deadline:
                break
        return {"detected": True, "attempted": True, "dismissed": not still_visible}

    def get_lock_state(self) -> dict[str, Any]:
        """Return structured wakefulness, keyguard, and TrustManager ``deviceLocked`` state."""
        wakefulness = self._get_wakefulness()
        kg = self._is_keyguard_showing()
        dev_locked = self._is_device_locked_trust()
        return {
            "wakefulness": wakefulness,
            "keyguard_showing": kg,
            "device_locked": dev_locked,
            "locked": bool(kg or (dev_locked is True)),
            "aod_or_dozing": wakefulness in ("dozing", "dreaming"),
        }

    def is_screen_locked(self) -> bool:
        if self._is_keyguard_showing():
            return True
        return self._is_device_locked_trust() is True

    def _raise_unlock_failed(self, unlock_res: dict[str, Any], *, stage: str) -> None:
        blocker = unlock_res.get("blocker")
        wakefulness = unlock_res.get("wakefulness")
        reason = unlock_res.get("reason")
        if not reason:
            if blocker == "aod_or_dozing":
                reason = f"device remained in AOD/dozing state (wakefulness={wakefulness}) before {stage}"
            elif blocker == "screen_asleep":
                reason = f"device remained asleep (wakefulness={wakefulness}) before {stage}"
            elif blocker == "anti_mistouch":
                reason = "anti-mistouch / pocket mode overlay is blocking the lockscreen"
            else:
                reason = "device remained locked after --unlock-pin-file unlock attempt"

        is_env_blocked = bool(unlock_res.get("environment_blocked")) or (
            not unlock_res.get("attempted")
            and blocker in ("aod_or_dozing", "screen_asleep", "anti_mistouch")
        )
        details: dict[str, Any] = {
            "stage": stage,
            "attempted": bool(unlock_res.get("attempted", False)),
            "unlocked": bool(unlock_res.get("unlocked", False)),
            "still_locked": bool(unlock_res.get("still_locked", True)),
            "screen_locked": True,
            "lockscreen_detected": True,
        }
        for key in (
            "wakefulness",
            "keyguard_showing",
            "device_locked",
            "blocker",
            "input_method",
            "wake_method",
            "dismissed_anti_mistouch",
        ):
            if key in unlock_res and unlock_res[key] is not None:
                details[key] = unlock_res[key]
        if is_env_blocked:
            details["environment_blocked"] = True
            details["next_steps"] = list(
                unlock_res.get("next_steps")
                or [
                    "Uncover the top proximity sensor (avoid placing the device face-down) or disable pocket/anti-mistouch mode.",
                    "Wake the device with the physical power button (and Volume Up if pocket guide appears), then retry.",
                ]
            )
            raise AdbError(
                "ERR_ENVIRONMENT_BLOCKED",
                f"Device environment blocked before unlock ({stage}): {reason}",
                details,
            )
        raise AdbError("ERR_UNLOCK_FAILED", f"Device unlock failed ({stage}): {reason}", details)

    def unlock_device(self, pin_file: str | Path) -> dict[str, Any]:
        """Dismiss a secure keyguard with a PIN read from ``pin_file`` (or stdin when ``-``).

        The PIN is fed to ``adb shell sh`` over stdin, so it never appears in process argv,
        ``AdbError`` messages, logs, or the returned dict.
        """
        if str(pin_file) == "-":
            raw = sys.stdin.read()
        else:
            raw = Path(pin_file).expanduser().read_text(encoding="utf-8")
        secret = raw.rstrip("\r\n")
        if not secret:
            raise ValueError("PIN file is empty")
        if any(ch in secret for ch in ("\n", "\r", "\x00")):
            raise ValueError("PIN must be a single line without control characters")

        awake_res = self.ensure_screen_awake()
        wake_method = awake_res.get("wake_method")
        dismissed_anti_mistouch = bool(awake_res.get("dismissed_anti_mistouch", False))
        if not self.is_screen_locked():
            return {"attempted": False, "unlocked": True, "already_unlocked": True, "still_locked": False}

        wakefulness = str(awake_res.get("wakefulness") or self._get_wakefulness())
        if wakefulness in ("asleep", "dozing", "dreaming"):
            try:
                self.run(["shell", "input", "keyevent", "KEYCODE_POWER"], timeout=5.0)
                wake_method = "power_key_fallback"
            except AdbError:
                pass
            time.sleep(0.5)
            wakefulness = self._get_wakefulness()
            if wakefulness == "awake":
                am_post = self._dismiss_anti_mistouch()
                dismissed_anti_mistouch = dismissed_anti_mistouch or bool(am_post.get("dismissed"))
            if wakefulness in ("asleep", "dozing", "dreaming"):
                blocker = "aod_or_dozing" if wakefulness in ("dozing", "dreaming") else "screen_asleep"
                return {
                    "attempted": False,
                    "unlocked": False,
                    "still_locked": True,
                    "environment_blocked": True,
                    "wakefulness": wakefulness,
                    "wake_method": wake_method,
                    "keyguard_showing": self._is_keyguard_showing(),
                    "device_locked": self._is_device_locked_trust(),
                    "blocker": blocker,
                    "reason": (
                        f"Device remained in wakefulness={wakefulness} (AOD/sleep) after "
                        "KEYCODE_WAKEUP and KEYCODE_POWER fallback"
                    ),
                    "next_steps": [
                        "Uncover the top proximity sensor (avoid placing the phone face-down) or disable pocket/anti-mistouch mode.",
                        "Wake the screen manually with the physical power button and retry.",
                    ],
                }

        try:
            ui_xml = self.dump_ui_hierarchy()
        except Exception:
            ui_xml = ""
        guide_visible = self._is_proximity_guide_visible()
        pre_blocker = (
            "anti_mistouch"
            if guide_visible
            else self._detect_lockscreen_blocker(wakefulness, ui_xml)
        )
        if pre_blocker == "anti_mistouch":
            am_retry = self._dismiss_anti_mistouch(ui_xml=ui_xml)
            if am_retry.get("dismissed"):
                dismissed_anti_mistouch = True
                try:
                    ui_xml = self.dump_ui_hierarchy()
                except Exception:
                    ui_xml = ""
                guide_visible = self._is_proximity_guide_visible()
                pre_blocker = (
                    "anti_mistouch"
                    if guide_visible
                    else self._detect_lockscreen_blocker(wakefulness, ui_xml)
                )
            if pre_blocker == "anti_mistouch":
                return {
                    "attempted": False,
                    "unlocked": False,
                    "still_locked": True,
                    "environment_blocked": True,
                    "wakefulness": wakefulness,
                    "wake_method": wake_method,
                    "dismissed_anti_mistouch": dismissed_anti_mistouch,
                    "keyguard_showing": self._is_keyguard_showing(),
                    "device_locked": self._is_device_locked_trust(),
                    "blocker": "anti_mistouch",
                    "reason": "Anti-mistouch / pocket mode overlay remained active on lockscreen after KEYCODE_VOLUME_UP",
                    "next_steps": [
                        "Uncover the top proximity sensor (avoid placing the phone face-down) or disable pocket/anti-mistouch mode.",
                        "Press Volume Up on the device to dismiss the pocket-mode guard, then retry.",
                    ],
                }

        if not _is_pin_keypad_visible(ui_xml):
            width, height = _DEFAULT_SCREEN_SIZE
            try:
                size_proc = self.run(["shell", "wm", "size"], timeout=5.0)
                size_out = size_proc.stdout or ""
                m = re.search(r"Override size:\s*(\d+)x(\d+)", size_out) or re.search(
                    r"Physical size:\s*(\d+)x(\d+)", size_out
                )
                if m:
                    width, height = int(m.group(1)), int(m.group(2))
            except AdbError:
                pass
            # Swipe up from the bottom edge to reveal the PIN keypad.
            self.swipe(width // 2, int(height * 0.80), width // 2, int(height * 0.25), 300)
            time.sleep(0.45)

        if secret.isdigit():
            input_method = "digit_keyevents"
            stdin_script = "\nsleep 0.08\n".join(f"input keyevent KEYCODE_{ch}" for ch in secret) + "\n"
        else:
            input_method = "input_text"
            encoded = secret.replace(" ", "%s")
            stdin_script = f"input text {shlex.quote(encoded)}\ninput keyevent KEYCODE_ENTER\n"

        try:
            subprocess.run(
                [self.adb, "-s", self.serial, "shell", "sh"],
                input=stdin_script,
                capture_output=True,
                text=True,
                timeout=12.0,
            )
        except subprocess.TimeoutExpired:
            raise AdbError("ERR_ADB_TIMEOUT", "ADB unlock input command timed out") from None

        locked = self.is_screen_locked()
        poll_window = 1.5 if input_method == "digit_keyevents" else 2.4
        deadline = time.monotonic() + poll_window
        while locked and time.monotonic() < deadline:
            time.sleep(0.3)
            locked = self.is_screen_locked()

        # Numeric keyguard views on some ROMs auto-submit on the last digit while others require
        # ENTER; submit one KEYCODE_ENTER without re-typing digits so failed attempts don't lock out.
        if locked and input_method == "digit_keyevents":
            try:
                self.keyevent("KEYCODE_ENTER")
            except AdbError:
                pass
            locked = self.is_screen_locked()
            enter_deadline = time.monotonic() + 2.0
            while locked and time.monotonic() < enter_deadline:
                time.sleep(0.3)
                locked = self.is_screen_locked()

        final_wakefulness = self._get_wakefulness()
        if not locked:
            return {
                "attempted": True,
                "unlocked": True,
                "still_locked": False,
                "input_method": input_method,
                "wakefulness": final_wakefulness,
                "keyguard_showing": False,
                "device_locked": False,
            }

        kg = self._is_keyguard_showing()
        dev_locked = self._is_device_locked_trust()
        try:
            after_xml = self.dump_ui_hierarchy()
        except Exception:
            after_xml = ""
        final_blocker = self._detect_lockscreen_blocker(final_wakefulness, after_xml)
        if final_blocker == "anti_mistouch":
            reason = "Anti-mistouch / pocket mode overlay blocked lockscreen unlock"
        elif final_blocker in ("aod_or_dozing", "screen_asleep"):
            reason = f"Device fell back to wakefulness={final_wakefulness} during unlock"
        else:
            reason = (
                f"Device remained locked after {input_method} unlock attempt "
                f"(keyguard_showing={kg}, device_locked={dev_locked})"
            )
        out: dict[str, Any] = {
            "attempted": True,
            "unlocked": False,
            "still_locked": True,
            "input_method": input_method,
            "wakefulness": final_wakefulness,
            "keyguard_showing": kg,
            "device_locked": dev_locked,
            "reason": reason,
        }
        if final_blocker:
            out["blocker"] = final_blocker
        return out

    def ensure_screen_awake(self) -> dict[str, Any]:
        """Wake the display and dismiss non-secure keyguards (never bypasses PIN/password)."""
        woke = False
        wake_method = "already_awake"
        dismissed_anti_mistouch = False
        wakefulness = self._get_wakefulness()
        try:
            proc = self.shell("dumpsys power | grep -E 'mWakefulness='", timeout=5.0)
            non_awake_output = (
                proc.returncode == 0
                and bool((proc.stdout or "").strip())
                and "mwakefulness=awake" not in proc.stdout.lower()
            )
        except Exception:
            non_awake_output = False
        if wakefulness in ("asleep", "dozing", "dreaming") or non_awake_output:
            try:
                self.run(["shell", "input", "keyevent", "KEYCODE_WAKEUP"], timeout=5.0)
                woke = True
                wake_method = "wake_key"
            except Exception:
                pass
            deadline = time.monotonic() + 0.75
            while time.monotonic() < deadline:
                time.sleep(0.25)
                wakefulness = self._get_wakefulness()
                if wakefulness == "awake":
                    break
        # On HyperOS with pocket/proximity guard active, KEYCODE_WAKEUP is reverted within ~25ms;
        # KEYCODE_POWER wakes into ScreenOnProximitySensorGuide, which KEYCODE_VOLUME_UP dismisses.
        if wakefulness in ("asleep", "dozing", "dreaming"):
            try:
                self.run(["shell", "input", "keyevent", "KEYCODE_POWER"], timeout=5.0)
                woke = True
                wake_method = "power_key_fallback"
            except Exception:
                pass
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                time.sleep(0.25)
                wakefulness = self._get_wakefulness()
                if wakefulness == "awake":
                    break
        if wakefulness == "awake":
            if wake_method == "power_key_fallback":
                time.sleep(0.25)
            am_res = self._dismiss_anti_mistouch()
            dismissed_anti_mistouch = bool(am_res.get("dismissed"))
        still_locked = False
        try:
            if self.is_screen_locked():
                self.run(["shell", "wm", "dismiss-keyguard"], timeout=5.0)
                time.sleep(0.25)
                still_locked = self.is_screen_locked()
        except Exception:
            pass
        return {
            "woke": woke,
            "still_locked": still_locked,
            "wakefulness": wakefulness,
            "wake_method": wake_method,
            "dismissed_anti_mistouch": dismissed_anti_mistouch,
        }

    def pm_grant(self, pkg: str, permission: str) -> dict[str, Any]:
        proc = self.run(["shell", "pm", "grant", *self._user_args(), pkg, permission], timeout=10.0)
        raw = f"{proc.stdout}\n{proc.stderr}".strip()
        if "not a changeable permission type" in raw:
            return {"permission": permission, "ok": False, "status": "not_changeable", "raw": raw}
        if "has not requested permission" in raw:
            return {"permission": permission, "ok": False, "status": "not_requested", "raw": raw}
        if "GRANT_RUNTIME_PERMISSIONS" in raw or "REVOKE_RUNTIME_PERMISSIONS" in raw:
            return {"permission": permission, "ok": False, "status": "shell_denied", "raw": raw}
        ok = proc.returncode == 0 and "Exception" not in raw and "Error" not in raw
        return {
            "permission": permission,
            "ok": ok,
            "status": "granted" if ok else "failed",
            "raw": raw,
        }

    def pm_revoke(self, pkg: str, permission: str) -> dict[str, Any]:
        proc = self.run(["shell", "pm", "revoke", *self._user_args(), pkg, permission], timeout=10.0)
        raw = f"{proc.stdout}\n{proc.stderr}".strip()
        if "not a changeable permission type" in raw:
            return {"permission": permission, "ok": False, "status": "not_changeable", "raw": raw}
        if "has not requested permission" in raw:
            return {"permission": permission, "ok": False, "status": "not_requested", "raw": raw}
        if "GRANT_RUNTIME_PERMISSIONS" in raw or "REVOKE_RUNTIME_PERMISSIONS" in raw:
            return {"permission": permission, "ok": False, "status": "shell_denied", "raw": raw}
        ok = proc.returncode == 0 and "Exception" not in raw and "Error" not in raw
        return {
            "permission": permission,
            "ok": ok,
            "status": "revoked" if ok else "failed",
            "raw": raw,
        }

    def appops_set(self, pkg: str, op: str, mode: str = "allow") -> dict[str, Any]:
        proc = self.run(["shell", "appops", "set", *self._user_args(), pkg, op, mode], timeout=10.0)
        raw = f"{proc.stdout}\n{proc.stderr}".strip()
        ok = proc.returncode == 0 and "Exception" not in raw and "Error" not in raw
        return {"op": op, "mode": mode, "ok": ok, "raw": raw}

    def appops_get(self, pkg: str) -> dict[str, str]:
        proc = self.run(["shell", "appops", "get", *self._user_args(), pkg], timeout=10.0)
        if proc.returncode != 0:
            return {}
        ops: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            m = re.match(r"^\s*([A-Z0-9_]+):\s*([a-zA-Z_]+)", line)
            if m:
                ops[m.group(1)] = m.group(2).lower()
        return ops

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

    def ensure_forward(self, socket_name: str, *, force_refresh: bool = False) -> int:
        """Return the host TCP port forwarded to ``localabstract:<socket_name>``.

        Ports are memoized per ``(serial, socket_name)``; pass ``force_refresh=True`` after an adb
        server restart or a dropped forward to re-query ``adb forward --list``.
        """
        key = (self.serial, socket_name)
        if not force_refresh:
            with _FORWARD_CACHE_LOCK:
                cached = _FORWARD_CACHE.get(key)
            if cached is not None:
                return cached

        remote = f"localabstract:{socket_name}"
        for ser, local, rem in self.list_forwards():
            if ser == self.serial and rem == remote and local.startswith("tcp:"):
                port_str = local.removeprefix("tcp:")
                if port_str.isdigit():
                    port = int(port_str)
                    with _FORWARD_CACHE_LOCK:
                        _FORWARD_CACHE[key] = port
                    return port

        proc = self.run(["forward", "tcp:0", remote], timeout=8.0)
        if proc.returncode != 0:
            raise AdbError(
                "ERR_FORWARD_FAILED",
                f"adb forward failed for {remote}: {proc.stderr.strip() or proc.stdout.strip()}",
            )
        port_raw = proc.stdout.strip().splitlines()[-1].strip()
        if not port_raw.isdigit():
            raise AdbError("ERR_FORWARD_FAILED", f"Unexpected adb forward output: {proc.stdout!r}")
        port = int(port_raw)
        with _FORWARD_CACHE_LOCK:
            _FORWARD_CACHE[key] = port
        return port

    def invalidate_forward_cache(self, socket_name: str | None = None) -> None:
        """Drop cached forward ports for this device (all of them when ``socket_name`` is None)."""
        with _FORWARD_CACHE_LOCK:
            if socket_name is None:
                for key in [k for k in _FORWARD_CACHE if k[0] == self.serial]:
                    del _FORWARD_CACHE[key]
            else:
                _FORWARD_CACHE.pop((self.serial, socket_name), None)

    def remove_forward_for_socket(self, socket_name: str) -> int:
        self.invalidate_forward_cache(socket_name)
        remote = f"localabstract:{socket_name}"
        removed = 0
        for ser, local, rem in self.list_forwards():
            if ser == self.serial and rem == remote:
                proc = self.run(["forward", "--remove", local], timeout=8.0)
                if proc.returncode == 0:
                    removed += 1
        return removed

    def pull_package_manifest_axml(self, pkg: str) -> bytes | None:
        """Pull the base APK of ``pkg`` and return its binary ``AndroidManifest.xml`` (None on failure)."""
        temp_apk: Path | None = None
        try:
            proc = self.run(["shell", "pm", "path", *self._user_args(), pkg], timeout=8.0)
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
            pull = self.run(["pull", apk_path, str(temp_apk)], timeout=60.0)
            if pull.returncode != 0 or not temp_apk.is_file():
                return None
            with zipfile.ZipFile(temp_apk) as apk:
                return apk.read("AndroidManifest.xml")
        except Exception:
            return None
        finally:
            if temp_apk is not None:
                temp_apk.unlink(missing_ok=True)

    def wakeup_provider(self, pkg: str) -> dict[str, Any]:
        uri = f"content://{pkg}.catdroid.bootstrap"
        proc = self.run(
            ["shell", "content", "call", *self._user_args(), "--uri", uri, "--method", "wakeup"],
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
                *self._user_args(),
                "-W",
                "--activity-multiple-task",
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
        # Android 12+ emits both `topResumedActivity=` and plain `ResumedActivity`/`mResumedActivity`
        # lines. During a transition the latter can name the pausing activity or a secondary display's
        # activity, so only fall back to it when no `topResumedActivity=` line matched.
        fallback: str | None = None
        for line in proc.stdout.splitlines():
            m = re.search(r"ActivityRecord\{[^\s]+\s+u\d+\s+([^\s\}]+)", line)
            if not m:
                continue
            if "topResumedActivity=" in line:
                return m.group(1)
            if fallback is None:
                fallback = m.group(1)
        return fallback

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
