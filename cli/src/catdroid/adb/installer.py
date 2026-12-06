"""APK installation (with interactive UI auto-confirm), uninstallation, pm grants, and AppOps."""

from __future__ import annotations

import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from catdroid.adb.inventory import DeviceInventory
from catdroid.adb.lockscreen import _LOCKSCREEN_UNLOCK_HINT, LockscreenController
from catdroid.adb.transport import AdbTransport
from catdroid.adb.ui_confirm import (
    INSTALLER_ACTIVITY_MARKERS,
    is_lockscreen_auth_reason,
    try_auto_confirm_once,
)
from catdroid.core.errors import AdbError
from catdroid.toolchain import find_tool

INTERACTIVE_INSTALLER_MARKERS = INSTALLER_ACTIVITY_MARKERS

_INSTALL_CONFLICT_MARKERS = (
    "INSTALL_FAILED_UPDATE_INCOMPATIBLE",
    "INSTALL_FAILED_VERSION_DOWNGRADE",
    "INSTALL_FAILED_SHARED_USER_INCOMPATIBLE",
)


class ApkInstaller:
    """Install/uninstall APKs and manage runtime permissions and AppOps modes."""

    def __init__(
        self,
        transport: AdbTransport,
        inventory: DeviceInventory,
        lockscreen: LockscreenController,
    ) -> None:
        self.transport = transport
        self.inventory = inventory
        self.lockscreen = lockscreen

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
                proc = self.transport.run(args, timeout=install_timeout)
                return proc.returncode, proc.stdout or "", proc.stderr or "", tapped_steps
            except AdbError as exc:
                if exc.code == "ERR_ADB_TIMEOUT":
                    top = self.transport.top_activity()
                    if top and any(marker in top for marker in INTERACTIVE_INSTALLER_MARKERS):
                        raise AdbError(
                            "ERR_INSTALL_BLOCKED_BY_UI",
                            f"Installation blocked by on-device interactive confirmation UI ({top}). "
                            "Approve the prompt on the device or disable ADB install verification in device/Play Protect settings.",
                            {
                                "blocking_activity": top,
                                "screen_locked": self.lockscreen.is_screen_locked(),
                                "device_sdk": dev_sdk,
                                "bypass_low_target_sdk": use_bypass,
                                "install_timeout": install_timeout,
                                "auto_confirmed_steps": tapped_steps,
                            },
                        ) from exc
                raise

        cmd = [self.transport.adb, "-s", self.transport.serial, *args]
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
                    top = self.transport.top_activity()
                    locked = self.lockscreen.is_screen_locked()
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
                            self.lockscreen.ensure_screen_awake()
                            woke_once = True
                        try:
                            res = try_auto_confirm_once(self.transport, kind="install", last_tap=last_tap)
                        except AdbError:
                            res = {"status": "error"}
                        if res.get("status") == "auth_required":
                            locked = self.lockscreen.is_screen_locked()
                            lockscreen = locked or is_lockscreen_auth_reason(res.get("reason"))
                            if lockscreen and unlock_pin_file is not None and not unlock_attempted:
                                unlock_attempted = True
                                in_flight_unlock = self.lockscreen.unlock_device(unlock_pin_file)
                                if not in_flight_unlock.get("unlocked") or in_flight_unlock.get("still_locked"):
                                    proc.kill()
                                    try:
                                        proc.communicate(timeout=2.0)
                                    except subprocess.SubprocessError:
                                        pass
                                    self.lockscreen._raise_unlock_failed(
                                        in_flight_unlock, stage="in_flight_install"
                                    )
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
        dev_sdk = self.inventory.sdk_int()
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
            args = ["install", *self.transport._user_args(), "-r"]
            if grant_permissions:
                args.append("-g")
            if bypass:
                args.append("--bypass-low-target-sdk-block")
            args.append(str(apk_path))
            return args

        unlock_res: dict[str, Any] | None = None
        if unlock_pin_file is not None:
            unlock_res = self.lockscreen.unlock_device(unlock_pin_file)
            if not unlock_res.get("unlocked") or unlock_res.get("still_locked"):
                self.lockscreen._raise_unlock_failed(unlock_res, stage="pre_install")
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
                        locked_now = self.lockscreen.is_screen_locked()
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
            res_out: dict[str, Any] = {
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
                res_out["unlock"] = unlock_res
            return res_out
        finally:
            if temp_apk is not None:
                temp_apk.unlink(missing_ok=True)

    def uninstall(self, pkg: str) -> dict[str, Any]:
        proc = self.transport.run(["uninstall", *self.transport._user_args(), pkg], timeout=25.0)
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        if proc.returncode != 0 and "DELETE_FAILED_INTERNAL_ERROR" not in combined and "Unknown package" not in combined:
            raise AdbError("ERR_UNINSTALL_FAILED", f"adb uninstall failed: {combined}")
        return {"package_name": pkg, "uninstalled": "Success" in combined, "adb_output": combined}

    def pm_grant(self, pkg: str, permission: str) -> dict[str, Any]:
        proc = self.transport.run(["shell", "pm", "grant", *self.transport._user_args(), pkg, permission], timeout=10.0)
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
        proc = self.transport.run(["shell", "pm", "revoke", *self.transport._user_args(), pkg, permission], timeout=10.0)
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
        proc = self.transport.run(["shell", "appops", "set", *self.transport._user_args(), pkg, op, mode], timeout=10.0)
        raw = f"{proc.stdout}\n{proc.stderr}".strip()
        ok = proc.returncode == 0 and "Exception" not in raw and "Error" not in raw
        return {"op": op, "mode": mode, "ok": ok, "raw": raw}

    def appops_get(self, pkg: str) -> dict[str, str]:
        proc = self.transport.run(["shell", "appops", "get", *self.transport._user_args(), pkg], timeout=10.0)
        if proc.returncode != 0:
            return {}
        ops: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            m = re.match(r"^\s*([A-Z0-9_]+):\s*([a-zA-Z_]+)", line)
            if m:
                ops[m.group(1)] = m.group(2).lower()
        return ops
