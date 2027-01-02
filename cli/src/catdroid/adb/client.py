"""Composed device-bound ADB facade delegating to specialized transport/inventory/lockscreen/installer services."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from catdroid.adb.installer import INTERACTIVE_INSTALLER_MARKERS, ApkInstaller
from catdroid.adb.inventory import DeviceInventory, DeviceRecord, list_devices, parse_pm_list_users_output
from catdroid.adb.lockscreen import LockscreenController, _is_pin_keypad_visible
from catdroid.adb.transport import _FORWARD_CACHE, AdbTransport, _resolve_adb, parse_adb_devices_output
from catdroid.core.errors import AdbError

__all__ = [
    "AdbClient",
    "AdbError",
    "DeviceRecord",
    "INTERACTIVE_INSTALLER_MARKERS",
    "_FORWARD_CACHE",
    "_is_pin_keypad_visible",
    "_resolve_adb",
    "list_devices",
    "parse_adb_devices_output",
    "parse_pm_list_users_output",
]


class AdbClient:
    """Device-bound ADB facade composing transport, inventory, lockscreen, and installer."""

    user_id: int | None = None

    def __init__(
        self,
        serial: str | None = None,
        adb_path: str | None = None,
        user_id: int | None = None,
    ) -> None:
        self._transport = AdbTransport(serial=serial, adb_path=adb_path, user_id=user_id)
        self._inventory = DeviceInventory(self._transport)
        self._lockscreen = LockscreenController(self._transport)
        self._installer = ApkInstaller(self._transport, self._inventory, self._lockscreen)

    def _ensure_services(self) -> None:
        """Lazily initialize composed services if constructed via ``object.__new__``."""
        if "_transport" in self.__dict__:
            return
        transport = AdbTransport.__new__(AdbTransport)
        transport.adb = self.__dict__.get("_raw_adb", "adb")
        transport.serial = self.__dict__.get("_raw_serial", "")
        transport.user_id = self.__dict__.get("_raw_user_id")
        self._transport = transport
        self._inventory = DeviceInventory(transport)
        self._lockscreen = LockscreenController(transport)
        self._installer = ApkInstaller(transport, self._inventory, self._lockscreen)

    @property
    def transport(self) -> AdbTransport:
        self._ensure_services()
        return self._transport

    @property
    def inventory(self) -> DeviceInventory:
        self._ensure_services()
        return self._inventory

    @property
    def lockscreen(self) -> LockscreenController:
        self._ensure_services()
        return self._lockscreen

    @property
    def installer(self) -> ApkInstaller:
        self._ensure_services()
        return self._installer

    @property
    def adb(self) -> str:
        if "_transport" in self.__dict__:
            return self._transport.adb
        return self.__dict__.get("_raw_adb", "adb")

    @adb.setter
    def adb(self, value: str) -> None:
        if "_transport" in self.__dict__:
            self._transport.adb = value
        else:
            self.__dict__["_raw_adb"] = value

    @property
    def serial(self) -> str:
        if "_transport" in self.__dict__:
            return self._transport.serial
        return self.__dict__.get("_raw_serial", "")

    @serial.setter
    def serial(self, value: str) -> None:
        if "_transport" in self.__dict__:
            self._transport.serial = value
        else:
            self.__dict__["_raw_serial"] = value

    @property  # type: ignore[override]
    def user_id(self) -> int | None:
        if "_transport" in self.__dict__:
            return self._transport.user_id
        return self.__dict__.get("_raw_user_id")

    @user_id.setter
    def user_id(self, value: int | None) -> None:
        if "_transport" in self.__dict__:
            self._transport.user_id = value
        else:
            self.__dict__["_raw_user_id"] = value

    # ------------------------------------------------------------------
    # Transport & forward cache delegation
    # ------------------------------------------------------------------

    def _user_args(self) -> list[str]:
        return self.transport._user_args()

    def run(self, args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        return self.transport.run(args, timeout=timeout)

    def shell(self, command: str, *, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        return self.transport.shell(command, timeout=timeout)

    def dump_ui_hierarchy(self) -> str:
        return self.transport.dump_ui_hierarchy()

    def tap(self, x: int, y: int) -> None:
        self.transport.tap(x, y)

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        self.transport.swipe(x1, y1, x2, y2, duration_ms)

    def keyevent(self, key: str | int) -> None:
        self.transport.keyevent(key)

    def input_text(self, text: str) -> None:
        self.transport.input_text(text)

    def list_forwards(self) -> list[tuple[str, str, str]]:
        return self.transport.list_forwards()

    def ensure_forward(self, socket_name: str, *, force_refresh: bool = False) -> int:
        return self.transport.ensure_forward(socket_name, force_refresh=force_refresh)

    def invalidate_forward_cache(self, socket_name: str | None = None) -> None:
        self.transport.invalidate_forward_cache(socket_name)

    def remove_forward_for_socket(self, socket_name: str) -> int:
        return self.transport.remove_forward_for_socket(socket_name)

    def wakeup_provider(
        self,
        pkg: str,
        *,
        timeout: float = 20.0,
        retries: int = 1,
    ) -> dict[str, Any]:
        return self.transport.wakeup_provider(pkg, timeout=timeout, retries=retries)

    def start_trampoline(
        self,
        pkg: str,
        launch_id: str,
        *,
        component: str | None = None,
        wait: bool = False,
    ) -> dict[str, Any]:
        return self.transport.start_trampoline(pkg, launch_id, component=component, wait=wait)

    def top_activity(self) -> str | None:
        return self.transport.top_activity()

    def pidof(self, pkg: str) -> int | None:
        return self.transport.pidof(pkg)

    def force_stop(self, pkg: str) -> bool:
        return self.transport.force_stop(pkg)

    def device_logcat_marker(self) -> tuple[str, set[str]]:
        return self.transport.device_logcat_marker()

    def logcat_since(self, marker_ts: str, previous_lines: set[str]) -> list[str]:
        return self.transport.logcat_since(marker_ts, previous_lines)

    # ------------------------------------------------------------------
    # Inventory delegation
    # ------------------------------------------------------------------

    def read_props(self) -> dict[str, str]:
        return self.inventory.read_props()

    def sdk_int(self) -> int:
        return self.inventory.sdk_int()

    def list_users(self) -> list[dict[str, Any]]:
        return self.inventory.list_users()

    def is_package_installed(self, pkg: str) -> bool:
        return self.inventory.is_package_installed(pkg)

    def detect_installed_probes(self) -> list[dict[str, Any]]:
        return self.inventory.detect_installed_probes()

    def inspect_installed_probe(self, pkg: str) -> dict[str, Any]:
        return self.inventory.inspect_installed_probe(pkg)

    def reconcile_probes(
        self,
        *,
        persist: bool = True,
        state_path: Path | None = None,
    ) -> list[dict[str, Any]]:
        return self.inventory.reconcile_probes(persist=persist, state_path=state_path)

    def list_device_permissions(
        self,
        *,
        normal_only: bool = False,
        dangerous_only: bool = False,
    ) -> list[dict[str, Any]]:
        return self.inventory.list_device_permissions(
            normal_only=normal_only,
            dangerous_only=dangerous_only,
        )

    def list_normal_permissions(self) -> list[str]:
        return self.inventory.list_normal_permissions()

    def list_dangerous_permissions(self) -> list[str]:
        return self.inventory.list_dangerous_permissions()

    def pull_package_manifest_axml(self, pkg: str) -> bytes | None:
        return self.inventory.pull_package_manifest_axml(pkg)

    def dumpsys_package(self, pkg: str) -> str:
        return self.inventory.dumpsys_package(pkg)

    def get_runtime_permissions(self, pkg: str) -> dict[str, dict[str, Any]]:
        return self.inventory.get_runtime_permissions(pkg)

    # ------------------------------------------------------------------
    # Lockscreen delegation
    # ------------------------------------------------------------------

    def _get_wakefulness(self) -> str:
        return self.lockscreen._get_wakefulness()

    def _is_keyguard_showing(self) -> bool:
        return self.lockscreen._is_keyguard_showing()

    def _is_device_locked_trust(self) -> bool | None:
        return self.lockscreen._is_device_locked_trust()

    def _detect_lockscreen_blocker(self, wakefulness: str, ui_xml: str = "") -> str | None:
        return self.lockscreen._detect_lockscreen_blocker(wakefulness, ui_xml)

    def _is_proximity_guide_visible(self) -> bool:
        return self.lockscreen._is_proximity_guide_visible()

    def _dismiss_anti_mistouch(self, *, ui_xml: str = "") -> dict[str, bool]:
        return self.lockscreen._dismiss_anti_mistouch(ui_xml=ui_xml)

    def get_lock_state(self) -> dict[str, Any]:
        return self.lockscreen.get_lock_state()

    def is_screen_locked(self) -> bool:
        return self.lockscreen.is_screen_locked()

    def _raise_unlock_failed(self, unlock_res: dict[str, Any], *, stage: str) -> None:
        self.lockscreen._raise_unlock_failed(unlock_res, stage=stage)

    def resolve_unlock_pin_file(self, explicit: str | Path | None = None) -> str | Path | None:
        return self.lockscreen.resolve_unlock_pin_file(explicit)

    def unlock_device(self, pin_file: str | Path) -> dict[str, Any]:
        return self.lockscreen.unlock_device(pin_file)

    def ensure_screen_awake(self) -> dict[str, Any]:
        return self.lockscreen.ensure_screen_awake()

    # ------------------------------------------------------------------
    # Installer / permissions delegation
    # ------------------------------------------------------------------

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
        return self.installer._run_install_command(
            args,
            dev_sdk=dev_sdk,
            use_bypass=use_bypass,
            install_timeout=install_timeout,
            auto_confirm=auto_confirm,
            unlock_pin_file=unlock_pin_file,
        )

    def _infer_apk_package_name(self, apk_path: Path) -> str | None:
        return self.installer._infer_apk_package_name(apk_path)

    def install_apk(
        self,
        apk: bytes | Path | str,
        *,
        package_name: str | None = None,
        target_sdk: int | None = None,
        bypass_low_target_sdk: bool | None = None,
        grant_permissions: bool = False,
        reinstall_on_conflict: bool = False,
        probe_only_conflict_uninstall: bool = False,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
        unlock_pin_file: str | Path | None = None,
    ) -> dict[str, Any]:
        return self.installer.install_apk(
            apk,
            package_name=package_name,
            target_sdk=target_sdk,
            bypass_low_target_sdk=bypass_low_target_sdk,
            grant_permissions=grant_permissions,
            reinstall_on_conflict=reinstall_on_conflict,
            probe_only_conflict_uninstall=probe_only_conflict_uninstall,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
            unlock_pin_file=unlock_pin_file,
        )

    def uninstall(self, pkg: str) -> dict[str, Any]:
        return self.installer.uninstall(pkg)

    def pm_grant(self, pkg: str, permission: str) -> dict[str, Any]:
        return self.installer.pm_grant(pkg, permission)

    def pm_revoke(self, pkg: str, permission: str) -> dict[str, Any]:
        return self.installer.pm_revoke(pkg, permission)

    def appops_set(self, pkg: str, op: str, mode: str = "allow") -> dict[str, Any]:
        return self.installer.appops_set(pkg, op, mode)

    def appops_get(self, pkg: str) -> dict[str, str]:
        return self.installer.appops_get(pkg)
