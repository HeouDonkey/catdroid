"""Host-side ADB transport, inventory, lockscreen, installer, observer, and attack-surface parser."""

from catdroid.adb import install_guard
from catdroid.adb.client import AdbClient, AdbError, DeviceRecord, list_devices, parse_adb_devices_output
from catdroid.adb.installer import ApkInstaller
from catdroid.adb.inventory import (
    DeviceInventory,
    is_dangerous_protection_level,
    is_normal_protection_level,
    parse_dumpsys_permissions,
    parse_dumpsys_runtime_permissions,
    parse_pm_list_permissions,
)
from catdroid.adb.lockscreen import LockscreenController
from catdroid.adb.observer import ObservationSession
from catdroid.adb.surface import merge_manifest_surface, merge_sandbox_visibility, parse_dumpsys_package
from catdroid.adb.transport import AdbTransport
from catdroid.adb.ui_driver import UiDriver
from catdroid.adb.ui_actions import (
    find_ui_nodes,
    parse_ui_nodes,
    ui_dump,
    ui_key,
    ui_swipe,
    ui_tap,
    ui_text,
    ui_wait,
)
from catdroid.adb.ui_confirm import (
    INSTALLER_ACTIVITY_MARKERS,
    PERMISSION_DIALOG_MARKERS,
    auto_confirm_ui,
    detect_auth_blocker,
    find_confirm_target,
    is_lockscreen_auth_reason,
    parse_bounds,
    try_auto_confirm_once,
)

__all__ = [
    "AdbClient",
    "AdbError",
    "AdbTransport",
    "ApkInstaller",
    "DeviceInventory",
    "DeviceRecord",
    "INSTALLER_ACTIVITY_MARKERS",
    "LockscreenController",
    "ObservationSession",
    "PERMISSION_DIALOG_MARKERS",
    "UiDriver",
    "auto_confirm_ui",
    "detect_auth_blocker",
    "find_confirm_target",
    "find_ui_nodes",
    "install_guard",
    "is_dangerous_protection_level",
    "is_lockscreen_auth_reason",
    "is_normal_protection_level",
    "list_devices",
    "merge_manifest_surface",
    "merge_sandbox_visibility",
    "parse_adb_devices_output",
    "parse_bounds",
    "parse_dumpsys_package",
    "parse_dumpsys_permissions",
    "parse_dumpsys_runtime_permissions",
    "parse_pm_list_permissions",
    "parse_ui_nodes",
    "try_auto_confirm_once",
    "ui_dump",
    "ui_key",
    "ui_swipe",
    "ui_tap",
    "ui_text",
    "ui_wait",
]
