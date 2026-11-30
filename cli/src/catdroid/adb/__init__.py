"""Host-side ADB transport, observation context, and attack-surface parser."""

from catdroid.adb.client import AdbClient, AdbError, DeviceRecord, list_devices, parse_adb_devices_output
from catdroid.adb.observer import ObservationSession
from catdroid.adb.surface import merge_sandbox_visibility, parse_dumpsys_package

__all__ = [
    "AdbClient",
    "AdbError",
    "DeviceRecord",
    "ObservationSession",
    "list_devices",
    "merge_sandbox_visibility",
    "parse_adb_devices_output",
    "parse_dumpsys_package",
]
