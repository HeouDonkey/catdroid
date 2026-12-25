"""CatDroid — AI-Agent-native zero-permission dynamic Android security probe."""

from __future__ import annotations

__version__ = "0.1.0"

from catdroid.adb import AdbError, list_devices
from catdroid.core.errors import CatDroidError, UnknownAliasError
from catdroid.dex import DexCompileError
from catdroid.protocol import ProtocolError
from catdroid.sdk import CatDroidSession, PermissionLeaseContext
from catdroid.spawn import ManifestSpec

__all__ = [
    "AdbError",
    "CatDroidError",
    "CatDroidSession",
    "DexCompileError",
    "ManifestSpec",
    "PermissionLeaseContext",
    "ProtocolError",
    "UnknownAliasError",
    "__version__",
    "list_devices",
]
