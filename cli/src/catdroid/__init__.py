"""CatDroid — AI-Agent-native zero-permission dynamic Android security probe."""

from __future__ import annotations

__version__ = "0.1.0"

from catdroid.adb import AdbError
from catdroid.dex import DexCompileError
from catdroid.protocol import ProtocolError
from catdroid.sdk import CatDroidSession
from catdroid.spawn import ManifestSpec

__all__ = [
    "AdbError",
    "CatDroidSession",
    "DexCompileError",
    "ManifestSpec",
    "ProtocolError",
    "__version__",
]