"""Core foundation: stdlib-only errors, result envelopes, and plugin registries."""

from catdroid.core.envelope import error_result, ok_result
from catdroid.core.errors import AdbError, CatDroidError, ProtocolError, format_tool_error
from catdroid.core.registry import NamedRegistry

__all__ = [
    "AdbError",
    "CatDroidError",
    "NamedRegistry",
    "ProtocolError",
    "error_result",
    "format_tool_error",
    "ok_result",
]
