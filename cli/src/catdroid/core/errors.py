"""Shared error hierarchy and MCP/CLI error envelope formatting."""

from __future__ import annotations

from typing import Any


class CatDroidError(RuntimeError):
    """Base structured error with machine-readable code, message, and optional details."""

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


class AdbError(CatDroidError):
    """Host-side ADB transport, installation, lockscreen, or UI error."""


class ProtocolError(CatDroidError):
    """Agent NDJSON socket protocol or handshake error."""


def format_tool_error(err: Exception) -> dict[str, Any]:
    """Convert any exception into CatDroid's canonical failure envelope."""
    if isinstance(err, (CatDroidError, AdbError, ProtocolError)):
        err_dict = err.to_dict()
    else:
        # Preserve structured details from errors that expose ``to_dict`` (e.g. dex compile).
        to_dict = getattr(err, "to_dict", None)
        if callable(to_dict):
            err_dict = dict(to_dict())
        else:
            err_dict = {"code": "ERR_INTERNAL", "message": str(err)}
        err_dict.setdefault("type", type(err).__name__)
    outcome = (
        "environment_blocked"
        if err_dict.get("code") == "ERR_ENVIRONMENT_BLOCKED"
        else "error"
    )
    return {
        "id": None,
        "type": "result",
        "ok": False,
        "outcome": outcome,
        "epoch": None,
        "pid": None,
        "duration_ms": 0,
        "data": None,
        "error": err_dict,
    }
