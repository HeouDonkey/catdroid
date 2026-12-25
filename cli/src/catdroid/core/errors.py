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


class UnknownAliasError(CatDroidError, KeyError):
    """Raised when an explicit probe alias is not registered for a device/user scope.

    Subclasses both :class:`CatDroidError` and :class:`KeyError` so legacy ``except KeyError:``
    callers stay compatible while structured callers receive ``ERR_UNKNOWN_ALIAS`` and an
    unquoted message with available aliases.
    """

    def __init__(
        self,
        alias: str,
        serial: str,
        *,
        available_aliases: list[str] | None = None,
        user_id: int | None = None,
    ) -> None:
        avail = sorted(str(a) for a in (available_aliases or []) if a)
        hint = (
            f" Available aliases: {', '.join(avail)}."
            if avail
            else " No probes are currently registered on this device."
        )
        message = f"No spawned probe registered with alias {alias!r} on device {serial}.{hint}"
        details: dict[str, Any] = {
            "alias": alias,
            "serial": serial,
            "available_aliases": avail,
        }
        if user_id is not None:
            details["user_id"] = user_id
        CatDroidError.__init__(self, "ERR_UNKNOWN_ALIAS", message, details)

    def __str__(self) -> str:
        return self.message


def format_tool_error(err: Exception) -> dict[str, Any]:
    """Convert any exception into CatDroid's canonical failure envelope."""
    if isinstance(err, (CatDroidError, AdbError, ProtocolError)):
        err_dict = err.to_dict()
    else:
        # Preserve structured details from errors that expose ``to_dict`` (e.g. dex compile).
        to_dict = getattr(err, "to_dict", None)
        if callable(to_dict):
            err_dict = dict(to_dict())
            err_dict.setdefault("type", type(err).__name__)
        elif isinstance(err, ValueError):
            err_dict = {
                "code": "ERR_INVALID_ARGS",
                "message": str(err),
                "type": type(err).__name__,
            }
        elif isinstance(err, KeyError):
            raw_msg = str(err.args[0]) if err.args else str(err)
            err_dict = {
                "code": "ERR_NOT_FOUND",
                "message": raw_msg,
                "type": type(err).__name__,
            }
        else:
            err_dict = {
                "code": "ERR_INTERNAL",
                "message": str(err),
                "type": type(err).__name__,
            }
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
