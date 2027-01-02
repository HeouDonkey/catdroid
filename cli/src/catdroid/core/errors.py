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


def _format_validation_error(err: Exception) -> str:
    """Format a Pydantic ``ValidationError`` into a single-line message without doc-URL noise."""
    errors_fn = getattr(err, "errors", None)
    if callable(errors_fn):
        parts: list[str] = []
        try:
            items = errors_fn()
        except Exception:
            items = ()
        for item in items:
            if not isinstance(item, dict):
                continue
            loc = ".".join(str(seg) for seg in (item.get("loc") or ()) if seg is not None)
            raw_msg = str(item.get("msg") or "").strip()
            for prefix in ("Value error, ", "Assertion failed, "):
                if raw_msg.startswith(prefix):
                    raw_msg = raw_msg[len(prefix) :].strip()
                    break
            clean_msg = " ".join(
                line.strip()
                for line in raw_msg.splitlines()
                if line.strip() and "errors.pydantic.dev" not in line
            )
            if not clean_msg:
                continue
            parts.append(f"{loc}: {clean_msg}" if loc else clean_msg)
        if parts:
            return "; ".join(parts)
    lines = [
        line.strip()
        for line in str(err).splitlines()
        if line.strip() and "errors.pydantic.dev" not in line
    ]
    return " ".join(lines) or type(err).__name__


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
        elif type(err).__name__ == "ValidationError" and callable(getattr(err, "errors", None)):
            err_dict = {
                "code": "ERR_INVALID_ARGS",
                "message": _format_validation_error(err),
                "type": type(err).__name__,
            }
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
