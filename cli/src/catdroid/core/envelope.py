"""Canonical JSON result envelope builders shared across SDK, CLI, and MCP."""

from __future__ import annotations

from typing import Any


def ok_result(
    data: Any = None,
    *,
    outcome: str = "allowed",
    duration_ms: int = 0,
    **extra: Any,
) -> dict[str, Any]:
    """Build a canonical success envelope."""
    payload: dict[str, Any] = {
        "ok": True,
        "outcome": outcome,
        "duration_ms": duration_ms,
        "data": data,
        "error": None,
    }
    payload.update(extra)
    return payload


def error_result(
    code: str,
    message: str,
    *,
    details: dict[str, Any] | None = None,
    outcome: str | None = None,
    duration_ms: int = 0,
    data: Any = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build a canonical structured error envelope."""
    resolved_outcome = outcome or (
        "environment_blocked" if code == "ERR_ENVIRONMENT_BLOCKED" else "error"
    )
    err_dict: dict[str, Any] = {"code": code, "message": message}
    if details:
        err_dict["details"] = dict(details)
    payload: dict[str, Any] = {
        "ok": False,
        "outcome": resolved_outcome,
        "duration_ms": duration_ms,
        "data": data,
        "error": err_dict,
    }
    payload.update(extra)
    return payload
