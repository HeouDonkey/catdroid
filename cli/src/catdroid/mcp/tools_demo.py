"""MCP declarative demo automation tool: schema inspection, offline validation, and execution."""

from __future__ import annotations

from typing import Any, Literal

from catdroid.mcp._core import _guard, mcp_server


@mcp_server.tool(
    name="catdroid_demo",
    description=(
        "Declarative ADB PoC demo automation and screen recording. "
        "action='schema' returns the machine-readable JSON scenario schema offline; "
        "action='validate' validates a scenario JSON/file offline with variable substitution; "
        "action='run' executes a declarative scenario on the device with optional MP4 recording "
        "(scenario path/object, variables, out_dir, video_path, dry_run, no_record, max_size_mb, "
        "unlock_pin_file, strict)."
    ),
)
@_guard
def catdroid_demo(
    action: Literal["schema", "validate", "run"],
    scenario: str | dict[str, Any] | None = None,
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    user_id: int | None = None,
    out_dir: str = "",
    video_path: str | None = None,
    variables: list[str] | None = None,
    dry_run: bool = False,
    no_record: bool = False,
    max_size_mb: int = 18,
    unlock_pin_file: str | None = None,
    strict: bool = False,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (action or "").strip().lower()
    if op == "schema":
        return _srv_mod.CatDroidSession.demo_schema()

    if op == "validate":
        if scenario is None:
            raise ValueError("demo validate requires scenario")
        return _srv_mod.CatDroidSession.demo_validate(scenario, var_overrides=list(variables or []))

    if op == "run":
        if scenario is None:
            raise ValueError("demo run requires scenario")
        kwargs: dict[str, Any] = {"timeout_s": timeout_s}
        if user_id is not None:
            kwargs["user_id"] = user_id
        session = _srv_mod._session(serial, alias, pkg, **kwargs)
        return session.demo_run(
            scenario,
            output_dir=out_dir or None,
            video_path=video_path,
            var_overrides=list(variables or []),
            dry_run=dry_run,
            no_record=no_record,
            max_size_mb=max_size_mb,
            unlock_pin_file=unlock_pin_file,
            strict=strict,
        )

    raise ValueError(f"unknown catdroid_demo action: {action!r}")
