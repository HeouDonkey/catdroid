"""MCP declarative demo automation tool: schema inspection, offline validation, and execution."""

from __future__ import annotations

from typing import Any, Literal

from catdroid.mcp._core import _guard, mcp_server


DemoVarValue = str | int | float | bool


def _normalize_demo_variables(
    variables: list[str] | dict[str, DemoVarValue] | None,
) -> list[str]:
    """Accept either ``['KEY=VALUE']`` CLI overrides or a ``{'KEY': VALUE}`` JSON mapping."""
    if variables is None:
        return []
    if isinstance(variables, dict):
        out: list[str] = []
        for raw_key, raw_val in variables.items():
            key = str(raw_key).strip()
            if not key or "=" in key:
                raise ValueError(f"Invalid demo variable name: {raw_key!r}")
            if isinstance(raw_val, (dict, list)) or raw_val is None:
                raise ValueError(
                    f"Demo variable {key!r} value must be a scalar (str/int/float/bool), "
                    f"not {type(raw_val).__name__}"
                )
            out.append(f"{key}={raw_val}")
        return out
    if isinstance(variables, list):
        return list(variables)
    raise ValueError("variables must be a list of 'KEY=VALUE' strings or a {KEY: VALUE} object")


@mcp_server.tool(
    name="catdroid_demo",
    description=(
        "Declarative ADB PoC demo automation and screen recording. "
        "action='schema' returns the machine-readable JSON scenario schema offline; "
        "action='validate' validates a scenario JSON/file offline with variable substitution; "
        "action='run' executes a declarative scenario on the device with optional MP4 recording "
        "(scenario path/object, variables as ['K=V'] or {'K':val}, out_dir, video_path, dry_run, "
        "no_record, max_size_mb, unlock_pin_file, strict)."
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
    variables: list[str] | dict[str, DemoVarValue] | None = None,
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

    var_overrides = _normalize_demo_variables(variables)

    if op == "validate":
        if scenario is None:
            raise ValueError("demo validate requires scenario")
        return _srv_mod.CatDroidSession.demo_validate(scenario, var_overrides=var_overrides)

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
            var_overrides=var_overrides,
            dry_run=dry_run,
            no_record=no_record,
            max_size_mb=max_size_mb,
            unlock_pin_file=unlock_pin_file,
            strict=strict,
        )

    raise ValueError(f"unknown catdroid_demo action: {action!r}")
