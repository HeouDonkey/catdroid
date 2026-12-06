"""Declarative demo scenario loading, template variables, and registry-driven offline validation."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from catdroid.demo.ops import (
    DEMO_OPS,
    SELECTOR_KEYS,
    SELECTOR_MATCH_KEYS,
)
from catdroid.demo.ops.base import (  # noqa: F401 - re-exported helpers
    selector_keys_present as _selector_keys_present,
    validate_selector_inline as _validate_selector_inline,
    validate_selector_list as _validate_selector_list,
    validate_selector_object as _validate_selector_object,
)


def get_allowed_ops() -> tuple[str, ...]:
    """Return the currently registered demo step operation names (including dynamic plugins)."""
    return DEMO_OPS.names()


ALLOWED_OPS = get_allowed_ops()

_TOKEN_RE = re.compile(r"\{\{([A-Za-z0-9_.-]+)\}\}")


def _render_string(value: str, variables: dict[str, str]) -> str:
    def repl(m: re.Match[str]) -> str:
        key = m.group(1)
        return variables[key] if key in variables else m.group(0)

    return _TOKEN_RE.sub(repl, value)


def substitute_placeholders(obj: Any, variables: dict[str, str]) -> Any:
    """Deep-copy ``obj``, replacing ``{{key}}`` in every string value."""
    if isinstance(obj, str):
        return _render_string(obj, variables)
    if isinstance(obj, list):
        return [substitute_placeholders(item, variables) for item in obj]
    if isinstance(obj, dict):
        return {key: substitute_placeholders(value, variables) for key, value in obj.items()}
    return obj


def find_unresolved(obj: Any) -> set[str]:
    """Return the set of ``{{...}}`` keys still present after substitution."""
    found: set[str] = set()
    if isinstance(obj, str):
        for m in _TOKEN_RE.finditer(obj):
            found.add(m.group(1))
    elif isinstance(obj, list):
        for item in obj:
            found |= find_unresolved(item)
    elif isinstance(obj, dict):
        for value in obj.values():
            found |= find_unresolved(value)
    return found


def apply_scenario_variables(
    scenario: dict[str, Any],
    var_overrides: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, str], list[str]]:
    """Merge ``defaults`` + ``--var KEY=VALUE`` overrides and substitute ``{{key}}`` placeholders."""
    variables: dict[str, str] = {}
    defaults = scenario.get("defaults")
    if isinstance(defaults, dict):
        variables.update({str(k): str(v) for k, v in defaults.items()})
    for kv in var_overrides or []:
        if "=" in kv:
            key, _, value = kv.partition("=")
            variables[str(key)] = str(value)
    resolved = substitute_placeholders(scenario, variables)
    unresolved = sorted(find_unresolved(resolved))
    return resolved, variables, unresolved


def _validate_step(step: Any, index: int) -> list[str]:
    errs: list[str] = []
    tag = f"steps[{index}]"
    if not isinstance(step, dict):
        return [f"{tag}: step must be an object"]
    op = step.get("op")
    op_handler = DEMO_OPS.get(op) if isinstance(op, str) else None
    if op_handler is None:
        return [f"{tag}: invalid or missing op (got {op!r})"]

    if "dwell_s" in step and not isinstance(step.get("dwell_s"), (int, float)):
        errs.append(f"{tag}: dwell_s must be a number")
    cap = step.get("capture")
    if cap is not None and not isinstance(cap, (bool, str)):
        errs.append(f"{tag}: capture must be a boolean or a string name")

    errs.extend(op_handler.validate(step, tag))
    return errs


def validate_scenario(scenario: Any) -> list[str]:
    """Validate a scenario's top-level options and every step op; returns error strings ([] = valid)."""
    if not isinstance(scenario, dict):
        return ["scenario must be a JSON object"]
    errs: list[str] = []
    steps = scenario.get("steps")
    if not isinstance(steps, list) or not steps:
        return ["steps must be a non-empty array"]
    if "defaults" in scenario and not isinstance(scenario.get("defaults"), dict):
        errs.append("defaults must be an object")
    if "show_touches" in scenario and not isinstance(scenario.get("show_touches"), bool):
        errs.append("show_touches must be a boolean")
    if "strict" in scenario and not isinstance(scenario.get("strict"), bool):
        errs.append("strict must be a boolean")
    vs = scenario.get("video_size")
    if vs is not None:
        if (
            not isinstance(vs, dict)
            or not isinstance(vs.get("width"), int)
            or not isinstance(vs.get("height"), int)
        ):
            errs.append("video_size must be an object with integer width and height")
    if "bit_rate" in scenario and not isinstance(scenario.get("bit_rate"), int):
        errs.append("bit_rate must be an integer")
    if "time_limit_s" in scenario and not isinstance(scenario.get("time_limit_s"), int):
        errs.append("time_limit_s must be an integer")
    for i, step in enumerate(steps):
        errs.extend(_validate_step(step, i))
    return errs


def get_demo_schema() -> dict[str, Any]:
    """Return a machine-readable schema built dynamically from registered :data:`DEMO_OPS`."""
    return {
        "schema_version": 1,
        "template_syntax": {
            "placeholder": "{{variable_name}}",
            "resolution_order": ["scenario.defaults", "--var KEY=VALUE / variables overrides"],
            "offline_validation": "Unresolved {{...}} tokens fail validate_demo_scenario and run_demo_scenario.",
        },
        "top_level": {
            "name": {"type": "string", "required": False, "description": "Human-readable scenario label"},
            "defaults": {
                "type": "object",
                "required": False,
                "description": "Default {{var}} values merged with --var overrides",
            },
            "show_touches": {
                "type": "boolean",
                "required": False,
                "default": True,
                "description": "Enable Android pointer/touch indicator during recording and restore afterward",
            },
            "strict": {
                "type": "boolean",
                "required": False,
                "default": False,
                "description": "Disallow launcher fallback, missing permission entries, and black screenshots",
            },
            "video_size": {
                "type": "object",
                "required": False,
                "description": "Optional screenrecord dimensions {\"width\": int, \"height\": int}",
            },
            "bit_rate": {"type": "integer", "required": False, "default": 4000000, "description": "Video bit rate"},
            "time_limit_s": {
                "type": "integer",
                "required": False,
                "default": 120,
                "description": "Maximum screenrecord duration in seconds",
            },
            "steps": {"type": "array", "required": True, "description": "Non-empty ordered list of step objects"},
        },
        "selectors": {
            "shorthand": "A string selector such as 'Open' expands to {'text': 'Open'}.",
            "keys": list(SELECTOR_KEYS),
            "fields": {
                "text": "Exact node text",
                "text_contains": "Substring match on node text",
                "desc": "Exact content-desc match",
                "desc_contains": "Substring match on content-desc",
                "resource_id": "Exact resource-id or ':id/<suffix>' suffix",
                "class_name": "Exact UI widget class name",
                "package": "Exact node package name",
                "index": "Zero-based integer index among matches (default 0)",
            },
        },
        "ops": {name: op.schema_entry() for name, op in DEMO_OPS.items()},
    }


def default_demo_template() -> dict[str, Any]:
    """Return a clean starter scenario skeleton ready for ``catdroid demo init``."""
    return {
        "name": "CatDroid PoC Demo",
        "defaults": {
            "poc_package": "com.example.poc",
            "expected_text": "Success",
        },
        "show_touches": True,
        "strict": False,
        "steps": [
            {
                "op": "show_app_permissions",
                "package": "{{poc_package}}",
                "allowed_permissions": ["android.permission.INTERNET"],
                "allow_os_auto_added": True,
                "capture": "01_permissions",
            },
            {
                "op": "launch_from_app_info",
                "package": "{{poc_package}}",
                "back_from_permissions": True,
                "dwell_s": 0.8,
            },
            {
                "op": "wait_text",
                "text_contains": "{{expected_text}}",
                "timeout_s": 8.0,
                "dwell_s": 0.5,
            },
            {
                "op": "capture_evidence",
                "name": "02_impact",
            },
        ],
    }


def load_scenario_file(path: str | Path) -> dict[str, Any]:
    """Load and JSON-decode a scenario file, raising a clean ``ValueError`` on failure."""
    p = Path(path)
    try:
        raw = p.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ValueError(f"scenario not found: {p}") from exc
    except OSError as exc:
        raise ValueError(f"could not read scenario {p}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in scenario {p}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("scenario must be a JSON object")
    return data
