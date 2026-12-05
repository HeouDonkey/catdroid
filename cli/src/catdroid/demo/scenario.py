"""Declarative demo scenario loading, template variables, and offline validation."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ALLOWED_OPS = (
    "show_app_info",
    "show_app_permissions",
    "launch_from_app_info",
    "launch_from_home",
    "launch_activity",
    "tap",
    "input",
    "wait_text",
    "assert_visible",
    "swipe",
    "key",
    "sleep",
    "capture_evidence",
)
SELECTOR_KEYS = (
    "text",
    "text_contains",
    "desc",
    "desc_contains",
    "resource_id",
    "class_name",
    "package",
    "index",
)
SELECTOR_MATCH_KEYS = tuple(k for k in SELECTOR_KEYS if k != "index")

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
    """Merge ``defaults`` + ``--var KEY=VALUE`` overrides and substitute ``{{key}}`` placeholders.

    Returns ``(resolved_scenario, variables, unresolved_keys)``.
    """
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


# ---------------------------------------------------------------------------
# Scenario validation
# ---------------------------------------------------------------------------


def _selector_keys_present(d: dict[str, Any]) -> bool:
    return any(k in d and d[k] not in (None, "", []) for k in SELECTOR_MATCH_KEYS)


def _validate_selector_inline(d: dict[str, Any], tag: str) -> list[str]:
    errs: list[str] = []
    if not _selector_keys_present(d):
        errs.append(
            f"{tag}: requires at least one selector field (text, text_contains, desc, "
            "desc_contains, resource_id, class_name, package)"
        )
    if "index" in d and not isinstance(d.get("index"), int):
        errs.append(f"{tag}: index must be an integer")
    return errs


def _validate_selector_object(d: Any, tag: str) -> list[str]:
    if not isinstance(d, dict):
        return [f"{tag}: selector must be an object"]
    errs: list[str] = []
    unknown = [k for k in d if k not in SELECTOR_KEYS]
    if unknown:
        errs.append(f"{tag}: unknown selector field(s): {', '.join(sorted(unknown))}")
    errs.extend(_validate_selector_inline(d, tag))
    return errs


def _validate_selector_list(sel_list: Any, tag: str) -> list[str]:
    if not isinstance(sel_list, list) or not sel_list:
        return [f"{tag}: selectors must be a non-empty array"]
    errs: list[str] = []
    for j, s in enumerate(sel_list):
        if isinstance(s, str):
            if not s:
                errs.append(f"{tag}[{j}]: empty selector string")
        elif isinstance(s, dict):
            errs.extend(_validate_selector_object(s, f"{tag}[{j}]"))
        else:
            errs.append(f"{tag}[{j}]: selector must be a string or object")
    return errs


def _validate_step(step: Any, index: int) -> list[str]:
    errs: list[str] = []
    tag = f"steps[{index}]"
    if not isinstance(step, dict):
        return [f"{tag}: step must be an object"]
    op = step.get("op")
    if not isinstance(op, str) or op not in ALLOWED_OPS:
        return [f"{tag}: invalid or missing op (got {op!r})"]

    if "dwell_s" in step and not isinstance(step.get("dwell_s"), (int, float)):
        errs.append(f"{tag}: dwell_s must be a number")
    cap = step.get("capture")
    if cap is not None and not isinstance(cap, (bool, str)):
        errs.append(f"{tag}: capture must be a boolean or a string name")

    if op in (
        "show_app_info",
        "show_app_permissions",
        "launch_from_app_info",
        "launch_from_home",
        "launch_activity",
    ):
        if not isinstance(step.get("package"), str) or not step["package"]:
            errs.append(f"{tag}: package (string) is required")

    if op == "show_app_permissions":
        if "selectors" in step:
            errs.extend(_validate_selector_list(step.get("selectors"), f"{tag}.selectors"))
        if "allowed_permissions" in step:
            ap = step.get("allowed_permissions")
            if not isinstance(ap, list) or not all(isinstance(x, str) and x for x in ap):
                errs.append(f"{tag}: allowed_permissions must be an array of non-empty strings")
        for key in ("check_black_screen", "allow_missing_permissions_entry", "allow_os_auto_added"):
            if key in step and not isinstance(step.get(key), bool):
                errs.append(f"{tag}: {key} must be a boolean")

    if op == "launch_from_app_info":
        if "open_selectors" in step:
            errs.extend(_validate_selector_list(step.get("open_selectors"), f"{tag}.open_selectors"))
        for key in ("back_from_permissions", "fallback_launcher", "force_stop_first"):
            if key in step and not isinstance(step.get(key), bool):
                errs.append(f"{tag}: {key} must be a boolean")

    if op == "launch_from_home":
        al = step.get("app_label")
        if isinstance(al, list):
            if not al or not all(isinstance(x, str) and x for x in al):
                errs.append(f"{tag}: app_label must be a string or non-empty list of strings")
        elif not isinstance(al, str) or not al:
            errs.append(f"{tag}: app_label (string or list) is required")

    if op == "launch_activity":
        if "extras" in step and not isinstance(step.get("extras"), dict):
            errs.append(f"{tag}: extras must be an object")

    if op == "tap":
        errs.extend(_validate_selector_inline(step, tag))
        for key in ("scroll", "optional"):
            if key in step and not isinstance(step.get(key), bool):
                errs.append(f"{tag}: {key} must be a boolean")

    if op == "input":
        if not isinstance(step.get("text"), str):
            errs.append(f"{tag}: text (string) is required")
        if "selector" in step:
            errs.extend(_validate_selector_object(step.get("selector"), f"{tag}.selector"))
        for key in ("clear", "hide_keyboard"):
            if key in step and not isinstance(step.get(key), bool):
                errs.append(f"{tag}: {key} must be a boolean")

    if op in ("wait_text", "assert_visible"):
        has_activity = isinstance(step.get("activity"), str) and bool(step["activity"])
        if _selector_keys_present(step):
            errs.extend(_validate_selector_inline(step, tag))
        elif not has_activity:
            errs.append(f"{tag}: requires at least one selector field or an activity substring")

    if op == "swipe":
        if step.get("direction") not in ("up", "down", "left", "right"):
            errs.append(f"{tag}: direction must be up/down/left/right")

    if op == "key":
        if not isinstance(step.get("key"), (str, int)):
            errs.append(f"{tag}: key (string or integer) is required")

    if op == "sleep":
        if not isinstance(step.get("seconds"), (int, float)):
            errs.append(f"{tag}: seconds (number) is required")

    if op == "capture_evidence":
        if not isinstance(step.get("name"), str) or not step["name"]:
            errs.append(f"{tag}: name (string) is required")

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
    """Return a machine-readable schema and examples for declarative demo scenarios."""
    wait_spec = {
        "description": "Wait for a UI node selector and/or foreground activity substring to become visible.",
        "required": ["at least one selector field OR activity (non-empty string)"],
        "optional": {
            "text": {"type": "string", "description": "Exact node text"},
            "text_contains": {"type": "string", "description": "Case-sensitive substring match on node text"},
            "desc": {"type": "string", "description": "Exact content-desc match"},
            "desc_contains": {"type": "string", "description": "Substring match on content-desc"},
            "resource_id": {"type": "string", "description": "Exact resource-id or ':id/<suffix>' suffix"},
            "class_name": {"type": "string", "description": "Node class name"},
            "package": {"type": "string", "description": "Node package name"},
            "index": {"type": "integer", "default": 0, "description": "Zero-based match index"},
            "activity": {"type": "string", "description": "Case-insensitive substring expected in top_activity()"},
            "timeout_s": {"type": "number", "default": 8.0, "description": "Maximum wait duration in seconds"},
            "dwell_s": {"type": "number", "default": 1.0, "description": "Post-step dwell in seconds"},
            "capture": {"type": "boolean | string", "description": "Capture PNG + XML after step"},
        },
        "example": {"op": "wait_text", "text_contains": "{{expected_text}}", "timeout_s": 8.0, "dwell_s": 0.8},
    }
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
        "ops": {
            "show_app_info": {
                "description": "Open Android App Info settings for a package.",
                "required": ["package"],
                "optional": {
                    "dwell_s": {"type": "number", "default": 1.2},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "show_app_info", "package": "{{poc_package}}", "dwell_s": 1.2},
            },
            "show_app_permissions": {
                "description": "Open App Info, navigate to Permissions, optionally gate allowed_permissions and black screen.",
                "required": ["package"],
                "optional": {
                    "selectors": {"type": "array<string | selector>", "description": "Custom permission-entry selectors"},
                    "allowed_permissions": {
                        "type": "array<string>",
                        "description": "Verify requested permissions stay within this allowlist",
                    },
                    "allow_os_auto_added": {
                        "type": "boolean",
                        "default": False,
                        "description": (
                            "Exempt permissions synthesized by the OS (present in dumpsys package but absent from APK "
                            "AndroidManifest.xml) when comparing against allowed_permissions"
                        ),
                    },
                    "check_black_screen": {"type": "boolean", "default": True},
                    "allow_missing_permissions_entry": {"type": "boolean", "default": False},
                    "info_dwell_s": {"type": "number", "default": 0.8},
                    "perm_dwell_s": {"type": "number", "default": 1.5},
                    "dwell_s": {"type": "number"},
                    "capture": {"type": "boolean | string"},
                },
                "example": {
                    "op": "show_app_permissions",
                    "package": "{{poc_package}}",
                    "allowed_permissions": ["android.permission.INTERNET"],
                    "allow_os_auto_added": True,
                    "capture": "01_permissions",
                },
            },
            "launch_from_app_info": {
                "description": "Tap the Open button in App Info (with optional monkey launcher fallback unless strict).",
                "required": ["package"],
                "optional": {
                    "back_from_permissions": {"type": "boolean", "default": True},
                    "open_selectors": {"type": "array<string | selector>"},
                    "fallback_launcher": {"type": "boolean", "default": True},
                    "force_stop_first": {"type": "boolean", "default": True},
                    "dwell_s": {"type": "number", "default": 0.8},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "launch_from_app_info", "package": "{{poc_package}}", "back_from_permissions": True},
            },
            "launch_from_home": {
                "description": "Swipe home launcher pages to tap an app icon (with optional launcher fallback unless strict).",
                "required": ["package", "app_label"],
                "optional": {
                    "force_stop_first": {"type": "boolean", "default": True},
                    "max_pages": {"type": "integer", "default": 6},
                    "fallback_launcher": {"type": "boolean", "default": True},
                    "dwell_s": {"type": "number", "default": 0.8},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "launch_from_home", "package": "{{poc_package}}", "app_label": "Target"},
            },
            "launch_activity": {
                "description": "Launch a component, action, or default launcher activity via am start / monkey.",
                "required": ["package"],
                "optional": {
                    "activity": {"type": "string", "description": "Component or activity class name"},
                    "action": {"type": "string", "description": "Intent action string"},
                    "data_uri": {"type": "string", "description": "Intent data URI (-d)"},
                    "extras": {"type": "object", "description": "String extras map (--es)"},
                    "force_stop_first": {"type": "boolean", "default": False},
                    "dwell_s": {"type": "number", "default": 0.8},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "launch_activity", "package": "{{poc_package}}", "activity": ".MainActivity"},
            },
            "tap": {
                "description": "Find a UI node matching inline selector fields and tap its center.",
                "required": ["at least one selector field (text, text_contains, desc, desc_contains, resource_id, class_name, package)"],
                "optional": {
                    "index": {"type": "integer", "default": 0},
                    "wait_timeout_s": {"type": "number", "default": 6.0},
                    "scroll": {"type": "boolean", "default": False},
                    "max_scrolls": {"type": "integer", "default": 3},
                    "optional": {"type": "boolean", "default": False},
                    "dwell_s": {"type": "number", "default": 0.4},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "tap", "desc": "run_button", "wait_timeout_s": 5.0},
            },
            "input": {
                "description": "Optionally focus an input selector, clear existing text, type text, and hide keyboard.",
                "required": ["text"],
                "optional": {
                    "selector": {"type": "string | selector object"},
                    "clear": {"type": "boolean", "default": True},
                    "hide_keyboard": {"type": "boolean", "default": True},
                    "dwell_s": {"type": "number", "default": 0.3},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "input", "selector": {"desc": "target_input"}, "text": "123", "clear": True},
            },
            "wait_text": wait_spec,
            "assert_visible": {
                **wait_spec,
                "description": "Assert that a UI node selector and/or foreground activity substring becomes visible before timeout.",
                "example": {"op": "assert_visible", "text_contains": "{{expected_text}}", "timeout_s": 5.0},
            },
            "swipe": {
                "description": "Perform one or more directional screen swipes.",
                "required": ["direction (up | down | left | right)"],
                "optional": {
                    "distance_ratio": {"type": "number", "default": 0.5},
                    "duration_ms": {"type": "integer", "default": 350},
                    "repeat": {"type": "integer", "default": 1},
                    "dwell_s": {"type": "number", "default": 0.8},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "swipe", "direction": "up", "distance_ratio": 0.4},
            },
            "key": {
                "description": "Send an Android keyevent by name or numeric code.",
                "required": ["key (string | integer)"],
                "optional": {
                    "dwell_s": {"type": "number", "default": 0.5},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "key", "key": "KEYCODE_BACK"},
            },
            "sleep": {
                "description": "Pause execution for a fixed number of seconds.",
                "required": ["seconds"],
                "optional": {
                    "reason": {"type": "string"},
                    "dwell_s": {"type": "number"},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "sleep", "seconds": 1.0, "reason": "wait for async UI render"},
            },
            "capture_evidence": {
                "description": "Capture PNG screenshot and UIAutomator XML into output_dir under <name>.png / <name>.xml.",
                "required": ["name"],
                "optional": {
                    "dwell_s": {"type": "number"},
                    "capture": {"type": "boolean | string"},
                },
                "example": {"op": "capture_evidence", "name": "02_impact"},
            },
        },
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
