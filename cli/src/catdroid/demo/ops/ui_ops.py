"""UI interaction, waiting, swiping, text input, and timing demo step operations."""

from __future__ import annotations

from typing import Any

from catdroid.demo.ops.base import (
    SELECTOR_KEYS,
    DemoOp,
    StepContext,
    register_demo_op,
    selector_keys_present,
    validate_selector_inline,
    validate_selector_object,
)

_WAIT_OPTIONAL: dict[str, Any] = {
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
}


@register_demo_op
class TapOp(DemoOp):
    name = "tap"
    description = "Find a UI node matching inline selector fields and tap its center."
    required = [
        "at least one selector field (text, text_contains, desc, desc_contains, resource_id, class_name, package)"
    ]
    optional = {
        "index": {"type": "integer", "default": 0},
        "wait_timeout_s": {"type": "number", "default": 6.0},
        "scroll": {"type": "boolean", "default": False},
        "max_scrolls": {"type": "integer", "default": 3},
        "optional": {"type": "boolean", "default": False},
        "dwell_s": {"type": "number", "default": 0.4},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "tap", "desc": "run_button", "wait_timeout_s": 5.0}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        errs = validate_selector_inline(step, tag)
        for key in ("scroll", "optional"):
            if key in step and not isinstance(step.get(key), bool):
                errs.append(f"{tag}: {key} must be a boolean")
        return errs

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        sel = {k: step[k] for k in SELECTOR_KEYS if k in step}
        wait = float(step.get("wait_timeout_s", 6.0))
        scroll = bool(step.get("scroll", False))
        max_scrolls = int(step.get("max_scrolls", 3))
        optional = bool(step.get("optional", False))
        dwell = float(step.get("dwell_s", 0.4))
        target = ctx.tap_first_of([sel], scroll=scroll, max_scrolls=max_scrolls, wait_timeout_s=wait)
        ctx.sleep(max(0.0, dwell))
        if target is None:
            if optional:
                return "skipped", {"reason": "selector not found (optional)", "selector": sel}
            return "failed", {"reason": "selector not found", "selector": sel}
        match = target["match"]
        return "passed", {
            "selector": sel,
            "match": {
                "text": match.get("text"),
                "content_desc": match.get("content_desc"),
                "resource_id": match.get("resource_id"),
                "bounds": match.get("bounds"),
                "center": match.get("center"),
            },
            "scrolled": target.get("scrolled"),
        }


@register_demo_op
class InputOp(DemoOp):
    name = "input"
    description = "Optionally focus an input selector, clear existing text, type text, and hide keyboard."
    required = ["text"]
    optional = {
        "selector": {"type": "string | selector object"},
        "clear": {"type": "boolean", "default": True},
        "hide_keyboard": {"type": "boolean", "default": True},
        "dwell_s": {"type": "number", "default": 0.3},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "input", "selector": {"desc": "target_input"}, "text": "123", "clear": True}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        errs: list[str] = []
        if not isinstance(step.get("text"), str):
            errs.append(f"{tag}: text (string) is required")
        if "selector" in step:
            errs.extend(validate_selector_object(step.get("selector"), f"{tag}.selector"))
        for key in ("clear", "hide_keyboard"):
            if key in step and not isinstance(step.get(key), bool):
                errs.append(f"{tag}: {key} must be a boolean")
        return errs

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        text = step["text"]
        clear = bool(step.get("clear", True))
        hide_kb = bool(step.get("hide_keyboard", True))
        dwell = float(step.get("dwell_s", 0.3))
        details: dict[str, Any] = {"length": len(text)}
        sel = step.get("selector")
        if sel:
            norm = {"text": sel} if isinstance(sel, str) else dict(sel)
            target = ctx.tap_first_of([norm], scroll=True, max_scrolls=3, wait_timeout_s=6.0)
            details["focus_tapped"] = target is not None
            if target is None:
                return "failed", {"reason": "input selector not found", "selector": sel}
        if clear:
            ctx.clear_field(len(text))
        ctx.input_text(text)
        if hide_kb:
            details["keyboard_hidden"] = ctx.hide_keyboard_if_shown()
        ctx.sleep(max(0.0, dwell))
        return "passed", details


class _WaitOpBase(DemoOp):
    required = ["at least one selector field OR activity (non-empty string)"]
    optional = _WAIT_OPTIONAL

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        has_activity = isinstance(step.get("activity"), str) and bool(step["activity"])
        if selector_keys_present(step):
            return validate_selector_inline(step, tag)
        if not has_activity:
            return [f"{tag}: requires at least one selector field or an activity substring"]
        return []

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        sel = {k: step[k] for k in SELECTOR_KEYS if k in step} or None
        activity = step.get("activity")
        timeout = float(step.get("timeout_s", 8.0))
        dwell = float(step.get("dwell_s", 1.0))
        res = ctx.wait_for_selector(sel, activity, timeout)
        ctx.sleep(max(0.0, dwell))
        if res.get("found"):
            return "passed", res
        return "failed", {"reason": "selector/activity not visible before timeout", **res}


@register_demo_op
class WaitTextOp(_WaitOpBase):
    name = "wait_text"
    description = "Wait for a UI node selector and/or foreground activity substring to become visible."
    example = {"op": "wait_text", "text_contains": "{{expected_text}}", "timeout_s": 8.0, "dwell_s": 0.8}


@register_demo_op
class AssertVisibleOp(_WaitOpBase):
    name = "assert_visible"
    description = "Assert that a UI node selector and/or foreground activity substring becomes visible before timeout."
    example = {"op": "assert_visible", "text_contains": "{{expected_text}}", "timeout_s": 5.0}


@register_demo_op
class SwipeOp(DemoOp):
    name = "swipe"
    description = "Perform one or more directional screen swipes."
    required = ["direction (up | down | left | right)"]
    optional = {
        "distance_ratio": {"type": "number", "default": 0.5},
        "duration_ms": {"type": "integer", "default": 350},
        "repeat": {"type": "integer", "default": 1},
        "dwell_s": {"type": "number", "default": 0.8},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "swipe", "direction": "up", "distance_ratio": 0.4}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        if step.get("direction") not in ("up", "down", "left", "right"):
            return [f"{tag}: direction must be up/down/left/right"]
        return []

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        direction = step["direction"]
        distance_ratio = float(step.get("distance_ratio", 0.5))
        duration_ms = int(step.get("duration_ms", 350))
        repeat = int(step.get("repeat", 1))
        dwell = float(step.get("dwell_s", 0.8))
        for _ in range(max(1, repeat)):
            ctx.swipe(direction, distance_ratio, duration_ms)
            ctx.sleep(0.15)
        ctx.sleep(max(0.0, dwell))
        return "passed", {"direction": direction, "repeat": repeat}


@register_demo_op
class KeyOp(DemoOp):
    name = "key"
    description = "Send an Android keyevent by name or numeric code."
    required = ["key (string | integer)"]
    optional = {
        "dwell_s": {"type": "number", "default": 0.5},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "key", "key": "KEYCODE_BACK"}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        if not isinstance(step.get("key"), (str, int)):
            return [f"{tag}: key (string or integer) is required"]
        return []

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        ctx.key(step["key"])
        ctx.sleep(max(0.0, float(step.get("dwell_s", 0.5))))
        return "passed", {"key": str(step["key"])}


@register_demo_op
class SleepOp(DemoOp):
    name = "sleep"
    description = "Pause execution for a fixed number of seconds."
    required = ["seconds"]
    optional = {
        "reason": {"type": "string"},
        "dwell_s": {"type": "number"},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "sleep", "seconds": 1.0, "reason": "wait for async UI render"}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        if not isinstance(step.get("seconds"), (int, float)):
            return [f"{tag}: seconds (number) is required"]
        return []

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        seconds = float(step["seconds"])
        ctx.sleep(max(0.0, seconds))
        return "passed", {"seconds": seconds, "reason": step.get("reason")}
