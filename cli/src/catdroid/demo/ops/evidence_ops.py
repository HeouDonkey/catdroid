"""Evidence capture demo step operations."""

from __future__ import annotations

from typing import Any

from catdroid.demo.ops.base import DemoOp, StepContext, register_demo_op


@register_demo_op
class CaptureEvidenceOp(DemoOp):
    name = "capture_evidence"
    description = "Capture PNG screenshot and UIAutomator XML into output_dir under <name>.png / <name>.xml."
    required = ["name"]
    optional = {
        "dwell_s": {"type": "number"},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "capture_evidence", "name": "02_impact"}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        if not isinstance(step.get("name"), str) or not step["name"]:
            return [f"{tag}: name (string) is required"]
        return []

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        files = ctx.capture(step["name"])
        return "passed", files
