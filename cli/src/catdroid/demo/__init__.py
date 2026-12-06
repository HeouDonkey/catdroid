"""CatDroid native ADB demo recording, extensible step ops, and declarative JSON automation."""

from catdroid.demo.ops import (
    DEMO_OPS,
    SELECTOR_KEYS,
    DemoOp,
    StepContext,
    register_demo_op,
)
from catdroid.demo.recorder import (
    ScreenRecorder,
    ShowTouchesScope,
    capture_screenshot,
    compute_video_size,
    ffprobe_video,
    png_mostly_black,
)
from catdroid.demo.runner import DemoRunner, run_demo_scenario, validate_demo_scenario
from catdroid.demo.scenario import (
    ALLOWED_OPS,
    apply_scenario_variables,
    default_demo_template,
    get_allowed_ops,
    get_demo_schema,
    load_scenario_file,
    validate_scenario,
)

__all__ = [
    "ALLOWED_OPS",
    "DEMO_OPS",
    "DemoOp",
    "DemoRunner",
    "SELECTOR_KEYS",
    "ScreenRecorder",
    "ShowTouchesScope",
    "StepContext",
    "apply_scenario_variables",
    "capture_screenshot",
    "compute_video_size",
    "default_demo_template",
    "ffprobe_video",
    "get_allowed_ops",
    "get_demo_schema",
    "load_scenario_file",
    "png_mostly_black",
    "register_demo_op",
    "run_demo_scenario",
    "validate_demo_scenario",
    "validate_scenario",
]
