"""CatDroid native ADB demo recording and declarative JSON UI automation."""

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
    SELECTOR_KEYS,
    apply_scenario_variables,
    default_demo_template,
    get_demo_schema,
    load_scenario_file,
    validate_scenario,
)

__all__ = [
    "ALLOWED_OPS",
    "DemoRunner",
    "SELECTOR_KEYS",
    "ScreenRecorder",
    "ShowTouchesScope",
    "apply_scenario_variables",
    "capture_screenshot",
    "compute_video_size",
    "default_demo_template",
    "ffprobe_video",
    "get_demo_schema",
    "load_scenario_file",
    "png_mostly_black",
    "run_demo_scenario",
    "validate_demo_scenario",
    "validate_scenario",
]
