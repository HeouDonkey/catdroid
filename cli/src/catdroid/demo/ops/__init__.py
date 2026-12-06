"""Pluggable demo step operations auto-registered into :data:`DEMO_OPS`."""

from catdroid.demo.ops import app_ops as _app_ops  # noqa: F401
from catdroid.demo.ops import evidence_ops as _evidence_ops  # noqa: F401
from catdroid.demo.ops import ui_ops as _ui_ops  # noqa: F401
from catdroid.demo.ops.base import (
    DEFAULT_OPEN_SELECTORS,
    DEFAULT_PERMISSION_SELECTORS,
    DEMO_OPS,
    SELECTOR_KEYS,
    SELECTOR_MATCH_KEYS,
    DemoOp,
    StepContext,
    artifact_path,
    inspect_manifest_permissions,
    register_demo_op,
)

__all__ = [
    "DEFAULT_OPEN_SELECTORS",
    "DEFAULT_PERMISSION_SELECTORS",
    "DEMO_OPS",
    "DemoOp",
    "SELECTOR_KEYS",
    "SELECTOR_MATCH_KEYS",
    "StepContext",
    "artifact_path",
    "inspect_manifest_permissions",
    "register_demo_op",
]
