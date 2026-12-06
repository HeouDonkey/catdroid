"""Compatibility re-exports over :mod:`catdroid.adb.ui_hierarchy` and :mod:`catdroid.adb.ui_driver`."""

from catdroid.adb.ui_driver import (
    UiDriver,
    _ensure_awake,
    ui_dump,
    ui_key,
    ui_swipe,
    ui_tap,
    ui_text,
    ui_wait,
)
from catdroid.adb.ui_hierarchy import (
    _is_container_ancestor,
    _resolve_tap_target,
    _screen_area_from_root,
    _screen_size_from_xml,
    _visible_labels,
    find_ui_nodes,
    parse_bounds,
    parse_ui_nodes,
)

__all__ = [
    "UiDriver",
    "_ensure_awake",
    "_is_container_ancestor",
    "_resolve_tap_target",
    "_screen_area_from_root",
    "_screen_size_from_xml",
    "_visible_labels",
    "find_ui_nodes",
    "parse_bounds",
    "parse_ui_nodes",
    "ui_dump",
    "ui_key",
    "ui_swipe",
    "ui_tap",
    "ui_text",
    "ui_wait",
]
