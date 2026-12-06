"""Plugin contract, registry, shared validation, and execution context for demo step ops."""

from __future__ import annotations

import os
import re
import shlex
import tempfile
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from catdroid.adb.ui_driver import UiDriver
from catdroid.adb.ui_hierarchy import parse_ui_nodes
from catdroid.core.registry import NamedRegistry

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

DEFAULT_PERMISSION_SELECTORS = [
    "权限管理",
    "应用权限",
    "权限",
    "Permissions",
    {"text_contains": "权限"},
    {"text_contains": "Permission"},
]
DEFAULT_OPEN_SELECTORS = ["打开", "Open"]

_APP_INFO_MARKERS = (
    "settings",
    "appdetail",
    "applicationdetails",
    "applicationsdetails",
    "appmanager",
    "securitycenter",
    "detailsactivity",
    "appinfo",
    "installedappdetails",
)


def artifact_path(path: Path, output_dir: Path) -> str:
    """Return a POSIX path relative to ``output_dir`` when inside it, else the string path."""
    try:
        return path.resolve().relative_to(output_dir.resolve()).as_posix()
    except ValueError:
        return str(path)


def inspect_manifest_permissions(adb: Any, pkg: str) -> list[str] | None:
    """Pull and parse an installed APK's binary AndroidManifest.xml permissions (fail-closed)."""
    pull_fn = getattr(adb, "pull_package_manifest_axml", None)
    if not callable(pull_fn):
        return None
    try:
        axml = pull_fn(pkg)
        if not isinstance(axml, (bytes, bytearray)) or not axml:
            return None
        from catdroid.spawn import parse_manifest_axml

        parsed = parse_manifest_axml(bytes(axml))
        raw_perms = parsed.get("uses_permissions") or []
        return list(
            dict.fromkeys(
                str(p)
                for p in raw_perms
                if p and not str(p).endswith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")
            )
        )
    except Exception:
        return None


def selector_keys_present(d: dict[str, Any]) -> bool:
    return any(k in d and d[k] not in (None, "", []) for k in SELECTOR_MATCH_KEYS)


def validate_selector_inline(d: dict[str, Any], tag: str) -> list[str]:
    errs: list[str] = []
    if not selector_keys_present(d):
        errs.append(
            f"{tag}: requires at least one selector field (text, text_contains, desc, "
            "desc_contains, resource_id, class_name, package)"
        )
    if "index" in d and not isinstance(d.get("index"), int):
        errs.append(f"{tag}: index must be an integer")
    return errs


def validate_selector_object(d: Any, tag: str) -> list[str]:
    if not isinstance(d, dict):
        return [f"{tag}: selector must be an object"]
    errs: list[str] = []
    unknown = [k for k in d if k not in SELECTOR_KEYS]
    if unknown:
        errs.append(f"{tag}: unknown selector field(s): {', '.join(sorted(unknown))}")
    errs.extend(validate_selector_inline(d, tag))
    return errs


def validate_selector_list(sel_list: Any, tag: str) -> list[str]:
    if not isinstance(sel_list, list) or not sel_list:
        return [f"{tag}: selectors must be a non-empty array"]
    errs: list[str] = []
    for j, s in enumerate(sel_list):
        if isinstance(s, str):
            if not s:
                errs.append(f"{tag}[{j}]: empty selector string")
        elif isinstance(s, dict):
            errs.extend(validate_selector_object(s, f"{tag}[{j}]"))
        else:
            errs.append(f"{tag}[{j}]: selector must be a string or object")
    return errs


def label_selectors(labels: list[str]) -> list[dict[str, str]]:
    selectors: list[dict[str, str]] = []
    for label in labels:
        selectors.append({"text": label})
        selectors.append({"desc": label})
    return selectors


@dataclass
class StepContext:
    """Shared execution context passed into every :class:`DemoOp` handler."""

    adb: Any
    output_dir: Path
    strict: bool = False
    screen_size: tuple[int, int] = (1080, 2400)
    package_metadata: dict[str, Any] = field(default_factory=dict)
    current_capture_name: str | None = None
    ui: UiDriver = field(init=False)

    def __post_init__(self) -> None:
        self.ui = UiDriver(self.adb)

    def sleep(self, seconds: float) -> None:
        # Delegate through demo.runner so existing `monkeypatch.setattr("catdroid.demo.runner.time.sleep", ...)`
        # hooks control step pacing without bypassing fake clocks.
        import catdroid.demo.runner as _runner_mod

        _runner_mod.time.sleep(max(0.0, float(seconds)))

    def shell(self, command: str, *, timeout: float = 15.0) -> Any:
        return self.adb.shell(command, timeout=timeout)

    def is_locked(self) -> bool:
        try:
            return bool(self.adb.is_screen_locked())
        except Exception:
            return False

    def tap_coords(self, x: int, y: int) -> None:
        self.adb.tap(int(x), int(y))
        self.sleep(0.15)

    def key(self, key: Any) -> None:
        self.adb.keyevent(key)

    def swipe(self, direction: str, distance_ratio: float = 0.5, duration_ms: int = 350) -> None:
        self.ui.swipe(
            direction=direction,
            distance_ratio=distance_ratio,
            duration_ms=duration_ms,
            screen_size=self.screen_size,
            ensure_awake=False,
            sleep_fn=self.sleep,
        )

    def input_text(self, text: str) -> None:
        self.adb.input_text(text)

    def hide_keyboard_if_shown(self) -> bool:
        return self.ui.hide_keyboard_if_shown()

    def clear_field(self, hint_len: int) -> None:
        self.ui.clear_field(hint_len)

    def capture(self, name: str) -> dict[str, str]:
        from catdroid.demo.recorder import capture_screenshot

        png_path = self.output_dir / f"{name}.png"
        xml_path = self.output_dir / f"{name}.xml"
        capture_screenshot(self.adb, png_path)
        try:
            xml_text = self.adb.dump_ui_hierarchy()
        except Exception:
            xml_text = ""
        xml_path.write_text(xml_text or "", encoding="utf-8")
        return {
            "png": artifact_path(png_path, self.output_dir),
            "xml": artifact_path(xml_path, self.output_dir),
        }

    def permissions_black(self, png_path: str | Path | None = None) -> bool | None:
        from catdroid.demo.recorder import capture_screenshot, png_mostly_black

        if png_path is not None:
            resolved_png = Path(png_path)
            if not resolved_png.is_absolute():
                resolved_png = self.output_dir / resolved_png
            if resolved_png.is_file():
                return png_mostly_black(resolved_png)
        fd, tmp = tempfile.mkstemp(suffix=".png")
        os.close(fd)
        path = Path(tmp)
        try:
            if not capture_screenshot(self.adb, path):
                return None
            return png_mostly_black(path)
        finally:
            try:
                path.unlink(missing_ok=True)
            except Exception:
                pass

    def find_match_in_xml(self, xml: str, selectors: list[Any]) -> dict[str, Any] | None:
        return self.ui.find_match_in_xml(xml, selectors)

    def tap_first_of(
        self,
        selectors: list[Any],
        *,
        scroll: bool = False,
        max_scrolls: int = 3,
        wait_timeout_s: float = 6.0,
    ) -> dict[str, Any] | None:
        return self.ui.tap_first_of(
            selectors,
            scroll=scroll,
            max_scrolls=max_scrolls,
            wait_timeout_s=wait_timeout_s,
            screen_size=self.screen_size,
            sleep_fn=self.sleep,
        )

    def wait_for_app_info(self, timeout_s: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            act = self.adb.top_activity() or ""
            if any(m in act.lower() for m in _APP_INFO_MARKERS):
                return True
            self.sleep(0.2)
        return False

    def wait_for_package_foreground(self, pkg: str, timeout: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            act = self.adb.top_activity() or ""
            if pkg in act:
                return True
            nodes = parse_ui_nodes(self.adb.dump_ui_hierarchy())
            if any(n.get("package") == pkg for n in nodes):
                return True
            self.sleep(0.2)
        return False

    def wait_for_selector(
        self,
        selector: dict[str, Any] | None,
        activity: str | None = None,
        timeout_s: float = 8.0,
    ) -> dict[str, Any]:
        sel = dict(selector or {})
        res = self.ui.wait(
            text=sel.get("text"),
            text_contains=sel.get("text_contains"),
            desc=sel.get("desc"),
            desc_contains=sel.get("desc_contains"),
            desc_exact=True,
            resource_id=sel.get("resource_id"),
            resource_id_suffix=True,
            class_name=sel.get("class_name"),
            package=sel.get("package"),
            index=int(sel.get("index", 0)),
            activity=activity,
            timeout_s=timeout_s,
            poll_interval_s=0.2,
            sleep_fn=self.sleep,
        )
        return {
            "found": res.get("outcome") == "allowed",
            "activity": res.get("activity"),
            **({"match": res["match"]} if res.get("outcome") == "allowed" and "match" in res else {}),
        }

    def force_stop_clean(self, pkg: str) -> list[str]:
        self.shell(f"am force-stop {shlex.quote(pkg)}", timeout=10.0)
        removed: list[str] = []
        cp = self.shell("dumpsys activity activities | grep -E 'Task\\{'", timeout=8.0)
        out = getattr(cp, "stdout", None)
        if isinstance(out, str) and out:
            seen: set[str] = set()
            pattern = re.compile(rf"Task\{{[^}}]*#(\d+)\b[^}}]*:{re.escape(pkg)}(?:[\s}}])")
            for m in pattern.finditer(out):
                tid = m.group(1)
                if tid not in seen:
                    seen.add(tid)
                    self.shell(f"am stack remove {shlex.quote(tid)}", timeout=8.0)
                    removed.append(tid)
        return removed


class DemoOp(ABC):
    """Plugin base class for declarative demo step operations."""

    name: str = ""
    description: str = ""
    required: list[str] = []
    optional: dict[str, Any] = {}
    example: dict[str, Any] = {}

    def schema_entry(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "required": list(self.required),
            "optional": dict(self.optional),
            "example": dict(self.example),
        }

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        return []

    @abstractmethod
    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        """Execute this step and return ``(status, details_dict)``."""


DEMO_OPS: NamedRegistry[DemoOp] = NamedRegistry("demo op")


def register_demo_op(op_cls_or_instance: type[DemoOp] | DemoOp) -> Any:
    """Register a :class:`DemoOp` class (instantiating it) or instance into :data:`DEMO_OPS`."""
    instance = op_cls_or_instance() if isinstance(op_cls_or_instance, type) else op_cls_or_instance
    DEMO_OPS.register(instance.name, instance)
    return op_cls_or_instance
