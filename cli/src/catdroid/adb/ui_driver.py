"""Unified ADB UI driver and top-level UI action helpers."""

from __future__ import annotations

import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

from catdroid.adb.ui_hierarchy import (
    _screen_size_from_xml,
    _visible_labels,
    find_ui_nodes,
    parse_ui_nodes,
)


def _capture_screenshot_via_adb(adb: Any, local_path: Path) -> bool:
    """Capture a PNG screenshot via ``adb exec-out screencap -p`` with ``/sdcard`` fallback."""
    local_path.parent.mkdir(parents=True, exist_ok=True)
    base = [str(adb.adb), "-s", str(adb.serial)]
    try:
        cp = subprocess.run(
            [*base, "exec-out", "screencap", "-p"],
            capture_output=True,
            timeout=15.0,
        )
        if cp.returncode == 0 and cp.stdout and cp.stdout.startswith(_PNG_SIGNATURE):
            local_path.write_bytes(cp.stdout)
            return True
    except Exception:
        pass

    remote = f"/sdcard/catdroid-cap-{int(time.time() * 1000)}.png"
    try:
        subprocess.run(
            [*base, "shell", f"screencap -p {shlex.quote(remote)}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
        )
        subprocess.run(
            [*base, "pull", remote, str(local_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30.0,
        )
    finally:
        try:
            subprocess.run(
                [*base, "shell", f"rm -f {shlex.quote(remote)}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8.0,
            )
        except Exception:
            pass
    return local_path.is_file() and local_path.stat().st_size > 0


def _ensure_awake(adb: Any) -> None:
    ensure_fn = getattr(adb, "ensure_screen_awake", None)
    if callable(ensure_fn):
        try:
            ensure_fn()
        except Exception:
            pass


def _normalize_selector(selector: Any) -> dict[str, Any]:
    if isinstance(selector, str):
        return {"text": selector}
    return dict(selector)


class UiDriver:
    """Unified ADB UI inspection, selector tapping, waiting, swiping, text input, and capture."""

    def __init__(self, adb: Any) -> None:
        self.adb = adb

    def dump(
        self,
        *,
        clickable_only: bool = False,
        text_contains: str | None = None,
        resource_id: str | None = None,
        package: str | None = None,
        limit: int = 80,
        include_xml: bool = False,
        include_empty: bool = False,
    ) -> dict[str, Any]:
        activity = self.adb.top_activity()
        xml_text = self.adb.dump_ui_hierarchy()
        all_nodes = parse_ui_nodes(xml_text)

        if any(v is not None and str(v).strip() != "" for v in (text_contains, resource_id, package)) or clickable_only:
            filtered = find_ui_nodes(
                all_nodes,
                text_contains=text_contains,
                resource_id=resource_id,
                package=package,
                clickable_only=clickable_only,
                enabled_only=False,
            )
        elif include_empty:
            filtered = list(all_nodes)
        else:
            filtered = [
                n
                for n in all_nodes
                if n.get("text")
                or n.get("content_desc")
                or n.get("resource_id")
                or n.get("clickable")
            ]

        bounded_limit = max(1, min(int(limit), 500))
        returned = filtered[:bounded_limit]
        out: dict[str, Any] = {
            "ok": True,
            "outcome": "allowed" if xml_text else "not_found",
            "activity": activity,
            "total_nodes": len(all_nodes),
            "matched_nodes": len(filtered),
            "count": len(returned),
            "truncated": len(filtered) > len(returned),
            "nodes": returned,
        }
        if include_xml:
            out["xml"] = xml_text
        return out

    def tap(
        self,
        *,
        text: str | None = None,
        text_contains: str | None = None,
        desc: str | None = None,
        resource_id: str | None = None,
        class_name: str | None = None,
        package: str | None = None,
        index: int = 0,
        x: int | None = None,
        y: int | None = None,
        wait_timeout_s: float = 0.0,
        scroll_if_needed: bool = False,
        max_scrolls: int = 3,
    ) -> dict[str, Any]:
        has_coords = x is not None or y is not None
        if has_coords:
            if x is None or y is None:
                raise ValueError("ui_tap requires both x and y when tapping by coordinates")
            _ensure_awake(self.adb)
            activity_before = self.adb.top_activity()
            self.adb.tap(int(x), int(y))
            time.sleep(0.25)
            activity_after = self.adb.top_activity()
            return {
                "ok": True,
                "outcome": "allowed",
                "mode": "coords",
                "x": int(x),
                "y": int(y),
                "activity_before": activity_before,
                "activity_after": activity_after,
                "activity_changed": activity_before != activity_after,
            }

        selectors = (text, text_contains, desc, resource_id, class_name, package)
        if not any(s is not None and str(s).strip() != "" for s in selectors):
            raise ValueError("ui_tap requires either x/y coordinates or at least one selector")

        _ensure_awake(self.adb)
        activity_before = self.adb.top_activity()
        deadline = time.monotonic() + max(0.0, float(wait_timeout_s))
        scrolls_done = 0
        max_swipes = max(0, int(max_scrolls)) if scroll_if_needed else 0
        swipe_not_before = time.monotonic() + (
            min(1.5, max(0.0, float(wait_timeout_s))) if max_swipes > 0 else 0.0
        )

        last_nodes: list[dict[str, Any]] = []
        last_activity = activity_before
        prev_scroll_xml: str | None = None
        while True:
            xml_text = self.adb.dump_ui_hierarchy()
            last_activity = self.adb.top_activity()
            last_nodes = parse_ui_nodes(xml_text)
            matches = find_ui_nodes(
                last_nodes,
                text=text,
                text_contains=text_contains,
                desc=desc,
                resource_id=resource_id,
                class_name=class_name,
                package=package,
                clickable_only=False,
                enabled_only=True,
            )
            tappable = [m for m in matches if m.get("center") is not None]
            if len(tappable) > max(0, int(index)):
                target = tappable[max(0, int(index))]
                tx, ty = int(target["center"][0]), int(target["center"][1])
                self.adb.tap(tx, ty)
                time.sleep(0.25)
                activity_after = self.adb.top_activity()
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "mode": "selector",
                    "x": tx,
                    "y": ty,
                    "scrolled": scrolls_done,
                    "match": target,
                    "match_count": len(tappable),
                    "activity_before": activity_before,
                    "activity_after": activity_after,
                    "activity_changed": activity_before != activity_after,
                }

            if prev_scroll_xml is not None:
                if xml_text == prev_scroll_xml:
                    break
                prev_scroll_xml = None

            now = time.monotonic()
            if scrolls_done < max_swipes and now >= swipe_not_before:
                prev_scroll_xml = xml_text
                w, h = _screen_size_from_xml(xml_text)
                self.adb.swipe(w // 2, int(h * 0.75), w // 2, int(h * 0.30), 300)
                scrolls_done += 1
                time.sleep(0.35)
                continue

            remaining = deadline - now
            if remaining <= 0 and (scrolls_done >= max_swipes or now >= swipe_not_before):
                break
            sleep_s = remaining if remaining > 0 else (swipe_not_before - now)
            time.sleep(min(0.35, max(0.05, sleep_s)))

        return {
            "ok": True,
            "outcome": "not_found",
            "mode": "selector",
            "activity": last_activity,
            "scrolled": scrolls_done,
            "visible_labels": _visible_labels(last_nodes),
        }

    def find_match_in_xml(self, xml_text: str, selectors: list[Any]) -> dict[str, Any] | None:
        norm = [_normalize_selector(s) for s in selectors if s]
        if not norm or not xml_text:
            return None
        nodes = parse_ui_nodes(xml_text)
        for sel in norm:
            idx = int(sel.get("index", 0))
            match_args = {k: v for k, v in sel.items() if k != "index"}
            matches = find_ui_nodes(
                nodes, desc_exact=True, resource_id_suffix=True, **match_args
            )
            tappable = [m for m in matches if m.get("center") is not None]
            if idx < len(tappable):
                return {"selector": sel, "match": tappable[idx]}
        return None

    def tap_first_of(
        self,
        selectors: list[Any],
        *,
        scroll: bool = False,
        max_scrolls: int = 3,
        wait_timeout_s: float = 6.0,
        screen_size: tuple[int, int] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> dict[str, Any] | None:
        """Poll for the first matching selector in order and tap its center."""
        norm = [_normalize_selector(s) for s in selectors if s]
        if not norm:
            return None
        do_sleep = sleep_fn or time.sleep
        deadline = time.monotonic() + max(0.0, float(wait_timeout_s))
        scrolls = 0
        max_swipes = max(0, int(max_scrolls)) if scroll else 0
        swipe_not_before = time.monotonic() + (
            min(1.0, max(0.0, float(wait_timeout_s))) if max_swipes > 0 else 0.0
        )
        prev_xml: str | None = None
        while True:
            xml_text = self.adb.dump_ui_hierarchy()
            hit = self.find_match_in_xml(xml_text, norm)
            if hit is not None:
                target = hit["match"]
                self.adb.tap(int(target["center"][0]), int(target["center"][1]))
                do_sleep(0.15)
                return {"selector": hit["selector"], "match": target, "scrolled": scrolls}
            now = time.monotonic()
            if scrolls < max_swipes and now >= swipe_not_before:
                if prev_xml is not None and xml_text == prev_xml:
                    break
                prev_xml = xml_text
                w, h = screen_size if screen_size else _screen_size_from_xml(xml_text)
                self.adb.swipe(w // 2, int(h * 0.75), w // 2, int(h * 0.25), 350)
                scrolls += 1
                do_sleep(0.40)
                continue
            if now >= deadline and (scrolls >= max_swipes or now >= swipe_not_before):
                break
            sleep_s = (deadline - now) if deadline > now else (swipe_not_before - now)
            do_sleep(min(0.2, max(0.05, sleep_s)))
        return None

    def wait(
        self,
        *,
        text: str | None = None,
        text_contains: str | None = None,
        desc: str | None = None,
        desc_contains: str | None = None,
        desc_exact: bool = False,
        resource_id: str | None = None,
        resource_id_suffix: bool = False,
        class_name: str | None = None,
        package: str | None = None,
        index: int = 0,
        activity: str | None = None,
        timeout_s: float = 8.0,
        poll_interval_s: float = 0.35,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> dict[str, Any]:
        has_node_selector = any(
            s is not None and str(s).strip() != ""
            for s in (text, text_contains, desc, desc_contains, resource_id, class_name, package)
        )
        act_filter = activity.strip().lower() if activity and activity.strip() else None
        if not has_node_selector and not act_filter:
            raise ValueError("ui_wait requires at least one node selector or activity filter")

        do_sleep = sleep_fn or time.sleep
        deadline = time.monotonic() + max(0.2, float(timeout_s))
        poll_s = max(0.1, float(poll_interval_s))
        last_activity: str | None = None
        last_nodes: list[dict[str, Any]] = []

        while True:
            last_activity = self.adb.top_activity()
            activity_ok = act_filter is None or (
                last_activity is not None and act_filter in last_activity.lower()
            )
            matched_node: dict[str, Any] | None = None
            if activity_ok and has_node_selector:
                xml_text = self.adb.dump_ui_hierarchy()
                last_nodes = parse_ui_nodes(xml_text)
                matches = find_ui_nodes(
                    last_nodes,
                    text=text,
                    text_contains=text_contains,
                    desc=desc,
                    desc_contains=desc_contains,
                    desc_exact=desc_exact,
                    resource_id=resource_id,
                    resource_id_suffix=resource_id_suffix,
                    class_name=class_name,
                    package=package,
                    enabled_only=True,
                )
                if len(matches) > max(0, int(index)):
                    matched_node = matches[max(0, int(index))]
            if activity_ok and (not has_node_selector or matched_node is not None):
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "activity": last_activity,
                    **({"match": matched_node} if matched_node is not None else {}),
                }

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            do_sleep(min(poll_s, remaining))

        if has_node_selector and not last_nodes:
            last_nodes = parse_ui_nodes(self.adb.dump_ui_hierarchy())
        return {
            "ok": True,
            "outcome": "timeout",
            "activity": last_activity,
            "visible_labels": _visible_labels(last_nodes) if last_nodes else [],
        }

    def swipe(
        self,
        *,
        direction: str | None = None,
        x1: int | None = None,
        y1: int | None = None,
        x2: int | None = None,
        y2: int | None = None,
        duration_ms: int = 300,
        distance_ratio: float | None = None,
        screen_size: tuple[int, int] | None = None,
        ensure_awake: bool = True,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> dict[str, Any]:
        if ensure_awake:
            _ensure_awake(self.adb)
        do_sleep = sleep_fn or time.sleep
        coords_given = [v is not None for v in (x1, y1, x2, y2)]
        if any(coords_given):
            if not all(coords_given):
                raise ValueError("ui_swipe requires all of x1, y1, x2, y2 when using coordinates")
            sx1, sy1, sx2, sy2 = int(x1), int(y1), int(x2), int(y2)  # type: ignore[arg-type]
        else:
            if not direction or not direction.strip():
                raise ValueError("ui_swipe requires direction ('up'|'down'|'left'|'right') or coordinates")
            d = direction.strip().lower()
            w, h = screen_size if screen_size else _screen_size_from_xml(self.adb.dump_ui_hierarchy())
            if distance_ratio is None:
                if d == "up":
                    sx1, sy1, sx2, sy2 = w // 2, int(h * 0.75), w // 2, int(h * 0.25)
                elif d == "down":
                    sx1, sy1, sx2, sy2 = w // 2, int(h * 0.25), w // 2, int(h * 0.75)
                elif d == "left":
                    sx1, sy1, sx2, sy2 = int(w * 0.80), h // 2, int(w * 0.20), h // 2
                elif d == "right":
                    sx1, sy1, sx2, sy2 = int(w * 0.20), h // 2, int(w * 0.80), h // 2
                else:
                    raise ValueError(f"Unsupported swipe direction: {direction!r}")
            else:
                r = min(1.0, max(0.0, float(distance_ratio)))
                if d == "up":
                    sx1, sy1, sx2, sy2 = w // 2, int(h * (0.5 + r / 2)), w // 2, int(h * (0.5 - r / 2))
                elif d == "down":
                    sx1, sy1, sx2, sy2 = w // 2, int(h * (0.5 - r / 2)), w // 2, int(h * (0.5 + r / 2))
                elif d == "left":
                    sx1, sy1, sx2, sy2 = int(w * (0.5 + r / 2)), h // 2, int(w * (0.5 - r / 2)), h // 2
                elif d == "right":
                    sx1, sy1, sx2, sy2 = int(w * (0.5 - r / 2)), h // 2, int(w * (0.5 + r / 2)), h // 2
                else:
                    raise ValueError(f"Unsupported swipe direction: {direction!r}")

        dur = max(50, min(int(duration_ms), 5000))
        self.adb.swipe(sx1, sy1, sx2, sy2, dur)
        do_sleep(0.2 if distance_ratio is None else 0.15)
        return {
            "ok": True,
            "outcome": "allowed",
            "x1": sx1,
            "y1": sy1,
            "x2": sx2,
            "y2": sy2,
            "duration_ms": dur,
            "activity": self.adb.top_activity(),
        }

    def key(self, key: str | int, *, sleep_fn: Callable[[float], None] | None = None) -> dict[str, Any]:
        _ensure_awake(self.adb)
        before = self.adb.top_activity()
        self.adb.keyevent(key)
        (sleep_fn or time.sleep)(0.2)
        after = self.adb.top_activity()
        return {
            "ok": True,
            "outcome": "allowed",
            "key": str(key),
            "activity_before": before,
            "activity_after": after,
            "activity_changed": before != after,
        }

    def input_text(self, text: str) -> dict[str, Any]:
        _ensure_awake(self.adb)
        self.adb.input_text(text)
        return {
            "ok": True,
            "outcome": "allowed",
            "length": len(text),
            "activity": self.adb.top_activity(),
        }

    def clear_field(self, hint_len: int = 40) -> None:
        n = max(1, min(64, int(hint_len) + 8))
        self.adb.shell(
            f"input keyevent KEYCODE_MOVE_END; i=0; while [ $i -lt {n} ]; "
            "do input keyevent KEYCODE_DEL; i=$((i+1)); done",
            timeout=15.0,
        )

    def hide_keyboard_if_shown(self) -> bool:
        try:
            cp = self.adb.shell("dumpsys input_method", timeout=8.0)
            if re.search(r"mInputShown\s*=\s*true", cp.stdout or "", re.IGNORECASE):
                self.adb.keyevent("BACK")
                return True
        except Exception:
            pass
        return False

    def screenshot(self, output_path: str | Path) -> dict[str, Any]:
        path = Path(output_path)
        ok = _capture_screenshot_via_adb(self.adb, path)
        return {
            "ok": ok,
            "outcome": "allowed" if ok else "denied",
            "serial": getattr(self.adb, "serial", None),
            "duration_ms": 0,
            "data": {
                "path": str(path),
                "exists": path.is_file(),
                "size_bytes": path.stat().st_size if path.is_file() else 0,
            },
            "error": None if ok else {"code": "ERR_SCREENSHOT_FAILED", "message": "screenshot capture failed"},
        }


def ui_dump(
    adb: Any,
    *,
    clickable_only: bool = False,
    text_contains: str | None = None,
    resource_id: str | None = None,
    package: str | None = None,
    limit: int = 80,
    include_xml: bool = False,
    include_empty: bool = False,
) -> dict[str, Any]:
    """Dump and normalize the current foreground UI hierarchy."""
    return UiDriver(adb).dump(
        clickable_only=clickable_only,
        text_contains=text_contains,
        resource_id=resource_id,
        package=package,
        limit=limit,
        include_xml=include_xml,
        include_empty=include_empty,
    )


def ui_tap(
    adb: Any,
    *,
    text: str | None = None,
    text_contains: str | None = None,
    desc: str | None = None,
    resource_id: str | None = None,
    class_name: str | None = None,
    package: str | None = None,
    index: int = 0,
    x: int | None = None,
    y: int | None = None,
    wait_timeout_s: float = 0.0,
    scroll_if_needed: bool = False,
    max_scrolls: int = 3,
) -> dict[str, Any]:
    """Tap a UI element by selector (with optional waiting/scrolling) or by explicit coordinates."""
    return UiDriver(adb).tap(
        text=text,
        text_contains=text_contains,
        desc=desc,
        resource_id=resource_id,
        class_name=class_name,
        package=package,
        index=index,
        x=x,
        y=y,
        wait_timeout_s=wait_timeout_s,
        scroll_if_needed=scroll_if_needed,
        max_scrolls=max_scrolls,
    )


def ui_wait(
    adb: Any,
    *,
    text: str | None = None,
    text_contains: str | None = None,
    desc: str | None = None,
    resource_id: str | None = None,
    class_name: str | None = None,
    package: str | None = None,
    activity: str | None = None,
    timeout_s: float = 8.0,
    poll_interval_s: float = 0.35,
) -> dict[str, Any]:
    """Wait until a matching UI node and/or foreground Activity component appears."""
    return UiDriver(adb).wait(
        text=text,
        text_contains=text_contains,
        desc=desc,
        resource_id=resource_id,
        class_name=class_name,
        package=package,
        activity=activity,
        timeout_s=timeout_s,
        poll_interval_s=poll_interval_s,
    )


def ui_swipe(
    adb: Any,
    *,
    direction: str | None = None,
    x1: int | None = None,
    y1: int | None = None,
    x2: int | None = None,
    y2: int | None = None,
    duration_ms: int = 300,
) -> dict[str, Any]:
    """Perform a swipe by named direction ('up'|'down'|'left'|'right') or explicit coordinates."""
    return UiDriver(adb).swipe(
        direction=direction,
        x1=x1,
        y1=y1,
        x2=x2,
        y2=y2,
        duration_ms=duration_ms,
    )


def ui_key(adb: Any, key: str | int) -> dict[str, Any]:
    """Send an Android keyevent (e.g. BACK, HOME, ENTER, or numeric keycode)."""
    return UiDriver(adb).key(key)


def ui_text(adb: Any, text: str) -> dict[str, Any]:
    """Type ASCII/text into the currently focused Android UI input field."""
    return UiDriver(adb).input_text(text)
