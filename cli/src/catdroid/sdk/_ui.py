"""UI interaction and screen inspection SDK mixin (`ui_confirm`, `ui_dump`, `ui_tap`, ..., `ui_screenshot`)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from catdroid.adb.ui_driver import UiDriver


class _UiMixin:
    """Host-side ADB UI inspection, tapping, waiting, swiping, input, and screenshot capture."""

    def ui_confirm(
        self,
        *,
        kind: str = "auto",
        timeout_s: float = 8.0,
        max_taps: int = 10,
    ) -> dict[str, Any]:
        """Auto-confirm visible install or permission dialogs safely via ADB UIAutomator."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        res = _session_mod.auto_confirm_ui(self.adb, kind=kind, timeout_s=timeout_s, max_taps=max_taps)
        return {
            "ok": bool(res.get("ok", True)),
            "outcome": res.get("outcome", "not_found"),
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": (
                {
                    "code": "ERR_INSTALL_REQUIRES_AUTH",
                    "message": str(res.get("reason") or "Authentication required in UI dialog"),
                }
                if res.get("status") == "auth_required"
                else None
            ),
        }

    def ui_dump(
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
        """Dump and normalize the current foreground UI hierarchy via ADB UIAutomator."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        res = _session_mod.ui_dump(
            self.adb,
            clickable_only=clickable_only,
            text_contains=text_contains,
            resource_id=resource_id,
            package=package,
            limit=limit,
            include_xml=include_xml,
            include_empty=include_empty,
        )
        return {
            "ok": bool(res.get("ok", True)),
            "outcome": res.get("outcome", "allowed"),
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": None,
        }

    def ui_tap(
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
        """Tap a UI element by selector or coordinates via ADB."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        res = _session_mod.ui_tap(
            self.adb,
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
        return {
            "ok": bool(res.get("ok", True)),
            "outcome": res.get("outcome", "not_found"),
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": None,
        }

    def ui_wait(
        self,
        *,
        text: str | None = None,
        text_contains: str | None = None,
        desc: str | None = None,
        resource_id: str | None = None,
        class_name: str | None = None,
        package: str | None = None,
        activity: str | None = None,
        timeout_s: float = 8.0,
    ) -> dict[str, Any]:
        """Wait for a UI element or foreground Activity via ADB."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        res = _session_mod.ui_wait(
            self.adb,
            text=text,
            text_contains=text_contains,
            desc=desc,
            resource_id=resource_id,
            class_name=class_name,
            package=package,
            activity=activity,
            timeout_s=timeout_s,
        )
        return {
            "ok": bool(res.get("ok", True)),
            "outcome": res.get("outcome", "timeout"),
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": None,
        }

    def ui_swipe(
        self,
        *,
        direction: str | None = None,
        x1: int | None = None,
        y1: int | None = None,
        x2: int | None = None,
        y2: int | None = None,
        duration_ms: int = 300,
    ) -> dict[str, Any]:
        """Perform a swipe gesture by direction or coordinates via ADB."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        res = _session_mod.ui_swipe(
            self.adb,
            direction=direction,
            x1=x1,
            y1=y1,
            x2=x2,
            y2=y2,
            duration_ms=duration_ms,
        )
        return {
            "ok": bool(res.get("ok", True)),
            "outcome": res.get("outcome", "allowed"),
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": None,
        }

    def ui_key(self, key: str | int) -> dict[str, Any]:
        """Send an Android keyevent via ADB."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        res = _session_mod.ui_key(self.adb, key)
        return {
            "ok": bool(res.get("ok", True)),
            "outcome": res.get("outcome", "allowed"),
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": None,
        }

    def ui_text(self, text: str) -> dict[str, Any]:
        """Type text into the focused UI field via ADB."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        res = _session_mod.ui_text(self.adb, text)
        return {
            "ok": bool(res.get("ok", True)),
            "outcome": res.get("outcome", "allowed"),
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": None,
        }

    def ui_screenshot(self, output_path: str | Path) -> dict[str, Any]:
        """Capture the current screen as a PNG and return a canonical result envelope."""
        t0 = time.monotonic()
        res = UiDriver(self.adb).screenshot(output_path)
        res["duration_ms"] = int((time.monotonic() - t0) * 1000)
        return res
