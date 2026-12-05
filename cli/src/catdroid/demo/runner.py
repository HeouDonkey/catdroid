"""Deterministic ADB demo runner: drive a device through a declarative JSON scenario.

The runner reuses :mod:`catdroid.adb.ui_actions` for UIAutomator parsing/selection and
:mod:`catdroid.demo.recorder` for screen recording, screenshots, and show-touches state. The
offline validation/serialization path is :func:`validate_demo_scenario`; :func:`run_demo_scenario`
drives a real (or fake) ``AdbClient``-like object.
"""

from __future__ import annotations

import os
import re
import shlex
import tempfile
import time
from pathlib import Path
from typing import Any

from catdroid.adb.ui_actions import find_ui_nodes, parse_ui_nodes
from catdroid.demo.recorder import (
    ScreenRecorder,
    ShowTouchesScope,
    capture_screenshot,
    compute_video_size,
    png_mostly_black,
)
from catdroid.demo.scenario import (
    SELECTOR_KEYS,
    apply_scenario_variables,
    load_scenario_file,
    validate_scenario,
)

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

_STATUS_ERROR_CODES = {
    "blocked_device_locked": "ERR_DEVICE_LOCKED",
    "blocked_unlock_failed": "ERR_UNLOCK_FAILED",
    "blocked_environment": "ERR_ENVIRONMENT_BLOCKED",
    "blocked_recording_failed": "ERR_RECORDING_FAILED",
    "invalid_variables": "ERR_INVALID_VARIABLES",
    "invalid_scenario": "ERR_INVALID_SCENARIO",
    "recording_invalid": "ERR_RECORDING_INVALID",
    "failed": "ERR_DEMO_STEP_FAILED",
}


def _coerce_scenario(scenario_or_path: Any) -> dict[str, Any]:
    if isinstance(scenario_or_path, (str, Path)):
        return load_scenario_file(scenario_or_path)
    if isinstance(scenario_or_path, dict):
        return scenario_or_path
    raise ValueError("scenario must be a dict or a path to a JSON file")


def _resolve_output_dir(value: str | Path | None) -> Path:
    return Path(value).resolve() if value else (Path.cwd() / "catdroid-demo-out").resolve()


def _artifact_path(path: Path, output_dir: Path) -> str:
    """Return a POSIX path relative to ``output_dir`` when inside it, else the string path."""
    try:
        return path.resolve().relative_to(output_dir.resolve()).as_posix()
    except ValueError:
        return str(path)


def _inspect_manifest_permissions(adb: Any, pkg: str) -> list[str] | None:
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


def _resolve_and_validate(
    scenario_or_path: Any,
    var_overrides: list[str] | None,
) -> tuple[dict[str, Any], dict[str, str], list[str], list[str]]:
    scenario = _coerce_scenario(scenario_or_path)
    resolved, variables, unresolved = apply_scenario_variables(scenario, var_overrides)
    errors: list[str] = []
    if unresolved:
        errors.append(f"unresolved placeholder(s): {', '.join(unresolved)}")
    errors.extend(validate_scenario(resolved))
    return resolved, variables, unresolved, errors


def _envelope(
    trace: dict[str, Any],
    *,
    serial: str | None,
    t0: float,
    ok: bool = True,
) -> dict[str, Any]:
    if trace.get("status") == "blocked_environment":
        outcome = "environment_blocked"
    else:
        outcome = "allowed" if trace.get("passed") else "denied"
    error: dict[str, Any] | None = None
    if not trace.get("passed"):
        code = _STATUS_ERROR_CODES.get(trace.get("status"), "ERR_DEMO_FAILED")
        message = (trace.get("errors") or ["demo failed"])[0]
        error = {"code": code, "message": message}
    return {
        "ok": ok,
        "outcome": outcome,
        "serial": serial,
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "data": trace,
        "error": error,
    }


def validate_demo_scenario(
    scenario_or_path: Any,
    *,
    var_overrides: list[str] | None = None,
) -> dict[str, Any]:
    """Validate a scenario offline (no ADB), returning a canonical result envelope."""
    try:
        resolved, variables, unresolved, errors = _resolve_and_validate(scenario_or_path, var_overrides)
    except ValueError as exc:
        return {
            "ok": False,
            "outcome": "denied",
            "data": {"valid": False, "variables": {}, "steps": 0, "unresolved": [], "errors": [str(exc)]},
            "error": {"code": "ERR_INVALID_SCENARIO", "message": str(exc)},
        }
    valid = not errors
    return {
        "ok": valid,
        "outcome": "allowed" if valid else "denied",
        "data": {
            "valid": valid,
            "variables": variables,
            "steps": len(resolved.get("steps", [])) if isinstance(resolved.get("steps"), list) else 0,
            "unresolved": unresolved,
            "errors": errors,
        },
        "error": None if valid else {"code": "ERR_INVALID_SCENARIO", "message": "; ".join(errors)},
    }


def run_demo_scenario(
    adb: Any,
    scenario_or_path: Any,
    *,
    output_dir: str | Path | None = None,
    video_path: str | Path | None = None,
    var_overrides: list[str] | None = None,
    dry_run: bool = False,
    no_record: bool = False,
    max_size_mb: int = 18,
    unlock_pin_file: str | Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Resolve/validate a scenario, then run it on ``adb`` (or return a plan for ``dry_run``)."""
    t0 = time.monotonic()
    serial = getattr(adb, "serial", None)
    try:
        resolved, variables, unresolved, errors = _resolve_and_validate(scenario_or_path, var_overrides)
    except ValueError as exc:
        return _envelope(
            {
                "passed": False,
                "status": "invalid_scenario",
                "serial": serial,
                "errors": [str(exc)],
                "steps": [],
                "variables": {},
            },
            serial=serial,
            t0=t0,
            ok=False,
        )

    if unresolved:
        return _envelope(
            {
                "passed": False,
                "status": "invalid_variables",
                "serial": serial,
                "errors": [f"unresolved placeholder(s): {', '.join(unresolved)}"],
                "steps": [],
                "variables": variables,
            },
            serial=serial,
            t0=t0,
            ok=False,
        )
    if errors:
        return _envelope(
            {
                "passed": False,
                "status": "invalid_scenario",
                "serial": serial,
                "errors": errors,
                "steps": [],
                "variables": variables,
            },
            serial=serial,
            t0=t0,
            ok=False,
        )

    out_dir = _resolve_output_dir(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    effective_strict = bool(strict or resolved.get("strict", False))

    if dry_run:
        plan = [
            {"index": i, "op": step.get("op"), "step": step}
            for i, step in enumerate(resolved.get("steps", []))
        ]
        return _envelope(
            {
                "passed": True,
                "status": "dry_run",
                "strict": effective_strict,
                "serial": serial,
                "output_dir": str(out_dir),
                "steps_planned": len(plan),
                "plan": plan,
                "variables": variables,
            },
            serial=serial,
            t0=t0,
        )

    video = Path(video_path).resolve() if video_path else None
    if video:
        video.parent.mkdir(parents=True, exist_ok=True)

    runner = DemoRunner(
        adb,
        resolved,
        out_dir,
        video_path=video,
        no_record=no_record,
        max_size_mb=max_size_mb,
        variables=variables,
        unlock_pin_file=unlock_pin_file,
        strict=effective_strict,
    )
    trace = runner.run()
    return _envelope(trace, serial=serial, t0=t0)


class DemoRunner:
    """Drive a device through a scenario, recording video and emitting a JSON trace."""

    def __init__(
        self,
        adb: Any,
        scenario: dict[str, Any],
        output_dir: str | Path,
        *,
        video_path: str | Path | None = None,
        no_record: bool = False,
        max_size_mb: int = 18,
        variables: dict[str, str] | None = None,
        unlock_pin_file: str | Path | None = None,
        strict: bool = False,
    ) -> None:
        self.adb = adb
        self.scenario = scenario
        self.output_dir = Path(output_dir)
        self.video_path = Path(video_path) if video_path else None
        self.no_record = no_record
        self.max_size_mb = max_size_mb
        self.variables = dict(variables or {})
        self.unlock_pin_file = unlock_pin_file
        self.strict = bool(strict or scenario.get("strict", False))
        self.screen_w = 1080
        self.screen_h = 2400
        self.t0 = time.monotonic()
        self.recorder: ScreenRecorder | None = None
        self._show_touches: ShowTouchesScope | None = None
        self.package_metadata: dict[str, Any] = {}
        self._current_capture_name: str | None = None

    # -- low-level device primitives -------------------------------------

    def _shell(self, command: str, *, timeout: float = 15.0) -> Any:
        return self.adb.shell(command, timeout=timeout)

    def _is_locked(self) -> bool:
        try:
            return bool(self.adb.is_screen_locked())
        except Exception:
            return False

    def _tap_coords(self, x: int, y: int) -> None:
        self.adb.tap(int(x), int(y))
        time.sleep(0.15)

    def _key(self, key: Any) -> None:
        self.adb.keyevent(key)

    def _swipe(self, direction: str, distance_ratio: float = 0.5, duration_ms: int = 350) -> None:
        w, h = self.screen_w, self.screen_h
        d = min(1.0, max(0.0, float(distance_ratio)))
        if direction == "up":
            x1, y1, x2, y2 = w // 2, int(h * (0.5 + d / 2)), w // 2, int(h * (0.5 - d / 2))
        elif direction == "down":
            x1, y1, x2, y2 = w // 2, int(h * (0.5 - d / 2)), w // 2, int(h * (0.5 + d / 2))
        elif direction == "left":
            x1, y1, x2, y2 = int(w * (0.5 + d / 2)), h // 2, int(w * (0.5 - d / 2)), h // 2
        elif direction == "right":
            x1, y1, x2, y2 = int(w * (0.5 - d / 2)), h // 2, int(w * (0.5 + d / 2)), h // 2
        else:
            raise ValueError(f"unsupported swipe direction: {direction!r}")
        dur = max(50, min(int(duration_ms), 5000))
        self.adb.swipe(int(x1), int(y1), int(x2), int(y2), dur)
        time.sleep(0.15)

    def _input_text(self, text: str) -> None:
        self.adb.input_text(text)

    def _hide_keyboard_if_shown(self) -> bool:
        try:
            cp = self._shell("dumpsys input_method", timeout=8.0)
            if re.search(r"mInputShown\s*=\s*true", cp.stdout or "", re.IGNORECASE):
                self._key("BACK")
                return True
        except Exception:
            pass
        return False

    def _clear_field(self, hint_len: int) -> None:
        n = max(1, min(64, int(hint_len) + 8))
        self._shell(
            f"input keyevent KEYCODE_MOVE_END; i=0; while [ $i -lt {n} ]; "
            "do input keyevent KEYCODE_DEL; i=$((i+1)); done",
            timeout=15.0,
        )

    def _capture(self, name: str) -> dict[str, str]:
        png_path = self.output_dir / f"{name}.png"
        xml_path = self.output_dir / f"{name}.xml"
        capture_screenshot(self.adb, png_path)
        try:
            xml_text = self.adb.dump_ui_hierarchy()
        except Exception:
            xml_text = ""
        xml_path.write_text(xml_text or "", encoding="utf-8")
        return {
            "png": _artifact_path(png_path, self.output_dir),
            "xml": _artifact_path(xml_path, self.output_dir),
        }

    def _permissions_black(self, png_path: str | Path | None = None) -> bool | None:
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

    # -- selector matching ----------------------------------------------

    def _normalize_selector(self, selector: Any) -> dict[str, Any]:
        if isinstance(selector, str):
            return {"text": selector}
        return dict(selector)

    def _find_match_in_xml(self, xml: str, selectors: list[Any]) -> dict[str, Any] | None:
        norm = [self._normalize_selector(s) for s in selectors if s]
        if not norm or not xml:
            return None
        nodes = parse_ui_nodes(xml)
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

    def _tap_first_of(
        self,
        selectors: list[Any],
        *,
        scroll: bool = False,
        max_scrolls: int = 3,
        wait_timeout_s: float = 6.0,
    ) -> dict[str, Any] | None:
        norm = [self._normalize_selector(s) for s in selectors if s]
        if not norm:
            return None
        deadline = time.monotonic() + max(0.0, float(wait_timeout_s))
        scrolls = 0
        max_swipes = max(0, int(max_scrolls)) if scroll else 0
        swipe_not_before = time.monotonic() + (
            min(1.0, max(0.0, float(wait_timeout_s))) if max_swipes > 0 else 0.0
        )
        prev_xml: str | None = None
        while True:
            xml = self.adb.dump_ui_hierarchy()
            hit = self._find_match_in_xml(xml, norm)
            if hit is not None:
                target = hit["match"]
                self._tap_coords(int(target["center"][0]), int(target["center"][1]))
                return {"selector": hit["selector"], "match": target, "scrolled": scrolls}
            now = time.monotonic()
            if scrolls < max_swipes and now >= swipe_not_before:
                if prev_xml is not None and xml == prev_xml:
                    break
                prev_xml = xml
                self._swipe("up")
                scrolls += 1
                time.sleep(0.25)
                continue
            if now >= deadline and (scrolls >= max_swipes or now >= swipe_not_before):
                break
            sleep_s = (deadline - now) if deadline > now else (swipe_not_before - now)
            time.sleep(min(0.2, max(0.05, sleep_s)))
        return None

    def _label_selectors(self, labels: list[str]) -> list[dict[str, str]]:
        selectors: list[dict[str, str]] = []
        for label in labels:
            selectors.append({"text": label})
            selectors.append({"desc": label})
        return selectors

    def _wait_for_app_info(self, timeout_s: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            act = self.adb.top_activity() or ""
            if any(m in act.lower() for m in _APP_INFO_MARKERS):
                return True
            time.sleep(0.2)
        return False

    def _wait_for_package_foreground(self, pkg: str, timeout: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            act = self.adb.top_activity() or ""
            if pkg in act:
                return True
            nodes = parse_ui_nodes(self.adb.dump_ui_hierarchy())
            if any(n.get("package") == pkg for n in nodes):
                return True
            time.sleep(0.2)
        return False

    def _force_stop_clean(self, pkg: str) -> list[str]:
        self._shell(f"am force-stop {shlex.quote(pkg)}", timeout=10.0)
        removed: list[str] = []
        cp = self._shell("dumpsys activity activities | grep -E 'Task\\{'", timeout=8.0)
        out = getattr(cp, "stdout", None)
        if isinstance(out, str) and out:
            seen: set[str] = set()
            pattern = re.compile(rf"Task\{{[^}}]*#(\d+)\b[^}}]*:{re.escape(pkg)}(?:[\s}}])")
            for m in pattern.finditer(out):
                tid = m.group(1)
                if tid not in seen:
                    seen.add(tid)
                    self._shell(f"am stack remove {shlex.quote(tid)}", timeout=8.0)
                    removed.append(tid)
        return removed

    # -- operations ------------------------------------------------------

    def _op_show_app_info(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        pkg = step["package"]
        dwell = float(step.get("dwell_s", 1.2))
        details: dict[str, Any] = {"package": pkg}
        self._shell(
            f"am start -W --activity-clear-task -a android.settings.APPLICATION_DETAILS_SETTINGS "
            f"-d {shlex.quote(f'package:{pkg}')}",
            timeout=15.0,
        )
        details["app_info_visible"] = self._wait_for_app_info()
        time.sleep(max(0.0, dwell))
        return "passed", details

    def _op_show_app_permissions(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        pkg = step["package"]
        info_dwell = float(step.get("info_dwell_s", 0.8))
        perm_dwell = float(step.get("perm_dwell_s", 1.5))
        selectors = step.get("selectors") or DEFAULT_PERMISSION_SELECTORS
        check_black = bool(step.get("check_black_screen", True))
        allow_missing = bool(step.get("allow_missing_permissions_entry", False))
        details: dict[str, Any] = {"package": pkg}

        if "allowed_permissions" in step:
            meta = self.package_metadata.get(pkg)
            if meta is None or not isinstance(meta, dict):
                meta = {}
                self.package_metadata[pkg] = meta
            requested = meta.get("requested_permissions") or []
            if not requested:
                try:
                    raw = self.adb.dumpsys_package(pkg)
                    from catdroid.adb import parse_dumpsys_package

                    parsed_meta = parse_dumpsys_package(raw, pkg)
                    meta.update(parsed_meta)
                    requested = meta.get("requested_permissions") or []
                except Exception:
                    requested = []
            if "manifest_permissions" in meta:
                manifest_perms: list[str] | None = meta["manifest_permissions"]
            else:
                manifest_perms = _inspect_manifest_permissions(self.adb, pkg)
                if manifest_perms is not None:
                    meta["manifest_permissions"] = manifest_perms

            filtered_requested = [
                p for p in requested if not p.endswith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")
            ]
            allowed = {str(p) for p in step["allowed_permissions"]}
            allow_os_auto_added = bool(step.get("allow_os_auto_added", False))
            os_auto_added = (
                sorted(set(filtered_requested) - set(manifest_perms))
                if manifest_perms is not None
                else []
            )
            if manifest_perms is not None:
                meta["os_auto_added_permissions"] = os_auto_added
            details["requested_permissions"] = filtered_requested
            details["allowed_permissions"] = sorted(allowed)
            details["manifest_permissions"] = manifest_perms
            details["os_auto_added_permissions"] = os_auto_added

            if manifest_perms is not None:
                unexpected_manifest = sorted(set(manifest_perms) - allowed)
                unexpected_os_auto_added = sorted(set(os_auto_added) - allowed)
                if allow_os_auto_added:
                    unexpected = unexpected_manifest
                    if unexpected_os_auto_added:
                        details["exempted_os_auto_added_permissions"] = unexpected_os_auto_added
                        details["note"] = (
                            "OS auto-added permission(s) not declared in APK manifest "
                            f"(allowed via allow_os_auto_added): {', '.join(unexpected_os_auto_added)}"
                        )
                else:
                    unexpected = sorted(set(unexpected_manifest) | set(unexpected_os_auto_added))
                if unexpected:
                    if not unexpected_manifest and unexpected_os_auto_added:
                        reason = (
                            "OS auto-added permission(s) beyond allowed_permissions "
                            f"(not in APK manifest): {', '.join(unexpected_os_auto_added)} "
                            "(add to allowed_permissions or set allow_os_auto_added: true)"
                        )
                    else:
                        reason = f"package declares permissions beyond allowed_permissions: {', '.join(unexpected)}"
                    return "failed", {
                        **details,
                        "unexpected_permissions": unexpected,
                        "unexpected_manifest_permissions": unexpected_manifest,
                        "unexpected_os_auto_added_permissions": unexpected_os_auto_added,
                        "reason": reason,
                    }
            else:
                unexpected = sorted(set(filtered_requested) - allowed)
                if unexpected:
                    reason = f"package declares permissions beyond allowed_permissions: {', '.join(unexpected)}"
                    if allow_os_auto_added:
                        reason += " (APK manifest unavailable; could not verify OS auto-added permissions)"
                    return "failed", {
                        **details,
                        "unexpected_permissions": unexpected,
                        "reason": reason,
                    }

        self._shell(
            f"am start -W --activity-clear-task -a android.settings.APPLICATION_DETAILS_SETTINGS "
            f"-d {shlex.quote(f'package:{pkg}')}",
            timeout=15.0,
        )
        details["app_info_visible"] = self._wait_for_app_info()
        time.sleep(max(0.0, info_dwell))
        tapped = self._tap_first_of(selectors, scroll=True, max_scrolls=3, wait_timeout_s=8.0)
        details["permission_entry_tapped"] = tapped is not None
        if tapped is None:
            if self.strict or not allow_missing:
                reason = (
                    "permission entry selector not found (strict mode)"
                    if (self.strict and allow_missing)
                    else "permission entry selector not found"
                )
                return "failed", {**details, "reason": reason}
            details["warning"] = "Permission entry selector not found (continued via allow_missing_permissions_entry)."
        else:
            details["permission_entry"] = {
                "selector": tapped["selector"],
                "text": tapped["match"].get("text"),
                "content_desc": tapped["match"].get("content_desc"),
            }
        time.sleep(max(0.0, perm_dwell))
        if check_black:
            cap_name = self._current_capture_name
            if cap_name:
                captured = self._capture(cap_name)
                details["_captured_in_handler"] = captured
                black = self._permissions_black(Path(captured["png"]))
            else:
                black = self._permissions_black()
            details["black_screen"] = black
            if black:
                black_warning = "Permissions screen appears black (possible FLAG_SECURE)."
                details["warning"] = (
                    f"{details['warning']} {black_warning}" if details.get("warning") else black_warning
                )
                if self.strict:
                    return "failed", {
                        **details,
                        "reason": "permissions screen appears black (possible FLAG_SECURE) and strict mode is enabled",
                    }
        return "passed", details

    def _op_launch_from_app_info(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        pkg = step["package"]
        back_from_perm = bool(step.get("back_from_permissions", True))
        open_selectors = step.get("open_selectors") or DEFAULT_OPEN_SELECTORS
        fallback = False if self.strict else bool(step.get("fallback_launcher", True))
        force_stop = bool(step.get("force_stop_first", True))
        dwell = float(step.get("dwell_s", 0.8))
        details: dict[str, Any] = {"package": pkg}

        if force_stop:
            self._force_stop_clean(pkg)
        if back_from_perm:
            self._key("KEYCODE_BACK")
            time.sleep(0.35)

        launched = False
        tapped = self._tap_first_of(open_selectors, scroll=False, max_scrolls=0, wait_timeout_s=2.0)
        if tapped is not None:
            launched = True
            details["launch_method"] = "app_info_open"
            details["open_match"] = {
                "selector": tapped["selector"],
                "text": tapped["match"].get("text"),
                "content_desc": tapped["match"].get("content_desc"),
            }
        elif fallback:
            self._shell(f"monkey -p {shlex.quote(pkg)} -c android.intent.category.LAUNCHER 1", timeout=20.0)
            launched = True
            details["launch_method"] = "launcher_fallback"
            details["warning"] = "Open button not found on App Info; fell back to launcher_fallback (monkey)."

        if not launched:
            reason = (
                "open button not found on App Info (launcher fallback disabled by strict mode)"
                if self.strict
                else "open button not found on App Info and fallback disabled"
            )
            return "failed", {**details, "reason": reason}
        details["foreground"] = self._wait_for_package_foreground(pkg, timeout=6.0)
        if not details["foreground"]:
            return "failed", {**details, "reason": f"package {pkg} did not reach foreground"}
        time.sleep(max(0.0, dwell))
        return "passed", details

    def _op_launch_from_home(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        labels = step["app_label"]
        if isinstance(labels, str):
            labels = [labels]
        pkg = step["package"]
        force_stop = bool(step.get("force_stop_first", True))
        max_pages = int(step.get("max_pages", 6))
        fallback = False if self.strict else bool(step.get("fallback_launcher", True))
        dwell = float(step.get("dwell_s", 0.8))
        details: dict[str, Any] = {"package": pkg, "app_label": labels}
        label_selectors = self._label_selectors(labels)

        if force_stop:
            self._force_stop_clean(pkg)
        self._key("KEYCODE_HOME")
        time.sleep(0.35)

        launched = False
        xml = self.adb.dump_ui_hierarchy()
        hit = self._find_match_in_xml(xml, label_selectors)
        if hit is not None:
            cx, cy = hit["match"]["center"]
            self._tap_coords(int(cx), int(cy))
            launched = True
            details["launch_method"] = "launcher_home"
        else:
            for _ in range(max_pages):
                prev_xml = xml
                self._swipe("left")
                time.sleep(0.35)
                xml = self.adb.dump_ui_hierarchy()
                hit = self._find_match_in_xml(xml, label_selectors)
                if hit is not None:
                    cx, cy = hit["match"]["center"]
                    self._tap_coords(int(cx), int(cy))
                    launched = True
                    details["launch_method"] = "launcher_page_swipe"
                    break
                if xml == prev_xml:
                    break
            if not launched and fallback:
                self._shell(f"monkey -p {shlex.quote(pkg)} -c android.intent.category.LAUNCHER 1", timeout=20.0)
                launched = True
                details["launch_method"] = "launcher_fallback"
                details["warning"] = "App icon not found on Home launcher; fell back to launcher_fallback (monkey)."
        if not launched:
            reason = (
                "app icon not found (launcher fallback disabled by strict mode)"
                if self.strict
                else "app icon not found and fallback disabled"
            )
            return "failed", {**details, "reason": reason}
        details["foreground"] = self._wait_for_package_foreground(pkg, timeout=8.0)
        if not details["foreground"]:
            return "failed", {**details, "reason": f"package {pkg} did not reach foreground"}
        time.sleep(max(0.0, dwell))
        return "passed", details

    def _op_launch_activity(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        pkg = step["package"]
        force_stop = bool(step.get("force_stop_first", False))
        dwell = float(step.get("dwell_s", 0.8))
        details: dict[str, Any] = {"package": pkg}
        if force_stop:
            self._force_stop_clean(pkg)
        activity = step.get("activity")
        action = step.get("action")
        if activity:
            component = activity if "/" in activity else f"{pkg}/{activity}"
            cmd = ["shell", "am", "start", "-n", shlex.quote(component)]
            details["component"] = component
        elif action:
            cmd = ["shell", "am", "start", "-a", shlex.quote(action), "-p", shlex.quote(pkg)]
            details["action"] = action
        else:
            self._shell(f"monkey -p {shlex.quote(pkg)} -c android.intent.category.LAUNCHER 1", timeout=20.0)
            details["launch_method"] = "monkey"
            time.sleep(max(0.0, dwell))
            return "passed", details
        if step.get("data_uri"):
            cmd += ["-d", shlex.quote(str(step["data_uri"]))]
        for key, value in (step.get("extras") or {}).items():
            cmd += ["--es", shlex.quote(str(key)), shlex.quote(str(value))]
        self.adb.run(cmd, timeout=20.0)
        time.sleep(max(0.0, dwell))
        return "passed", details

    def _op_tap(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        sel = {k: step[k] for k in SELECTOR_KEYS if k in step}
        wait = float(step.get("wait_timeout_s", 6.0))
        scroll = bool(step.get("scroll", False))
        max_scrolls = int(step.get("max_scrolls", 3))
        optional = bool(step.get("optional", False))
        dwell = float(step.get("dwell_s", 0.4))
        target = self._tap_first_of([sel], scroll=scroll, max_scrolls=max_scrolls, wait_timeout_s=wait)
        time.sleep(max(0.0, dwell))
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

    def _op_input(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        text = step["text"]
        clear = bool(step.get("clear", True))
        hide_kb = bool(step.get("hide_keyboard", True))
        dwell = float(step.get("dwell_s", 0.3))
        details: dict[str, Any] = {"length": len(text)}
        sel = step.get("selector")
        if sel:
            target = self._tap_first_of(
                [self._normalize_selector(sel)], scroll=True, max_scrolls=3, wait_timeout_s=6.0
            )
            details["focus_tapped"] = target is not None
            if target is None:
                return "failed", {"reason": "input selector not found", "selector": sel}
        if clear:
            self._clear_field(len(text))
        self._input_text(text)
        if hide_kb:
            details["keyboard_hidden"] = self._hide_keyboard_if_shown()
        time.sleep(max(0.0, dwell))
        return "passed", details

    def _op_wait(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        sel = {k: step[k] for k in SELECTOR_KEYS if k in step} or None
        activity = step.get("activity")
        timeout = float(step.get("timeout_s", 8.0))
        dwell = float(step.get("dwell_s", 1.0))
        res = self._wait_for_selector(sel, activity, timeout)
        time.sleep(max(0.0, dwell))
        if res.get("found"):
            return "passed", res
        return "failed", {"reason": "selector/activity not visible before timeout", **res}

    def _wait_for_selector(
        self,
        selector: dict[str, Any] | None,
        activity: str | None = None,
        timeout_s: float = 8.0,
    ) -> dict[str, Any]:
        has_sel = bool(selector)
        act_filter = activity.strip().lower() if activity and activity.strip() else None
        deadline = time.monotonic() + max(0.2, float(timeout_s))
        last_activity: str | None = None
        while True:
            last_activity = self.adb.top_activity()
            act_ok = act_filter is None or (
                last_activity is not None and act_filter in last_activity.lower()
            )
            matched: dict[str, Any] | None = None
            if act_ok and has_sel:
                nodes = parse_ui_nodes(self.adb.dump_ui_hierarchy())
                idx = int(selector.get("index", 0))
                match_args = {k: v for k, v in selector.items() if k != "index"}
                matches = find_ui_nodes(
                    nodes, desc_exact=True, resource_id_suffix=True, **match_args
                )
                if len(matches) > idx:
                    matched = matches[idx]
            if act_ok and (not has_sel or matched is not None):
                return {"found": True, "activity": last_activity, "match": matched}
            if time.monotonic() >= deadline:
                return {"found": False, "activity": last_activity}
            time.sleep(0.2)

    def _op_swipe(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        direction = step["direction"]
        distance_ratio = float(step.get("distance_ratio", 0.5))
        duration_ms = int(step.get("duration_ms", 350))
        repeat = int(step.get("repeat", 1))
        dwell = float(step.get("dwell_s", 0.8))
        for _ in range(max(1, repeat)):
            self._swipe(direction, distance_ratio, duration_ms)
            time.sleep(0.15)
        time.sleep(max(0.0, dwell))
        return "passed", {"direction": direction, "repeat": repeat}

    def _op_key(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        self._key(step["key"])
        time.sleep(max(0.0, float(step.get("dwell_s", 0.5))))
        return "passed", {"key": str(step["key"])}

    def _op_sleep(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        seconds = float(step["seconds"])
        time.sleep(max(0.0, seconds))
        return "passed", {"seconds": seconds, "reason": step.get("reason")}

    def _op_capture_evidence(self, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        name = step["name"]
        files = self._capture(name)
        return "passed", files

    _HANDLERS = {
        "show_app_info": _op_show_app_info,
        "show_app_permissions": _op_show_app_permissions,
        "launch_from_app_info": _op_launch_from_app_info,
        "launch_from_home": _op_launch_from_home,
        "launch_activity": _op_launch_activity,
        "tap": _op_tap,
        "input": _op_input,
        "wait_text": _op_wait,
        "assert_visible": _op_wait,
        "swipe": _op_swipe,
        "key": _op_key,
        "sleep": _op_sleep,
        "capture_evidence": _op_capture_evidence,
    }

    # -- orchestration ---------------------------------------------------

    def _run_step(self, index: int, step: dict[str, Any]) -> dict[str, Any]:
        op = step["op"]
        t_start = time.monotonic() - self.t0
        cap = step.get("capture")
        cap_name = cap if isinstance(cap, str) else (f"step_{index:02d}_{op}" if cap else None)
        self._current_capture_name = cap_name
        try:
            handler = self._HANDLERS[op]
            status, details = handler(self, step)
            t_end = time.monotonic() - self.t0
            precaptured = details.pop("_captured_in_handler", None) if isinstance(details, dict) else None
            result: dict[str, Any] = {
                "index": index,
                "op": op,
                "status": status,
                "t_start_s": round(t_start, 3),
                "t_end_s": round(t_end, 3),
                "details": details,
            }
            if cap_name:
                if precaptured:
                    result["capture"] = precaptured
                else:
                    try:
                        result["capture"] = self._capture(cap_name)
                    except Exception as exc:
                        result["capture_error"] = f"{type(exc).__name__}: {exc}"
            return result
        except Exception as exc:
            t_end = time.monotonic() - self.t0
            return {
                "index": index,
                "op": op,
                "status": "error",
                "t_start_s": round(t_start, 3),
                "t_end_s": round(t_end, 3),
                "error": f"{type(exc).__name__}: {exc}",
            }
        finally:
            self._current_capture_name = None

    def _collect_package_metadata(self) -> dict[str, Any]:
        from catdroid.adb import parse_dumpsys_package

        pkgs: list[str] = []
        seen: set[str] = set()
        for step in self.scenario.get("steps", []):
            pkg = step.get("package")
            if isinstance(pkg, str) and pkg and pkg not in seen:
                seen.add(pkg)
                pkgs.append(pkg)
        result: dict[str, Any] = {}
        for pkg in pkgs:
            try:
                raw = self.adb.dumpsys_package(pkg)
                meta = parse_dumpsys_package(raw, pkg)
            except Exception as exc:
                result[pkg] = {"error": f"{type(exc).__name__}: {exc}"}
                continue
            manifest_perms = _inspect_manifest_permissions(self.adb, pkg)
            if manifest_perms is not None:
                meta["manifest_permissions"] = manifest_perms
                filtered_req = [
                    p
                    for p in (meta.get("requested_permissions") or [])
                    if not p.endswith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")
                ]
                meta["os_auto_added_permissions"] = sorted(set(filtered_req) - set(manifest_perms))
            result[pkg] = meta
        return result

    def _query_screen_size(self) -> tuple[int, int]:
        try:
            cp = self._shell("wm size", timeout=8.0)
        except Exception:
            return 1080, 2400
        text = cp.stdout or ""
        m = re.search(r"Override size:\s*(\d+)x(\d+)", text)
        if m:
            return int(m.group(1)), int(m.group(2))
        m = re.search(r"Physical size:\s*(\d+)x(\d+)", text)
        if m:
            return int(m.group(1)), int(m.group(2))
        return 1080, 2400

    def _dismiss_usb_dialog(self) -> bool:
        try:
            xml = self.adb.dump_ui_hierarchy()
        except Exception:
            return False
        if not xml:
            return False
        nodes = parse_ui_nodes(xml)
        has_usb_title = any(
            n.get("package") == "com.android.systemui"
            and any(tok in str(n.get("text") or "") for tok in ("USB 用于", "Use USB for"))
            for n in nodes
        )
        if not has_usb_title:
            return False
        for label in ("取消", "Cancel"):
            matches = find_ui_nodes(
                nodes, text=label, package="com.android.systemui", desc_exact=True, resource_id_suffix=True
            )
            tappable = [m for m in matches if m.get("center") is not None]
            if tappable:
                cx, cy = tappable[0]["center"]
                try:
                    self.adb.tap(int(cx), int(cy))
                except Exception:
                    continue
                time.sleep(0.3)
                return True
        return False

    def _cleanup(self, result: dict[str, Any]) -> None:
        if self.recorder is not None:
            try:
                video_path = self.video_path or (
                    self.output_dir / Path(self.recorder.remote).name
                )
                result["video"] = self.recorder.stop(
                    video_path,
                    max_size_mb=self.max_size_mb,
                    write_sha256_in=self.output_dir / "video-sha256.txt",
                )
                if isinstance(result.get("video"), dict) and result["video"].get("path"):
                    result["video"]["path"] = _artifact_path(
                        Path(result["video"]["path"]), self.output_dir
                    )
            except Exception as exc:
                result["video"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            if not result["video"].get("ok"):
                if result.get("passed"):
                    result["passed"] = False
                    result["status"] = "recording_invalid"
                err_msg = (
                    result["video"].get("error")
                    or (result["video"].get("ffprobe") or {}).get("error")
                    or "recorded video failed ffprobe validation"
                )
                result.setdefault("errors", []).append(err_msg)
        if self._show_touches is not None:
            try:
                self._show_touches.__exit__(None, None, None)
            except Exception:
                pass
        try:
            self._write_outputs(result)
        except Exception as exc:
            result.setdefault("errors", []).append(f"output write failed: {type(exc).__name__}: {exc}")

    def _write_outputs(self, result: dict[str, Any]) -> None:
        import json

        (self.output_dir / "demo-trace.json").write_text(
            json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    def run(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "passed": False,
            "status": "failed",
            "strict": self.strict,
            "serial": getattr(self.adb, "serial", None),
            "output_dir": str(self.output_dir),
            "video": None,
            "steps": [],
            "warnings": [],
            "errors": [],
            "variables": self.variables,
        }
        try:
            try:
                self.adb.ensure_screen_awake()
            except Exception:
                pass

            if self._is_locked():
                unlocked = False
                unlock_res: dict[str, Any] | None = None
                unlock_err: str | None = None
                if self.unlock_pin_file and hasattr(self.adb, "unlock_device"):
                    try:
                        raw_unlock = self.adb.unlock_device(self.unlock_pin_file)
                        if isinstance(raw_unlock, dict):
                            unlock_res = raw_unlock
                        unlocked = (
                            bool((unlock_res or {}).get("unlocked", True))
                            and not bool((unlock_res or {}).get("still_locked", False))
                            and not self._is_locked()
                        )
                    except Exception as exc:
                        unlock_err = str(exc)
                        unlocked = False
                if not unlocked:
                    if self.unlock_pin_file:
                        detail_reason = (
                            (unlock_res or {}).get("reason")
                            or unlock_err
                            or "device remained locked after unlock attempt"
                        )
                        is_env_blocked = bool((unlock_res or {}).get("environment_blocked")) or (
                            not bool((unlock_res or {}).get("attempted"))
                            and (unlock_res or {}).get("blocker")
                            in ("aod_or_dozing", "screen_asleep", "anti_mistouch")
                        )
                        result["status"] = "blocked_environment" if is_env_blocked else "blocked_unlock_failed"
                        if unlock_res is not None:
                            result["unlock"] = unlock_res
                        prefix = (
                            "device environment blocked before unlock"
                            if is_env_blocked
                            else "failed to unlock device with --unlock-pin-file"
                        )
                        result["errors"] = [f"{prefix}: {detail_reason}"]
                    else:
                        result["status"] = "blocked_device_locked"
                        result["errors"] = [
                            "device screen is locked by a secure lockscreen (PIN/pattern/password); "
                            "unlock it manually or provide --unlock-pin-file and retry"
                        ]
                    return result

            result["screen"] = {"dismissed_usb_dialog": self._dismiss_usb_dialog()}
            size = self._query_screen_size()
            self.screen_w, self.screen_h = size
            result["screen"]["size"] = {"width": self.screen_w, "height": self.screen_h}

            self.package_metadata = self._collect_package_metadata()
            result["packages"] = self.package_metadata

            video_size = compute_video_size(
                self.screen_w, self.screen_h, self.scenario.get("video_size")
            )
            result["screen"]["video_size"] = {"width": video_size[0], "height": video_size[1]}

            if self.scenario.get("show_touches", True) and not self.no_record:
                self._show_touches = ShowTouchesScope(self.adb)
                self._show_touches.__enter__()

            self.t0 = time.monotonic()
            if not self.no_record:
                remote = f"/sdcard/catdroid-demo-{int(time.time())}.mp4"
                recorder = ScreenRecorder(self.adb)
                rec = recorder.start(
                    remote,
                    size=video_size,
                    bit_rate=int(self.scenario.get("bit_rate", 4000000)),
                    time_limit_s=int(self.scenario.get("time_limit_s", 120)),
                )
                if rec.get("failed"):
                    result["status"] = "blocked_recording_failed"
                    result["errors"] = ["screenrecord failed to start"]
                    return result
                self.recorder = recorder

            for index, step in enumerate(self.scenario.get("steps", [])):
                step_result = self._run_step(index, step)
                result["steps"].append(step_result)
                step_details = step_result.get("details")
                if isinstance(step_details, dict) and step_details.get("warning"):
                    result["warnings"].append(
                        f"step {index} ({step.get('op')}): {step_details['warning']}"
                    )
                if step_result.get("capture_error"):
                    result["warnings"].append(
                        f"step {index} ({step.get('op')}): capture_error: {step_result['capture_error']}"
                    )
                if step_result["status"] in ("failed", "error"):
                    result["passed"] = False
                    result["status"] = "failed"
                    reason = step_result.get("error") or (
                        (step_result.get("details") or {}).get("reason", "")
                    )
                    result["errors"].append(
                        f"step {index} ({step.get('op')}) {step_result['status']}: {reason}"
                    )
                    return result

            result["passed"] = True
            result["status"] = "passed_with_warnings" if result["warnings"] else "passed"
            return result
        finally:
            self._cleanup(result)
