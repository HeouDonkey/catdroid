"""Deterministic ADB demo runner dispatching steps through the :data:`DEMO_OPS` plugin registry."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from catdroid.adb.ui_hierarchy import find_ui_nodes, parse_ui_nodes
from catdroid.demo.ops import (
    DEFAULT_OPEN_SELECTORS,
    DEFAULT_PERMISSION_SELECTORS,
    DEMO_OPS,
    StepContext,
    artifact_path as _artifact_path,
    inspect_manifest_permissions as _inspect_manifest_permissions,
)
from catdroid.demo.recorder import (
    ScreenRecorder,
    ShowTouchesScope,
    compute_video_size,
)
from catdroid.demo.scenario import (
    apply_scenario_variables,
    load_scenario_file,
    validate_scenario,
)

__all__ = [
    "DEFAULT_OPEN_SELECTORS",
    "DEFAULT_PERMISSION_SELECTORS",
    "DemoRunner",
    "_artifact_path",
    "_inspect_manifest_permissions",
    "run_demo_scenario",
    "validate_demo_scenario",
]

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
        self.ctx = StepContext(adb=adb, output_dir=self.output_dir, strict=self.strict)

    def _run_step(self, index: int, step: dict[str, Any]) -> dict[str, Any]:
        op = step["op"]
        t_start = time.monotonic() - self.t0
        cap = step.get("capture")
        cap_name = cap if isinstance(cap, str) else (f"step_{index:02d}_{op}" if cap else None)
        self.ctx.screen_size = (self.screen_w, self.screen_h)
        self.ctx.package_metadata = self.package_metadata
        self.ctx.current_capture_name = cap_name
        try:
            handler = DEMO_OPS.require(op)
            status, details = handler.run(self.ctx, step)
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
                        result["capture"] = self.ctx.capture(cap_name)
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
            self.ctx.current_capture_name = None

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
            cp = self.adb.shell("wm size", timeout=8.0)
        except Exception:
            return 1080, 2400
        text = cp.stdout or ""
        m = re.search(r"Override size:\s*(\d+)x(\d+)", text) or re.search(
            r"Physical size:\s*(\d+)x(\d+)", text
        )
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

    def _unlock_if_locked(self, result: dict[str, Any]) -> bool:
        """Unlock screen if locked; returns True when ready to proceed, False after writing error state."""
        if not self.ctx.is_locked():
            return True
        unlocked = False
        unlock_res: dict[str, Any] | None = None
        unlock_err: str | None = None
        pin_file = self.unlock_pin_file
        if not pin_file and hasattr(self.adb, "resolve_unlock_pin_file"):
            try:
                pin_file = self.adb.resolve_unlock_pin_file()
            except Exception:
                pin_file = None
        if pin_file and hasattr(self.adb, "unlock_device"):
            try:
                raw_unlock = self.adb.unlock_device(pin_file)
                if isinstance(raw_unlock, dict):
                    unlock_res = raw_unlock
                unlocked = (
                    bool((unlock_res or {}).get("unlocked", True))
                    and not bool((unlock_res or {}).get("still_locked", False))
                    and not self.ctx.is_locked()
                )
            except Exception as exc:
                unlock_err = str(exc)
                unlocked = False
        if unlocked:
            return True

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

            if not self._unlock_if_locked(result):
                return result

            result["screen"] = {"dismissed_usb_dialog": self._dismiss_usb_dialog()}
            self.screen_w, self.screen_h = self._query_screen_size()
            self.ctx.screen_size = (self.screen_w, self.screen_h)
            result["screen"]["size"] = {"width": self.screen_w, "height": self.screen_h}

            self.package_metadata = self._collect_package_metadata()
            self.ctx.package_metadata = self.package_metadata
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
