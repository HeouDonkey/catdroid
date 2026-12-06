"""Package, App Info, permission-audit, and launcher demo step operations."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any

from catdroid.demo.ops.base import (
    DEFAULT_OPEN_SELECTORS,
    DEFAULT_PERMISSION_SELECTORS,
    DemoOp,
    StepContext,
    inspect_manifest_permissions,
    label_selectors,
    register_demo_op,
    validate_selector_list,
)


def _require_package(step: dict[str, Any], tag: str) -> list[str]:
    if not isinstance(step.get("package"), str) or not step["package"]:
        return [f"{tag}: package (string) is required"]
    return []


@register_demo_op
class ShowAppInfoOp(DemoOp):
    name = "show_app_info"
    description = "Open Android App Info settings for a package."
    required = ["package"]
    optional = {
        "dwell_s": {"type": "number", "default": 1.2},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "show_app_info", "package": "{{poc_package}}", "dwell_s": 1.2}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        return _require_package(step, tag)

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        pkg = step["package"]
        dwell = float(step.get("dwell_s", 1.2))
        details: dict[str, Any] = {"package": pkg}
        ctx.shell(
            f"am start -W --activity-clear-task -a android.settings.APPLICATION_DETAILS_SETTINGS "
            f"-d {shlex.quote(f'package:{pkg}')}",
            timeout=15.0,
        )
        details["app_info_visible"] = ctx.wait_for_app_info()
        ctx.sleep(max(0.0, dwell))
        return "passed", details


@register_demo_op
class ShowAppPermissionsOp(DemoOp):
    name = "show_app_permissions"
    description = (
        "Open App Info, navigate to Permissions, optionally gate allowed_permissions and black screen."
    )
    required = ["package"]
    optional = {
        "selectors": {"type": "array<string | selector>", "description": "Custom permission-entry selectors"},
        "allowed_permissions": {
            "type": "array<string>",
            "description": "Verify requested permissions stay within this allowlist",
        },
        "allow_os_auto_added": {
            "type": "boolean",
            "default": False,
            "description": (
                "Exempt permissions synthesized by the OS (present in dumpsys package but absent from APK "
                "AndroidManifest.xml) when comparing against allowed_permissions"
            ),
        },
        "check_black_screen": {"type": "boolean", "default": True},
        "allow_missing_permissions_entry": {"type": "boolean", "default": False},
        "info_dwell_s": {"type": "number", "default": 0.8},
        "perm_dwell_s": {"type": "number", "default": 1.5},
        "dwell_s": {"type": "number"},
        "capture": {"type": "boolean | string"},
    }
    example = {
        "op": "show_app_permissions",
        "package": "{{poc_package}}",
        "allowed_permissions": ["android.permission.INTERNET"],
        "allow_os_auto_added": True,
        "capture": "01_permissions",
    }

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        errs = _require_package(step, tag)
        if "selectors" in step:
            errs.extend(validate_selector_list(step.get("selectors"), f"{tag}.selectors"))
        if "allowed_permissions" in step:
            ap = step.get("allowed_permissions")
            if not isinstance(ap, list) or not all(isinstance(x, str) and x for x in ap):
                errs.append(f"{tag}: allowed_permissions must be an array of non-empty strings")
        for key in ("check_black_screen", "allow_missing_permissions_entry", "allow_os_auto_added"):
            if key in step and not isinstance(step.get(key), bool):
                errs.append(f"{tag}: {key} must be a boolean")
        return errs

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        pkg = step["package"]
        info_dwell = float(step.get("info_dwell_s", 0.8))
        perm_dwell = float(step.get("perm_dwell_s", 1.5))
        selectors = step.get("selectors") or DEFAULT_PERMISSION_SELECTORS
        check_black = bool(step.get("check_black_screen", True))
        allow_missing = bool(step.get("allow_missing_permissions_entry", False))
        details: dict[str, Any] = {"package": pkg}

        if "allowed_permissions" in step:
            meta = ctx.package_metadata.get(pkg)
            if meta is None or not isinstance(meta, dict):
                meta = {}
                ctx.package_metadata[pkg] = meta
            requested = meta.get("requested_permissions") or []
            if not requested:
                try:
                    raw = ctx.adb.dumpsys_package(pkg)
                    from catdroid.adb import parse_dumpsys_package

                    parsed_meta = parse_dumpsys_package(raw, pkg)
                    meta.update(parsed_meta)
                    requested = meta.get("requested_permissions") or []
                except Exception:
                    requested = []
            if "manifest_permissions" in meta:
                manifest_perms: list[str] | None = meta["manifest_permissions"]
            else:
                manifest_perms = inspect_manifest_permissions(ctx.adb, pkg)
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

        ctx.shell(
            f"am start -W --activity-clear-task -a android.settings.APPLICATION_DETAILS_SETTINGS "
            f"-d {shlex.quote(f'package:{pkg}')}",
            timeout=15.0,
        )
        details["app_info_visible"] = ctx.wait_for_app_info()
        ctx.sleep(max(0.0, info_dwell))
        tapped = ctx.tap_first_of(selectors, scroll=True, max_scrolls=3, wait_timeout_s=8.0)
        details["permission_entry_tapped"] = tapped is not None
        if tapped is None:
            if ctx.strict or not allow_missing:
                reason = (
                    "permission entry selector not found (strict mode)"
                    if (ctx.strict and allow_missing)
                    else "permission entry selector not found"
                )
                return "failed", {**details, "reason": reason}
            details["warning"] = (
                "Permission entry selector not found (continued via allow_missing_permissions_entry)."
            )
        else:
            details["permission_entry"] = {
                "selector": tapped["selector"],
                "text": tapped["match"].get("text"),
                "content_desc": tapped["match"].get("content_desc"),
            }
        ctx.sleep(max(0.0, perm_dwell))
        if check_black:
            cap_name = ctx.current_capture_name
            if cap_name:
                captured = ctx.capture(cap_name)
                details["_captured_in_handler"] = captured
                black = ctx.permissions_black(Path(captured["png"]))
            else:
                black = ctx.permissions_black()
            details["black_screen"] = black
            if black:
                black_warning = "Permissions screen appears black (possible FLAG_SECURE)."
                details["warning"] = (
                    f"{details['warning']} {black_warning}" if details.get("warning") else black_warning
                )
                if ctx.strict:
                    return "failed", {
                        **details,
                        "reason": "permissions screen appears black (possible FLAG_SECURE) and strict mode is enabled",
                    }
        return "passed", details


@register_demo_op
class LaunchFromAppInfoOp(DemoOp):
    name = "launch_from_app_info"
    description = "Tap the Open button in App Info (with optional monkey launcher fallback unless strict)."
    required = ["package"]
    optional = {
        "back_from_permissions": {"type": "boolean", "default": True},
        "open_selectors": {"type": "array<string | selector>"},
        "fallback_launcher": {"type": "boolean", "default": True},
        "force_stop_first": {"type": "boolean", "default": True},
        "dwell_s": {"type": "number", "default": 0.8},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "launch_from_app_info", "package": "{{poc_package}}", "back_from_permissions": True}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        errs = _require_package(step, tag)
        if "open_selectors" in step:
            errs.extend(validate_selector_list(step.get("open_selectors"), f"{tag}.open_selectors"))
        for key in ("back_from_permissions", "fallback_launcher", "force_stop_first"):
            if key in step and not isinstance(step.get(key), bool):
                errs.append(f"{tag}: {key} must be a boolean")
        return errs

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        pkg = step["package"]
        back_from_perm = bool(step.get("back_from_permissions", True))
        open_selectors = step.get("open_selectors") or DEFAULT_OPEN_SELECTORS
        fallback = False if ctx.strict else bool(step.get("fallback_launcher", True))
        force_stop = bool(step.get("force_stop_first", True))
        dwell = float(step.get("dwell_s", 0.8))
        details: dict[str, Any] = {"package": pkg}

        if force_stop:
            ctx.force_stop_clean(pkg)
        if back_from_perm:
            ctx.key("KEYCODE_BACK")
            ctx.sleep(0.35)

        launched = False
        tapped = ctx.tap_first_of(open_selectors, scroll=False, max_scrolls=0, wait_timeout_s=2.0)
        if tapped is not None:
            launched = True
            details["launch_method"] = "app_info_open"
            details["open_match"] = {
                "selector": tapped["selector"],
                "text": tapped["match"].get("text"),
                "content_desc": tapped["match"].get("content_desc"),
            }
        elif fallback:
            ctx.shell(f"monkey -p {shlex.quote(pkg)} -c android.intent.category.LAUNCHER 1", timeout=20.0)
            launched = True
            details["launch_method"] = "launcher_fallback"
            details["warning"] = "Open button not found on App Info; fell back to launcher_fallback (monkey)."

        if not launched:
            reason = (
                "open button not found on App Info (launcher fallback disabled by strict mode)"
                if ctx.strict
                else "open button not found on App Info and fallback disabled"
            )
            return "failed", {**details, "reason": reason}
        details["foreground"] = ctx.wait_for_package_foreground(pkg, timeout=6.0)
        if not details["foreground"]:
            return "failed", {**details, "reason": f"package {pkg} did not reach foreground"}
        ctx.sleep(max(0.0, dwell))
        return "passed", details


@register_demo_op
class LaunchFromHomeOp(DemoOp):
    name = "launch_from_home"
    description = "Swipe home launcher pages to tap an app icon (with optional launcher fallback unless strict)."
    required = ["package", "app_label"]
    optional = {
        "force_stop_first": {"type": "boolean", "default": True},
        "max_pages": {"type": "integer", "default": 6},
        "fallback_launcher": {"type": "boolean", "default": True},
        "dwell_s": {"type": "number", "default": 0.8},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "launch_from_home", "package": "{{poc_package}}", "app_label": "Target"}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        errs = _require_package(step, tag)
        al = step.get("app_label")
        if isinstance(al, list):
            if not al or not all(isinstance(x, str) and x for x in al):
                errs.append(f"{tag}: app_label must be a string or non-empty list of strings")
        elif not isinstance(al, str) or not al:
            errs.append(f"{tag}: app_label (string or list) is required")
        return errs

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        labels = step["app_label"]
        if isinstance(labels, str):
            labels = [labels]
        pkg = step["package"]
        force_stop = bool(step.get("force_stop_first", True))
        max_pages = int(step.get("max_pages", 6))
        fallback = False if ctx.strict else bool(step.get("fallback_launcher", True))
        dwell = float(step.get("dwell_s", 0.8))
        details: dict[str, Any] = {"package": pkg, "app_label": labels}
        sel_list = label_selectors(labels)

        if force_stop:
            ctx.force_stop_clean(pkg)
        ctx.key("KEYCODE_HOME")
        ctx.sleep(0.35)

        launched = False
        xml = ctx.adb.dump_ui_hierarchy()
        hit = ctx.find_match_in_xml(xml, sel_list)
        if hit is not None:
            cx, cy = hit["match"]["center"]
            ctx.tap_coords(int(cx), int(cy))
            launched = True
            details["launch_method"] = "launcher_home"
        else:
            for _ in range(max_pages):
                prev_xml = xml
                ctx.swipe("left")
                ctx.sleep(0.35)
                xml = ctx.adb.dump_ui_hierarchy()
                hit = ctx.find_match_in_xml(xml, sel_list)
                if hit is not None:
                    cx, cy = hit["match"]["center"]
                    ctx.tap_coords(int(cx), int(cy))
                    launched = True
                    details["launch_method"] = "launcher_page_swipe"
                    break
                if xml == prev_xml:
                    break
            if not launched and fallback:
                ctx.shell(f"monkey -p {shlex.quote(pkg)} -c android.intent.category.LAUNCHER 1", timeout=20.0)
                launched = True
                details["launch_method"] = "launcher_fallback"
                details["warning"] = (
                    "App icon not found on Home launcher; fell back to launcher_fallback (monkey)."
                )
        if not launched:
            reason = (
                "app icon not found (launcher fallback disabled by strict mode)"
                if ctx.strict
                else "app icon not found and fallback disabled"
            )
            return "failed", {**details, "reason": reason}
        details["foreground"] = ctx.wait_for_package_foreground(pkg, timeout=8.0)
        if not details["foreground"]:
            return "failed", {**details, "reason": f"package {pkg} did not reach foreground"}
        ctx.sleep(max(0.0, dwell))
        return "passed", details


@register_demo_op
class LaunchActivityOp(DemoOp):
    name = "launch_activity"
    description = "Launch a component, action, or default launcher activity via am start / monkey."
    required = ["package"]
    optional = {
        "activity": {"type": "string", "description": "Component or activity class name"},
        "action": {"type": "string", "description": "Intent action string"},
        "data_uri": {"type": "string", "description": "Intent data URI (-d)"},
        "extras": {"type": "object", "description": "String extras map (--es)"},
        "force_stop_first": {"type": "boolean", "default": False},
        "dwell_s": {"type": "number", "default": 0.8},
        "capture": {"type": "boolean | string"},
    }
    example = {"op": "launch_activity", "package": "{{poc_package}}", "activity": ".MainActivity"}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        errs = _require_package(step, tag)
        if "extras" in step and not isinstance(step.get("extras"), dict):
            errs.append(f"{tag}: extras must be an object")
        return errs

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        pkg = step["package"]
        force_stop = bool(step.get("force_stop_first", False))
        dwell = float(step.get("dwell_s", 0.8))
        details: dict[str, Any] = {"package": pkg}
        if force_stop:
            ctx.force_stop_clean(pkg)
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
            ctx.shell(f"monkey -p {shlex.quote(pkg)} -c android.intent.category.LAUNCHER 1", timeout=20.0)
            details["launch_method"] = "monkey"
            ctx.sleep(max(0.0, dwell))
            return "passed", details
        if step.get("data_uri"):
            cmd += ["-d", shlex.quote(str(step["data_uri"]))]
        for key, value in (step.get("extras") or {}).items():
            cmd += ["--es", shlex.quote(str(key)), shlex.quote(str(value))]
        ctx.adb.run(cmd, timeout=20.0)
        ctx.sleep(max(0.0, dwell))
        return "passed", details
