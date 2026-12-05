"""UIAutomator XML parser and guarded auto-confirmation helpers for install and permission prompts."""

from __future__ import annotations

import re
import time
import xml.etree.ElementTree as ET
from typing import Any

INSTALLER_ACTIVITY_MARKERS = (
    "PlayProtectDialogsActivity",
    "com.oplus.appdetail",
    "PackageParsingV2Activity",
    "com.miui.securitycenter",
    "com.android.packageinstaller",
    "com.google.android.packageinstaller",
    "com.samsung.android.packageinstaller",
    "com.vivo.appstore",
    "com.bbk.appstore",
    "com.huawei.appmarket",
    "com.hihonor.appmarket",
)

PERMISSION_DIALOG_MARKERS = (
    "GrantPermissionsActivity",
    "com.google.android.permissioncontroller",
    "com.android.permissioncontroller",
    "com.oplus.securitypermission",
    "com.miui.securitycenter",
    "com.lbe.security.miui",
    "com.coloros.securitypermission",
)

_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")

_AUTH_KEYWORDS = (
    "输入密码",
    "验证密码",
    "验证账号",
    "安全验证",
    "锁屏密码",
    "指纹验证",
    "密码",
    "password",
    "passcode",
    "verify your identity",
    "enter password",
    "enter pin",
    "unlock",
    "解锁",
    "屏幕已锁定",
)

# Phrases that identify an auth prompt as the secure lockscreen (PIN/password/pattern) rather
# than an account/identity check inside the installer.
_LOCKSCREEN_PHRASES = (
    "解锁",
    "锁屏",
    "数字密码",
    "指纹解锁",
    "图案",
    "unlock",
    "lockscreen",
    "keyguard",
    "enter pin",
    "passcode",
)

_NEGATIVE_KEYWORDS = (
    "取消",
    "拒绝",
    "禁止",
    "暂不",
    "不安装",
    "放弃",
    "关闭",
    "忽略",
    "cancel",
    "deny",
    "don't allow",
    "don't install",
    "do not install",
    "decline",
    "refuse",
    "close",
    "got it",
    "no thanks",
)

_INSTALL_CONFIRM_LABELS = (
    "继续安装",
    "仍然安装",
    "仍要安装",
    "允许本次安装",
    "单次安装",
    "仅安装本次",
    "安装",
    "允许",
    "install anyway",
    "continue installing",
    "continue",
    "install",
    "allow",
    "ok",
)

_INSTALL_CONFIRM_IDS = (
    "install_button",
    "btn_install",
    "confirm",
    "button1",
)

_INSTALL_EXPAND_LABELS = (
    "更多详情",
    "more details",
    "details",
)

_PERM_PRIMARY_IDS = (
    "permission_allow_foreground_only_button",
    "permission_allow_all_button",
    "permission_allow_button",
)

_PERM_PRIMARY_LABELS = (
    "仅在使用该应用时允许",
    "仅在使用中允许",
    "使用应用时允许",
    "使用应用时",
    "始终允许",
    "全部允许",
    "允许",
    "确定",
    "while using the app",
    "allow all",
    "allow",
)

_PERM_FALLBACK_IDS = ("permission_allow_one_time_button",)

_PERM_FALLBACK_LABELS = (
    "仅此一次",
    "only this time",
)


def parse_bounds(bounds: str) -> tuple[int, int, int, int] | None:
    """Parse Android UIAutomator ``[x1,y1][x2,y2]`` bounds string."""
    if not bounds:
        return None
    m = _BOUNDS_RE.search(bounds)
    if not m:
        return None
    x1, y1, x2, y2 = (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))
    if x2 <= x1 or y2 <= y1:
        return None
    return (x1, y1, x2, y2)


def _extract_xml(raw: str) -> str | None:
    if not raw:
        return None
    idx = raw.find("<?xml")
    if idx < 0:
        idx = raw.find("<hierarchy")
    if idx < 0:
        return None
    return raw[idx:].strip()


def _parse_tree(xml_text: str) -> tuple[ET.Element, dict[ET.Element, ET.Element]] | None:
    extracted = _extract_xml(xml_text)
    if not extracted:
        return None
    try:
        root = ET.fromstring(extracted)
    except ET.ParseError:
        return None
    parent_map = {child: parent for parent in root.iter() for child in parent}
    return root, parent_map


def _res_id_short(node: ET.Element) -> str:
    rid = node.attrib.get("resource-id", "").strip()
    if ":id/" in rid:
        return rid.split(":id/", 1)[1].lower()
    return rid.lower()


def _own_labels(node: ET.Element) -> list[str]:
    out: list[str] = []
    for key in ("text", "content-desc"):
        val = node.attrib.get(key, "").strip()
        if val:
            out.append(val)
    return out


def _subtree_labels(node: ET.Element) -> list[str]:
    out: list[str] = []
    for sub in node.iter("node"):
        out.extend(_own_labels(sub))
    return out


def _is_negative_node(node: ET.Element) -> bool:
    for lbl in _subtree_labels(node):
        low = lbl.lower()
        if low in _NEGATIVE_KEYWORDS or any(neg in low for neg in _NEGATIVE_KEYWORDS):
            return True
    return False


def _clickable_bounds_target(
    node: ET.Element, parent_map: dict[ET.Element, ET.Element]
) -> tuple[int, int, tuple[int, int, int, int]] | None:
    cur: ET.Element | None = node
    while cur is not None:
        if cur.attrib.get("enabled", "true").lower() == "false":
            return None
        if cur.attrib.get("clickable", "false").lower() == "true":
            b = parse_bounds(cur.attrib.get("bounds", ""))
            if b is not None:
                return ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2, b)
        cur = parent_map.get(cur)

    # Fallback: use the matched node's own bounds if enabled and valid
    if node.attrib.get("enabled", "true").lower() == "false":
        return None
    b = parse_bounds(node.attrib.get("bounds", ""))
    if b is not None:
        return ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2, b)
    return None


def detect_auth_blocker(xml_text: str) -> str | None:
    """Detect password, PIN, or account verification prompts that must NEVER be auto-tapped."""
    parsed = _parse_tree(xml_text)
    if parsed is None:
        return None
    root, _ = parsed
    for node in root.iter("node"):
        if node.attrib.get("password", "false").lower() == "true":
            return "Password input field detected in confirmation dialog"
        cls = node.attrib.get("class", "")
        if cls.endswith("EditText"):
            return f"Interactive text/credential field detected ({cls})"
        for lbl in _own_labels(node):
            low = lbl.lower()
            for kw in _AUTH_KEYWORDS:
                if kw == "pin":
                    if re.search(r"\bpin\b", low):
                        return f"Authentication keyword detected ({lbl!r})"
                elif kw in low:
                    return f"Authentication keyword detected ({lbl!r})"
    return None


def is_lockscreen_auth_reason(reason: str | None) -> bool:
    """True when an auth-blocker ``reason`` describes the secure lockscreen (PIN/pattern/password)."""
    if not reason:
        return False
    low = reason.lower()
    return any(phrase in low for phrase in _LOCKSCREEN_PHRASES)


def _build_match(
    node: ET.Element,
    parent_map: dict[ET.Element, ET.Element],
    *,
    step_kind: str,
) -> dict[str, Any] | None:
    coords = _clickable_bounds_target(node, parent_map)
    if coords is None:
        return None
    cx, cy, bounds = coords
    labels = _own_labels(node) or _subtree_labels(node)
    return {
        "x": cx,
        "y": cy,
        "bounds": bounds,
        "label": labels[0] if labels else _res_id_short(node),
        "resource_id": node.attrib.get("resource-id", ""),
        "step_kind": step_kind,
    }


def find_confirm_target(xml_text: str, *, kind: str) -> dict[str, Any] | None:
    """Locate the highest-priority confirmation button in a UIAutomator hierarchy dump."""
    if kind == "auto":
        return find_confirm_target(xml_text, kind="install") or find_confirm_target(
            xml_text, kind="permission"
        )
    parsed = _parse_tree(xml_text)
    if parsed is None:
        return None
    root, parent_map = parsed
    nodes = list(root.iter("node"))

    if kind == "install":
        # Priority 1: explicit positive text labels
        for wanted in _INSTALL_CONFIRM_LABELS:
            for node in nodes:
                if node.attrib.get("enabled", "true").lower() == "false":
                    continue
                if any(lbl.lower() == wanted for lbl in _own_labels(node)):
                    match = _build_match(node, parent_map, step_kind="confirm")
                    if match is not None:
                        return match
        # Priority 1b: known resource-ids that do not contain a negative label
        for rid in _INSTALL_CONFIRM_IDS:
            for node in nodes:
                if node.attrib.get("enabled", "true").lower() == "false":
                    continue
                if _res_id_short(node) == rid and not _is_negative_node(node):
                    match = _build_match(node, parent_map, step_kind="confirm")
                    if match is not None:
                        return match
        # Priority 2: multi-step reveal (e.g. Play Protect "More details")
        for wanted in _INSTALL_EXPAND_LABELS:
            for node in nodes:
                if node.attrib.get("enabled", "true").lower() == "false":
                    continue
                if any(lbl.lower() == wanted for lbl in _own_labels(node)):
                    match = _build_match(node, parent_map, step_kind="expand")
                    if match is not None:
                        return match
        return None

    if kind == "permission":
        for rid in _PERM_PRIMARY_IDS:
            for node in nodes:
                if node.attrib.get("enabled", "true").lower() == "false":
                    continue
                if _res_id_short(node) == rid and not _is_negative_node(node):
                    match = _build_match(node, parent_map, step_kind="confirm")
                    if match is not None:
                        return match
        for wanted in _PERM_PRIMARY_LABELS:
            for node in nodes:
                if node.attrib.get("enabled", "true").lower() == "false":
                    continue
                if any(lbl.lower() == wanted for lbl in _own_labels(node)):
                    match = _build_match(node, parent_map, step_kind="confirm")
                    if match is not None:
                        return match
        for rid in _PERM_FALLBACK_IDS:
            for node in nodes:
                if node.attrib.get("enabled", "true").lower() == "false":
                    continue
                if _res_id_short(node) == rid and not _is_negative_node(node):
                    match = _build_match(node, parent_map, step_kind="confirm")
                    if match is not None:
                        return match
        for wanted in _PERM_FALLBACK_LABELS:
            for node in nodes:
                if node.attrib.get("enabled", "true").lower() == "false":
                    continue
                if any(lbl.lower() == wanted for lbl in _own_labels(node)):
                    match = _build_match(node, parent_map, step_kind="confirm")
                    if match is not None:
                        return match
        return None

    raise ValueError(f"Unsupported confirmation UI kind: {kind!r}")


def try_auto_confirm_once(
    adb: Any,
    *,
    kind: str,
    last_tap: tuple[str, str, int, int, float] | None = None,
    cooldown_s: float = 1.5,
) -> dict[str, Any]:
    """Inspect top Activity + UI hierarchy and tap a safe confirmation button if present."""
    top = adb.top_activity()
    if not top:
        return {"status": "idle", "activity": top}

    if kind == "auto":
        if any(marker in top for marker in INSTALLER_ACTIVITY_MARKERS):
            effective_kind = "install"
        elif any(marker in top for marker in PERMISSION_DIALOG_MARKERS):
            effective_kind = "permission"
        else:
            return {"status": "idle", "activity": top}
    elif kind == "install":
        if not any(marker in top for marker in INSTALLER_ACTIVITY_MARKERS):
            return {"status": "idle", "activity": top}
        effective_kind = "install"
    elif kind == "permission":
        if not any(marker in top for marker in PERMISSION_DIALOG_MARKERS):
            return {"status": "idle", "activity": top}
        effective_kind = "permission"
    else:
        raise ValueError(f"Unsupported confirmation UI kind: {kind!r}")

    xml_text = adb.dump_ui_hierarchy()
    if not xml_text:
        return {"status": "empty_dump", "activity": top}

    blocker = detect_auth_blocker(xml_text)
    if blocker is not None:
        return {"status": "auth_required", "activity": top, "reason": blocker}

    target = find_confirm_target(xml_text, kind=effective_kind)
    if target is None:
        return {"status": "no_target", "activity": top}

    now = time.monotonic()
    label = str(target["label"])
    x = int(target["x"])
    y = int(target["y"])
    if last_tap is not None:
        prev_top, prev_label, prev_x, prev_y, prev_ts = last_tap
        if (
            prev_top == top
            and prev_label == label
            and prev_x == x
            and prev_y == y
            and (now - prev_ts) < cooldown_s
        ):
            return {"status": "cooldown", "activity": top, "x": x, "y": y, "label": label}

    adb.tap(x, y)
    return {
        "status": "tapped",
        "activity": top,
        "x": x,
        "y": y,
        "label": label,
        "resource_id": target.get("resource_id", ""),
        "step_kind": target.get("step_kind", "confirm"),
        "timestamp": now,
    }


def auto_confirm_ui(
    adb: Any,
    *,
    kind: str = "auto",
    timeout_s: float = 8.0,
    max_taps: int = 10,
) -> dict[str, Any]:
    """Wake screen/non-secure keyguard and auto-tap visible installer/permission confirm dialogs."""
    ensure_fn = getattr(adb, "ensure_screen_awake", None)
    if callable(ensure_fn):
        try:
            ensure_fn()
        except Exception:
            pass

    tapped_steps: list[dict[str, Any]] = []
    last_tap: tuple[str, str, int, int, float] | None = None
    last_status = "idle"
    idle_after_tap = 0
    deadline = time.monotonic() + max(0.5, float(timeout_s))

    while time.monotonic() < deadline and len(tapped_steps) < max_taps:
        try:
            res = try_auto_confirm_once(adb, kind=kind, last_tap=last_tap)
        except Exception:
            res = {"status": "error"}
        status = str(res.get("status") or "idle")
        last_status = status

        if status == "auth_required":
            locked = False
            locked_fn = getattr(adb, "is_screen_locked", None)
            if callable(locked_fn):
                try:
                    locked = bool(locked_fn())
                except Exception:
                    locked = False
            return {
                "ok": False,
                "outcome": "denied",
                "status": "auth_required",
                "activity": res.get("activity"),
                "reason": res.get("reason"),
                "tapped_steps": tapped_steps,
                "screen_locked": locked,
            }

        if status == "tapped":
            idle_after_tap = 0
            tapped_steps.append(
                {
                    "activity": res.get("activity"),
                    "label": res.get("label"),
                    "x": res.get("x"),
                    "y": res.get("y"),
                    "step_kind": res.get("step_kind"),
                }
            )
            last_tap = (
                str(res.get("activity") or ""),
                str(res.get("label") or ""),
                int(res["x"]),
                int(res["y"]),
                float(res["timestamp"]),
            )
            if len(tapped_steps) >= max_taps:
                break
        elif tapped_steps and status == "idle":
            idle_after_tap += 1
            if idle_after_tap >= 2:
                break
        else:
            idle_after_tap = 0

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.45, remaining))

    locked = False
    locked_fn = getattr(adb, "is_screen_locked", None)
    if callable(locked_fn):
        try:
            locked = bool(locked_fn())
        except Exception:
            locked = False

    if tapped_steps:
        return {
            "ok": True,
            "outcome": "allowed",
            "status": "confirmed",
            "tapped_steps": tapped_steps,
            "screen_locked": locked,
        }
    if last_status in {"no_target", "cooldown", "empty_dump"}:
        return {
            "ok": True,
            "outcome": "timeout",
            "status": "timeout",
            "tapped_steps": tapped_steps,
            "screen_locked": locked,
        }
    return {
        "ok": True,
        "outcome": "not_found",
        "status": "idle",
        "tapped_steps": tapped_steps,
        "screen_locked": locked,
    }
