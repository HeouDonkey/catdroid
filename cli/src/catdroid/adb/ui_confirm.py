"""UIAutomator XML parser and guarded auto-confirmation helpers for install and permission prompts."""

from __future__ import annotations

import math
import re
import time
import xml.etree.ElementTree as ET
from typing import Any

from catdroid.adb.ui_hierarchy import _extract_xml, _parse_tree, _res_id_short, parse_bounds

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

_STRONG_INSTALL_CONFIRM_LABELS = (
    "继续安装",
    "仍然安装",
    "仍要安装",
    "允许本次安装",
    "单次安装",
    "仅安装本次",
    "install anyway",
    "continue installing",
)

_GENERIC_INSTALL_CONFIRM_LABELS = (
    "安装",
    "允许",
    "continue",
    "install",
    "allow",
    "ok",
)

_INSTALL_CONFIRM_LABELS = _STRONG_INSTALL_CONFIRM_LABELS + _GENERIC_INSTALL_CONFIRM_LABELS

_INLINE_INSTALL_CONFIRM_PHRASES = (
    "继续安装",
    "仍然安装",
    "仍要安装",
    "install anyway",
)

_INLINE_NEGATIVE_PREFIXES = ("不", "勿", "停", "禁", "拒", "暂不", "取消", "no ", "not ", "don't ", "do not ")

_RECOMMENDATION_SECTION_HEADERS = (
    "大家还喜欢",
    "猜你喜欢",
    "相关推荐",
    "应用推荐",
    "热门应用",
    "推荐应用",
    "recommended for you",
    "you may also like",
)

_RECOMMENDATION_RESOURCE_IDS = frozenset({
    "suggest_a_scroll_layout",
    "recommend_card_title_layout",
    "install_done_suggest_a_title",
    "install_done_suggest_a",
    "tv_recommend",
    "iv_recommend",
})

_RECOMMENDATION_RESOURCE_MARKERS = (
    "recommend",
    "guess_like",
    "app_recommend",
    "suggest_a",
)

_AD_RESOURCE_RE = re.compile(r"(?:^|[_-])ad(?:$|[_-])")

_INSTALL_ANCHOR_PHRASES = (
    "取消安装",
    "开发者身份未验证",
    "继续安装",
    "仍然安装",
    "仍要安装",
    "允许本次安装",
    "install anyway",
    "continue installing",
)

_CONTAINER_STOP_RESOURCE_IDS = frozenset({
    "action_bar_root",
    "content",
    "view_id_contentview",
    "root_layout",
    "content_layout",
    "nsv_content",
})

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

_INSTALL_PREREQ_CHECKBOX_IDS = frozenset({
    "checkbox_risk_aware",
    "cb_risk_aware",
    "risk_checkbox",
})

_INSTALL_PREREQ_CHECKBOX_LABELS = (
    "已知悉应用风险",
    "已了解风险",
    "我已知晓风险",
    "i understand the risks",
    "acknowledge risk",
)

_PERM_PRIMARY_IDS = (
    "permission_allow_foreground_only_button",
    "permission_allow_all_button",
    "permission_allow_button",
)

_PERM_PRIMARY_LABELS = (
    "仅在使用该应用时允许",
    "仅在使用应用期间",
    "仅在使用中允许",
    "使用应用时允许",
    "使用应用时",
    "始终允许",
    "全部允许",
    "允许",
    "确定",
    "while using the app",
    "allow all the time",
    "always allow",
    "allow all",
    "allow",
)

_PERM_FALLBACK_IDS = ("permission_allow_one_time_button",)

_PERM_FALLBACK_LABELS = (
    "仅此一次",
    "only this time",
)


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


def _is_recommendation_resource_id(res_id_short: str) -> bool:
    low = res_id_short.lower()
    if not low:
        return False
    if low in _RECOMMENDATION_RESOURCE_IDS:
        return True
    if any(marker in low for marker in _RECOMMENDATION_RESOURCE_MARKERS):
        return True
    return bool(_AD_RESOURCE_RE.search(low))


def _subtree_contains_install_anchor(node: ET.Element) -> bool:
    for lbl in _subtree_labels(node):
        low = lbl.lower()
        if any(anchor in low for anchor in _INSTALL_ANCHOR_PHRASES):
            return True
    return False


def _add_subtree(target_set: set[ET.Element], root_node: ET.Element) -> None:
    for sub in root_node.iter("node"):
        target_set.add(sub)


def _excluded_recommendation_nodes(
    root: ET.Element, parent_map: dict[ET.Element, ET.Element]
) -> set[ET.Element]:
    excluded: set[ET.Element] = set()
    root_bounds = parse_bounds(root.attrib.get("bounds", ""))
    if root_bounds is None:
        for child in root:
            root_bounds = parse_bounds(child.attrib.get("bounds", ""))
            if root_bounds is not None:
                break
    root_height = (root_bounds[3] - root_bounds[1]) if root_bounds is not None else 0

    for node in root.iter("node"):
        if node in excluded:
            continue
        if _is_recommendation_resource_id(_res_id_short(node)):
            _add_subtree(excluded, node)
            continue

        own_lower = [lbl.lower() for lbl in _own_labels(node)]
        if not any(
            lbl == hdr or hdr in lbl
            for lbl in own_lower
            for hdr in _RECOMMENDATION_SECTION_HEADERS
        ):
            continue

        best_container: ET.Element | None = None
        cur: ET.Element | None = parent_map.get(node)
        while cur is not None and cur is not root:
            if cur.attrib.get("class", "").endswith("ScrollView"):
                break
            if _res_id_short(cur).lower() in _CONTAINER_STOP_RESOURCE_IDS:
                break
            if _subtree_contains_install_anchor(cur):
                break
            b = parse_bounds(cur.attrib.get("bounds", ""))
            if b is not None and root_height > 0 and (b[3] - b[1]) > 0.70 * root_height:
                break
            best_container = cur
            cur = parent_map.get(cur)

        _add_subtree(excluded, best_container if best_container is not None else node)

    return excluded


def _visual_text_units(text: str) -> float:
    units = 0.0
    for ch in text:
        if ch.isspace():
            units += 0.30
        elif ord(ch) < 0x1100:
            units += 0.52
        else:
            units += 1.0
    return units


def _estimate_inline_phrase_coords(
    bounds: tuple[int, int, int, int],
    full_text: str,
    start_idx: int,
    end_idx: int,
) -> tuple[int, int]:
    x1, y1, x2, y2 = bounds
    width = max(1, x2 - x1)
    height = max(1, y2 - y1)
    total_units = max(1.0, _visual_text_units(full_text))

    # Estimate line count from physical aspect ratio (line_height ~= 1.32 * fullwidth glyph width).
    lines_est = max(1, int(math.ceil(math.sqrt((total_units * height * 0.76) / width))))
    # Single short line height sanity check (avoid over-splitting compact controls).
    if height / lines_est < 22 and lines_est > 1:
        lines_est = max(1, height // 22)

    line_height = height / lines_est
    units_per_line = max(1.0, width / max(1.0, line_height * 0.76))
    mid_units = _visual_text_units(full_text[:start_idx]) + 0.5 * _visual_text_units(
        full_text[start_idx:end_idx]
    )

    line_idx = min(lines_est - 1, max(0, int(mid_units // units_per_line)))
    pos_in_line = mid_units - line_idx * units_per_line
    x_frac = min(0.95, max(0.05, pos_in_line / units_per_line))
    y_frac = min(0.95, max(0.05, (line_idx + 0.5) / lines_est))

    cx = int(round(x1 + x_frac * width))
    cy = int(round(y1 + y_frac * height))
    margin_x = min(8, width // 4)
    margin_y = min(8, height // 4)
    cx = min(x2 - margin_x, max(x1 + margin_x, cx))
    cy = min(y2 - margin_y, max(y1 + margin_y, cy))
    return cx, cy


def _match_inline_install_phrase(
    node: ET.Element,
    parent_map: dict[ET.Element, ET.Element],
    phrase: str,
) -> dict[str, Any] | None:
    if _is_negative_node(node):
        return None
    for raw in _own_labels(node):
        low = raw.lower()
        idx = low.rfind(phrase)
        if idx < 0:
            continue
        prefix = low[max(0, idx - 6) : idx]
        if any(prefix.endswith(neg) for neg in _INLINE_NEGATIVE_PREFIXES):
            continue
        end_idx = idx + len(phrase)
        match = _build_match(node, parent_map, step_kind="confirm")
        if match is None:
            continue
        match["label"] = raw[idx:end_idx]
        if len(raw) > len(phrase):
            own_bounds = parse_bounds(node.attrib.get("bounds", ""))
            if own_bounds is not None:
                cx, cy = _estimate_inline_phrase_coords(own_bounds, raw, idx, end_idx)
                match["x"] = cx
                match["y"] = cy
                match["bounds"] = own_bounds
        return match
    return None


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


def _find_unchecked_install_prereq(
    nodes: list[ET.Element],
    parent_map: dict[ET.Element, ET.Element],
    excluded_ads: set[ET.Element],
) -> dict[str, Any] | None:
    for node in nodes:
        if node in excluded_ads or node.attrib.get("enabled", "true").lower() == "false":
            continue
        if node.attrib.get("checkable", "false").lower() != "true":
            continue
        if node.attrib.get("checked", "false").lower() == "true":
            continue
        rid = _res_id_short(node).lower()
        labels = [lbl.lower() for lbl in _own_labels(node)]
        is_known_risk_cb = rid in _INSTALL_PREREQ_CHECKBOX_IDS or any(
            wanted in lbl
            for lbl in labels
            for wanted in _INSTALL_PREREQ_CHECKBOX_LABELS
        )
        if not is_known_risk_cb or _is_negative_node(node):
            continue
        match = _build_match(node, parent_map, step_kind="check")
        if match is not None:
            return match
    return None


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
        excluded_ads = _excluded_recommendation_nodes(root, parent_map)
        confirm_match: dict[str, Any] | None = None
        # Priority 1: strong explicit positive labels (e.g. 继续安装 / 仍然安装)
        for wanted in _STRONG_INSTALL_CONFIRM_LABELS:
            for node in nodes:
                if node in excluded_ads or node.attrib.get("enabled", "true").lower() == "false":
                    continue
                if any(lbl.lower() == wanted for lbl in _own_labels(node)):
                    match = _build_match(node, parent_map, step_kind="confirm")
                    if match is not None:
                        confirm_match = match
                        break
            if confirm_match is not None:
                break
        # Priority 1a: inline ClickableSpan confirm phrase inside disclaimer TextView
        if confirm_match is None:
            for phrase in _INLINE_INSTALL_CONFIRM_PHRASES:
                for node in nodes:
                    if node in excluded_ads or node.attrib.get("enabled", "true").lower() == "false":
                        continue
                    match = _match_inline_install_phrase(node, parent_map, phrase)
                    if match is not None:
                        confirm_match = match
                        break
                if confirm_match is not None:
                    break
        # Priority 1b: generic positive labels (never from recommendation/ad cards)
        if confirm_match is None:
            for wanted in _GENERIC_INSTALL_CONFIRM_LABELS:
                for node in nodes:
                    if node in excluded_ads or node.attrib.get("enabled", "true").lower() == "false":
                        continue
                    if any(lbl.lower() == wanted for lbl in _own_labels(node)):
                        match = _build_match(node, parent_map, step_kind="confirm")
                        if match is not None:
                            confirm_match = match
                            break
                if confirm_match is not None:
                    break
        # Priority 1c: known resource-ids that are neither ads nor negative buttons
        if confirm_match is None:
            for rid in _INSTALL_CONFIRM_IDS:
                for node in nodes:
                    if node in excluded_ads or node.attrib.get("enabled", "true").lower() == "false":
                        continue
                    if _res_id_short(node) == rid and not _is_negative_node(node):
                        match = _build_match(node, parent_map, step_kind="confirm")
                        if match is not None:
                            confirm_match = match
                            break
                if confirm_match is not None:
                    break
        if confirm_match is not None:
            prereq = _find_unchecked_install_prereq(nodes, parent_map, excluded_ads)
            if prereq is not None:
                return prereq
            return confirm_match
        # Priority 2: multi-step reveal (e.g. Play Protect "More details")
        for wanted in _INSTALL_EXPAND_LABELS:
            for node in nodes:
                if node in excluded_ads or node.attrib.get("enabled", "true").lower() == "false":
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


def _is_permission_activity_name(top: str) -> bool:
    if any(marker in top for marker in PERMISSION_DIALOG_MARKERS):
        return True
    low = top.lower()
    return "permission" in low or "grantperm" in low


def _xml_looks_like_permission_dialog(xml_text: str) -> bool:
    """Detect runtime permission dialogs generically by AOSP IDs or allow+deny button structure."""
    if not xml_text or detect_auth_blocker(xml_text) is not None:
        return False
    low_xml = xml_text.lower()
    if "permission_allow_" in low_xml or "permission_deny_" in low_xml:
        return True
    parsed = _parse_tree(xml_text)
    if parsed is None:
        return False
    root, _ = parsed
    all_labels: list[str] = []
    for node in root.iter("node"):
        all_labels.extend(lbl.lower() for lbl in _own_labels(node))
    positive = {lbl.lower() for lbl in (*_PERM_PRIMARY_LABELS, *_PERM_FALLBACK_LABELS)}
    has_pos = any(lbl in positive for lbl in all_labels)
    has_neg = any(
        lbl in _NEGATIVE_KEYWORDS or any(neg in lbl for neg in _NEGATIVE_KEYWORDS)
        for lbl in all_labels
    )
    return has_pos and has_neg


def try_auto_confirm_once(
    adb: Any,
    *,
    kind: str,
    last_tap: tuple[str, str, int, int, float] | None = None,
    cooldown_s: float = 1.5,
    allow_generic_xml_fallback: bool = False,
    probe_pkg: str | None = None,
) -> dict[str, Any]:
    """Inspect top Activity + UI hierarchy and tap a safe confirmation button if present."""
    top = adb.top_activity()
    if not top:
        return {"status": "idle", "activity": top}

    xml_text: str | None = None
    if kind == "auto":
        if any(marker in top for marker in INSTALLER_ACTIVITY_MARKERS):
            effective_kind = "install"
        elif _is_permission_activity_name(top):
            effective_kind = "permission"
        else:
            return {"status": "idle", "activity": top}
    elif kind == "install":
        if not any(marker in top for marker in INSTALLER_ACTIVITY_MARKERS):
            return {"status": "idle", "activity": top}
        effective_kind = "install"
    elif kind == "permission":
        if _is_permission_activity_name(top):
            effective_kind = "permission"
        elif (
            allow_generic_xml_fallback
            and not (probe_pkg and top.startswith(f"{probe_pkg}/"))
        ):
            xml_text = adb.dump_ui_hierarchy()
            if not _xml_looks_like_permission_dialog(xml_text):
                return {"status": "idle", "activity": top}
            effective_kind = "permission"
        else:
            return {"status": "idle", "activity": top}
    else:
        raise ValueError(f"Unsupported confirmation UI kind: {kind!r}")

    if xml_text is None:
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
