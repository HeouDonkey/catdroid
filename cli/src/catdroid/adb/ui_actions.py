"""General ADB UI inspection, selector-based tapping, scrolling, waiting, and input helpers."""

from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from typing import Any

from catdroid.adb.ui_confirm import _parse_tree, _res_id_short, parse_bounds


def _screen_size_from_xml(xml_text: str | None) -> tuple[int, int]:
    if xml_text:
        parsed = _parse_tree(xml_text)
        if parsed is not None:
            root, _ = parsed
            max_x = 0
            max_y = 0
            for node in root.iter("node"):
                b = parse_bounds(node.attrib.get("bounds", ""))
                if b is not None:
                    max_x = max(max_x, b[2])
                    max_y = max(max_y, b[3])
            if max_x >= 200 and max_y >= 200:
                return max_x, max_y
    return 1080, 2400


def _ensure_awake(adb: Any) -> None:
    ensure_fn = getattr(adb, "ensure_screen_awake", None)
    if callable(ensure_fn):
        try:
            ensure_fn()
        except Exception:
            pass


_CONTAINER_CLASS_SUFFIXES = (
    "RecyclerView",
    "ListView",
    "ScrollView",
    "NestedScrollView",
    "HorizontalScrollView",
    "WebView",
    "ViewPager",
    "ViewPager2",
)
_MAX_ANCESTOR_SCREEN_FRACTION = 0.60


def _screen_area_from_root(root: ET.Element) -> int:
    max_x = 0
    max_y = 0
    for node in root.iter("node"):
        b = parse_bounds(node.attrib.get("bounds", ""))
        if b is not None:
            max_x = max(max_x, b[2])
            max_y = max(max_y, b[3])
    return max(0, max_x) * max(0, max_y)


def _is_container_ancestor(node: ET.Element, screen_area: int) -> bool:
    if node.attrib.get("scrollable", "false").lower() == "true":
        return True
    cls = node.attrib.get("class", "")
    if any(cls == c or cls.endswith(f".{c}") for c in _CONTAINER_CLASS_SUFFIXES):
        return True
    b = parse_bounds(node.attrib.get("bounds", ""))
    if b is not None and screen_area > 0:
        if (b[2] - b[0]) * (b[3] - b[1]) > _MAX_ANCESTOR_SCREEN_FRACTION * screen_area:
            return True
    return False


def _resolve_tap_target(
    node: ET.Element, parent_map: dict[ET.Element, ET.Element], screen_area: int
) -> tuple[int, int, tuple[int, int, int, int]] | None:
    """Resolve (center, bounds) for a node, inheriting from a clickable ancestor only when sane.

    A label inside a clickable item row should inherit the row's bounds so the tap lands on the row.
    But when the node itself is clickable, or when a clickable ancestor is a scrollable container
    (RecyclerView/ListView/ScrollView/WebView/...) or covers most of the screen, keep the node's
    own bounds when they are usable.
    """
    cur: ET.Element | None = node
    while cur is not None:
        if cur.attrib.get("enabled", "true").lower() == "false":
            return None
        cur = parent_map.get(cur)

    own = parse_bounds(node.attrib.get("bounds", ""))
    if own is not None and node.attrib.get("clickable", "false").lower() == "true":
        return ((own[0] + own[2]) // 2, (own[1] + own[3]) // 2, own)

    cur = parent_map.get(node)
    while cur is not None:
        if cur.attrib.get("clickable", "false").lower() == "true":
            if own is not None and _is_container_ancestor(cur, screen_area):
                return ((own[0] + own[2]) // 2, (own[1] + own[3]) // 2, own)
            b = parse_bounds(cur.attrib.get("bounds", ""))
            if b is not None:
                return ((b[0] + b[2]) // 2, (b[1] + b[3]) // 2, b)
        cur = parent_map.get(cur)

    if own is not None:
        return ((own[0] + own[2]) // 2, (own[1] + own[3]) // 2, own)
    return None


def parse_ui_nodes(xml_text: str) -> list[dict[str, Any]]:
    """Parse UIAutomator hierarchy XML into flat normalized node dictionaries."""
    parsed = _parse_tree(xml_text)
    if parsed is None:
        return []
    root, parent_map = parsed
    screen_area = _screen_area_from_root(root)
    nodes: list[dict[str, Any]] = []
    for idx, node in enumerate(root.iter("node")):
        bounds = parse_bounds(node.attrib.get("bounds", ""))
        enabled = node.attrib.get("enabled", "true").lower() != "false"
        coords = _resolve_tap_target(node, parent_map, screen_area)
        if coords is not None:
            center: list[int] | None = [int(coords[0]), int(coords[1])]
            tap_bounds: list[int] | None = list(coords[2])
        else:
            center = None
            tap_bounds = None

        nodes.append(
            {
                "index": idx,
                "text": node.attrib.get("text", ""),
                "content_desc": node.attrib.get("content-desc", ""),
                "resource_id": node.attrib.get("resource-id", ""),
                "resource_id_short": _res_id_short(node),
                "class": node.attrib.get("class", ""),
                "package": node.attrib.get("package", ""),
                "clickable": node.attrib.get("clickable", "false").lower() == "true",
                "enabled": enabled,
                "checked": node.attrib.get("checked", "false").lower() == "true",
                "selected": node.attrib.get("selected", "false").lower() == "true",
                "scrollable": node.attrib.get("scrollable", "false").lower() == "true",
                "bounds": list(bounds) if bounds is not None else None,
                "center": center,
                "tap_bounds": tap_bounds,
            }
        )
    return nodes


def find_ui_nodes(
    nodes: list[dict[str, Any]],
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
    clickable_only: bool = False,
    enabled_only: bool = True,
) -> list[dict[str, Any]]:
    """Filter normalized UI nodes by exact/substring text, description, resource id, class, or package.

    ``desc_contains`` is a case-insensitive substring match on ``content_desc``. ``desc_exact``
    switches ``desc`` from its default substring match to an exact match. ``resource_id_suffix``
    additionally matches resource ids by suffix.
    """
    text_lc = text.strip().lower() if text is not None and text.strip() else None
    contains_lc = text_contains.strip().lower() if text_contains is not None and text_contains.strip() else None
    desc_lc = desc.strip().lower() if desc is not None and desc.strip() else None
    desc_contains_lc = (
        desc_contains.strip().lower() if desc_contains is not None and desc_contains.strip() else None
    )
    rid_lc = resource_id.strip().lower() if resource_id is not None and resource_id.strip() else None
    cls_val = class_name.strip() if class_name is not None and class_name.strip() else None
    pkg_val = package.strip() if package is not None and package.strip() else None

    matched: list[dict[str, Any]] = []
    for node in nodes:
        if enabled_only and not node.get("enabled", True):
            continue
        if clickable_only and not node.get("clickable", False):
            continue
        n_text = str(node.get("text") or "")
        n_desc = str(node.get("content_desc") or "")
        if text_lc is not None:
            if n_text.lower() != text_lc and n_desc.lower() != text_lc:
                continue
        if contains_lc is not None:
            if contains_lc not in n_text.lower() and contains_lc not in n_desc.lower():
                continue
        if desc_lc is not None:
            if desc_exact:
                if n_desc.lower() != desc_lc:
                    continue
            elif desc_lc not in n_desc.lower():
                continue
        if desc_contains_lc is not None:
            if desc_contains_lc not in n_desc.lower():
                continue
        if rid_lc is not None:
            full_id = str(node.get("resource_id") or "").lower()
            short_id = str(node.get("resource_id_short") or "").lower()
            matched_rid = full_id == rid_lc or short_id == rid_lc
            if resource_id_suffix and not matched_rid:
                matched_rid = full_id.endswith(rid_lc) or short_id.endswith(rid_lc)
            if not matched_rid:
                continue
        if cls_val is not None:
            full_cls = str(node.get("class") or "")
            if full_cls != cls_val and not full_cls.endswith(f".{cls_val}") and not full_cls.endswith(cls_val):
                continue
        if pkg_val is not None and str(node.get("package") or "") != pkg_val:
            continue
        matched.append(node)
    return matched


def _visible_labels(nodes: list[dict[str, Any]], *, limit: int = 20) -> list[str]:
    seen: list[str] = []
    seen_set: set[str] = set()
    for node in nodes:
        for raw in (node.get("text"), node.get("content_desc")):
            label = str(raw or "").strip()
            if label and label not in seen_set:
                seen_set.add(label)
                seen.append(label)
                if len(seen) >= limit:
                    return seen
    return seen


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
    activity = adb.top_activity()
    xml_text = adb.dump_ui_hierarchy()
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
    has_coords = x is not None or y is not None
    if has_coords:
        if x is None or y is None:
            raise ValueError("ui_tap requires both x and y when tapping by coordinates")
        _ensure_awake(adb)
        activity_before = adb.top_activity()
        adb.tap(int(x), int(y))
        time.sleep(0.25)
        activity_after = adb.top_activity()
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

    _ensure_awake(adb)
    activity_before = adb.top_activity()
    deadline = time.monotonic() + max(0.0, float(wait_timeout_s))
    scrolls_done = 0
    max_swipes = max(0, int(max_scrolls)) if scroll_if_needed else 0
    # Do not swipe a screen that is merely still loading: give the selector a short grace period
    # (bounded by the caller's wait) to appear before the first scroll.
    swipe_not_before = time.monotonic() + (min(1.5, max(0.0, float(wait_timeout_s))) if max_swipes > 0 else 0.0)

    last_nodes: list[dict[str, Any]] = []
    last_activity = activity_before
    prev_scroll_xml: str | None = None
    while True:
        xml_text = adb.dump_ui_hierarchy()
        last_activity = adb.top_activity()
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
            adb.tap(tx, ty)
            time.sleep(0.25)
            activity_after = adb.top_activity()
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
            # A swipe that leaves the hierarchy byte-identical means the list is at its end
            # (or the screen is not scrollable); further swipes cannot reveal the target.
            if xml_text == prev_scroll_xml:
                break
            prev_scroll_xml = None

        now = time.monotonic()
        if scrolls_done < max_swipes and now >= swipe_not_before:
            prev_scroll_xml = xml_text
            w, h = _screen_size_from_xml(xml_text)
            adb.swipe(w // 2, int(h * 0.75), w // 2, int(h * 0.30), 300)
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
    has_node_selector = any(
        s is not None and str(s).strip() != ""
        for s in (text, text_contains, desc, resource_id, class_name, package)
    )
    act_filter = activity.strip().lower() if activity and activity.strip() else None
    if not has_node_selector and not act_filter:
        raise ValueError("ui_wait requires at least one node selector or activity filter")

    deadline = time.monotonic() + max(0.2, float(timeout_s))
    poll_s = max(0.1, float(poll_interval_s))
    last_activity: str | None = None
    last_nodes: list[dict[str, Any]] = []

    while True:
        last_activity = adb.top_activity()
        activity_ok = act_filter is None or (
            last_activity is not None and act_filter in last_activity.lower()
        )
        matched_node: dict[str, Any] | None = None
        if activity_ok and has_node_selector:
            xml_text = adb.dump_ui_hierarchy()
            last_nodes = parse_ui_nodes(xml_text)
            matches = find_ui_nodes(
                last_nodes,
                text=text,
                text_contains=text_contains,
                desc=desc,
                resource_id=resource_id,
                class_name=class_name,
                package=package,
                enabled_only=True,
            )
            if matches:
                matched_node = matches[0]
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
        time.sleep(min(poll_s, remaining))

    if has_node_selector and not last_nodes:
        last_nodes = parse_ui_nodes(adb.dump_ui_hierarchy())
    return {
        "ok": True,
        "outcome": "timeout",
        "activity": last_activity,
        "visible_labels": _visible_labels(last_nodes) if last_nodes else [],
    }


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
    _ensure_awake(adb)
    coords_given = [v is not None for v in (x1, y1, x2, y2)]
    if any(coords_given):
        if not all(coords_given):
            raise ValueError("ui_swipe requires all of x1, y1, x2, y2 when using coordinates")
        sx1, sy1, sx2, sy2 = int(x1), int(y1), int(x2), int(y2)  # type: ignore[arg-type]
    else:
        if not direction or not direction.strip():
            raise ValueError("ui_swipe requires direction ('up'|'down'|'left'|'right') or coordinates")
        d = direction.strip().lower()
        w, h = _screen_size_from_xml(adb.dump_ui_hierarchy())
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

    adb.swipe(sx1, sy1, sx2, sy2, duration_ms)
    time.sleep(0.2)
    return {
        "ok": True,
        "outcome": "allowed",
        "x1": sx1,
        "y1": sy1,
        "x2": sx2,
        "y2": sy2,
        "duration_ms": int(duration_ms),
        "activity": adb.top_activity(),
    }


def ui_key(adb: Any, key: str | int) -> dict[str, Any]:
    """Send an Android keyevent (e.g. BACK, HOME, ENTER, or numeric keycode)."""
    _ensure_awake(adb)
    before = adb.top_activity()
    adb.keyevent(key)
    time.sleep(0.2)
    after = adb.top_activity()
    return {
        "ok": True,
        "outcome": "allowed",
        "key": str(key),
        "activity_before": before,
        "activity_after": after,
        "activity_changed": before != after,
    }


def ui_text(adb: Any, text: str) -> dict[str, Any]:
    """Type ASCII/text into the currently focused Android UI input field."""
    _ensure_awake(adb)
    adb.input_text(text)
    return {
        "ok": True,
        "outcome": "allowed",
        "length": len(text),
        "activity": adb.top_activity(),
    }
