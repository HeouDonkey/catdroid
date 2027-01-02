"""Shared UIAutomator XML hierarchy parser, bounds resolver, and selector matcher."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")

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
_SCROLLABLE_ANCESTOR_SUFFIXES = (
    "ScrollView",
    "NestedScrollView",
    "RecyclerView",
    "ListView",
)
_MAX_ANCESTOR_SCREEN_FRACTION = 0.60


def _has_scrollable_ancestor(node: ET.Element, parent_map: dict[ET.Element, ET.Element]) -> bool:
    cur = parent_map.get(node)
    while cur is not None:
        if cur.attrib.get("scrollable", "false").lower() == "true":
            return True
        cls = cur.attrib.get("class", "")
        if any(cls == suffix or cls.endswith(f".{suffix}") for suffix in _SCROLLABLE_ANCESTOR_SUFFIXES):
            return True
        cur = parent_map.get(cur)
    return False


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
    if x2 <= 0 or y2 <= 0:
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
    text = raw[idx:]
    end_tag = "</hierarchy>"
    end_idx = text.rfind(end_tag)
    if end_idx >= 0:
        text = text[: end_idx + len(end_tag)]
    return text.strip()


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
    """Resolve (center, bounds) for a node, inheriting from a clickable ancestor only when sane."""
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
                "in_scrollable": _has_scrollable_ancestor(node, parent_map),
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
    """Filter normalized UI nodes by exact/substring text, description, resource id, class, or package."""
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
