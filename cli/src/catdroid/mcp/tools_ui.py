"""MCP UI automation tool: confirm dialogs, hierarchy dump, tap, wait, swipe, key, text, screenshot."""

from __future__ import annotations

from typing import Any, Literal

from catdroid.mcp._core import _guard, mcp_server


@mcp_server.tool(
    name="catdroid_ui",
    description=(
        "Host-side ADB UI inspection and automation. "
        "action='confirm' auto-taps visible install/permission dialogs; "
        "action='dump' inspects the current UI hierarchy (clickable_only/text_contains/resource_id/"
        "ui_package/limit/include_xml/include_empty); "
        "action='tap' taps a node matched by selector or explicit x/y coordinates; "
        "action='wait' waits for a node selector and/or activity_match substring; "
        "action='swipe' performs a directional (up/down/left/right) or coordinate swipe; "
        "action='key' sends a keyevent (e.g. BACK, HOME, ENTER); "
        "action='text' types text into the focused input field; "
        "action='screenshot' captures the current screen as a PNG at output_path."
    ),
)
@_guard
def catdroid_ui(
    action: Literal["confirm", "dump", "tap", "wait", "swipe", "key", "text", "screenshot"],
    serial: str | None = None,
    kind: Literal["auto", "install", "permission"] = "auto",
    timeout_s: float = 8.0,
    max_taps: int = 10,
    text: str | None = None,
    text_contains: str | None = None,
    desc: str | None = None,
    resource_id: str | None = None,
    class_name: str | None = None,
    ui_package: str | None = None,
    index: int = 0,
    x: int | None = None,
    y: int | None = None,
    x2: int | None = None,
    y2: int | None = None,
    direction: Literal["up", "down", "left", "right"] | None = None,
    key: str | None = None,
    duration_ms: int = 300,
    wait_timeout_s: float = 0.0,
    scroll_if_needed: bool = False,
    max_scrolls: int = 3,
    clickable_only: bool = False,
    limit: int = 80,
    include_xml: bool = False,
    include_empty: bool = False,
    activity_match: str | None = None,
    output_path: str | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (action or "").strip().lower()
    session = _srv_mod._session(serial, None, None, timeout_s=timeout_s)

    if op == "confirm":
        return session.ui_confirm(kind=kind, timeout_s=timeout_s, max_taps=max_taps)
    if op == "dump":
        return session.ui_dump(
            clickable_only=clickable_only,
            text_contains=text_contains,
            resource_id=resource_id,
            package=ui_package,
            limit=limit,
            include_xml=include_xml,
            include_empty=include_empty,
        )
    if op == "tap":
        return session.ui_tap(
            text=text,
            text_contains=text_contains,
            desc=desc,
            resource_id=resource_id,
            class_name=class_name,
            package=ui_package,
            index=index,
            x=x,
            y=y,
            wait_timeout_s=wait_timeout_s,
            scroll_if_needed=scroll_if_needed,
            max_scrolls=max_scrolls,
        )
    if op == "wait":
        return session.ui_wait(
            text=text,
            text_contains=text_contains,
            desc=desc,
            resource_id=resource_id,
            class_name=class_name,
            package=ui_package,
            activity=activity_match,
            timeout_s=timeout_s,
        )
    if op == "swipe":
        return session.ui_swipe(
            direction=direction,
            x1=x,
            y1=y,
            x2=x2,
            y2=y2,
            duration_ms=duration_ms,
        )
    if op == "key":
        if not key:
            raise ValueError("key is required when action='key'")
        return session.ui_key(key)
    if op == "text":
        if text is None or text == "":
            raise ValueError("text is required when action='text'")
        return session.ui_text(text)
    if op == "screenshot":
        if not output_path:
            raise ValueError("output_path is required when action='screenshot'")
        return session.ui_screenshot(output_path)

    raise ValueError(
        "catdroid_ui action must be 'confirm', 'dump', 'tap', 'wait', 'swipe', 'key', 'text', or 'screenshot'"
    )
