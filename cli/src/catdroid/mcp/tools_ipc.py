"""MCP tools: Activity, Broadcast, ContentProvider, Service/handles, and sink/bait operations."""

from __future__ import annotations

from typing import Any, Literal

from catdroid.mcp._core import _guard, _intent_spec, mcp_server

# ---------------------------------------------------------------------------
# 4. Activity
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_activity",
    description=(
        "Launch an Activity from the zero-permission sandbox. mode='trampoline' (default) uses "
        "the two-phase translucent BAL-bypass with optional for_result/persist_grant/auto_read_uri; "
        "mode='direct' calls startActivity from the probe. Returns outcome denied/not_found "
        "with the target's exception details, and --observe reports settled top_activity_after plus "
        "component_mismatch when OEM routing diverges from PackageManager resolution."
    ),
)
@_guard
def catdroid_activity(
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    action: str = "",
    data_uri: str = "",
    mime_type: str = "",
    categories: list[str] | None = None,
    target_pkg: str = "",
    component: str = "",
    flags: list[str] | None = None,
    extras: dict[str, Any] | None = None,
    clip_uris: list[str] | None = None,
    mode: Literal["trampoline", "direct"] = "trampoline",
    for_result: bool = False,
    persist_grant: bool = False,
    auto_read_uri: bool = False,
    max_uri_bytes: int = 65536,
    timeout_s: float = 10.0,
    observe: bool = False,
    observe_pkg: str | None = None,
    observe_delay_ms: int = 0,
    observe_filters: list[str] | None = None,
    user_id: int | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    spec = _intent_spec(
        action=action,
        data_uri=data_uri,
        mime_type=mime_type,
        categories=categories,
        target_pkg=target_pkg,
        component=component,
        flags=flags,
        extras=extras,
        clip_uris=clip_uris,
    )
    sess_kwargs: dict[str, Any] = {"timeout_s": timeout_s}
    if user_id is not None:
        sess_kwargs["user_id"] = user_id
    if observe_delay_ms > 0:
        sess_kwargs["observe_delay_ms"] = observe_delay_ms
    if observe_filters:
        sess_kwargs["observe_filters"] = list(observe_filters)
    extra_act: dict[str, Any] = {"persist_grant": True} if persist_grant else {}
    return _srv_mod._session(serial, alias, pkg, **sess_kwargs).activity_start(
        spec,
        mode=mode,
        for_result=for_result,
        auto_read_uri=auto_read_uri,
        max_uri_bytes=max_uri_bytes,
        timeout_s=timeout_s,
        observe=observe,
        observe_pkg=observe_pkg,
        **extra_act,
    )


# ---------------------------------------------------------------------------
# 5. Broadcast
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_broadcast",
    description=(
        "operation='send' sends a normal or ordered broadcast from the probe (optionally "
        "requiring receiver_permission and capturing ordered results). operation='listen' "
        "registers a dynamic receiver for actions/schemes and streams captured events for "
        "duration_ms, up to max_events."
    ),
)
@_guard
def catdroid_broadcast(
    operation: Literal["send", "listen"] = "send",
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    action: str = "",
    actions: list[str] | None = None,
    data_uri: str = "",
    mime_type: str = "",
    target_pkg: str = "",
    component: str = "",
    extras: dict[str, Any] | None = None,
    receiver_permission: str = "",
    ordered: bool = False,
    schemes: list[str] | None = None,
    duration_ms: int = 5000,
    max_events: int = 20,
    exported: bool = True,
    observe: bool = False,
    observe_pkg: str | None = None,
    observe_delay_ms: int = 0,
    observe_filters: list[str] | None = None,
    user_id: int | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (operation or "").strip().lower()
    if op not in {"send", "listen"}:
        raise ValueError("catdroid_broadcast operation must be 'send' or 'listen'")

    if op == "send":
        normalized_action = (action or "").strip().lower()
        if normalized_action in {"send", "listen"}:
            raise ValueError(
                f"Invalid Android Intent action {action!r}; "
                f"did you mean operation={normalized_action!r}?"
            )
        spec = _intent_spec(
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            target_pkg=target_pkg,
            component=component,
            extras=extras,
        )
        if not spec:
            raise ValueError("catdroid_broadcast operation='send' requires an action/component/intent")
    else:
        wanted = list(actions or [])
        if action and action not in wanted:
            wanted.insert(0, action)
        if not wanted:
            raise ValueError("catdroid_broadcast operation='listen' requires action or actions")

    sess_kwargs: dict[str, Any] = {"timeout_s": max(10.0, duration_ms / 1000.0 + 10.0)}
    if user_id is not None:
        sess_kwargs["user_id"] = user_id
    if observe_delay_ms > 0:
        sess_kwargs["observe_delay_ms"] = observe_delay_ms
    if observe_filters:
        sess_kwargs["observe_filters"] = list(observe_filters)
    session = _srv_mod._session(serial, alias, pkg, **sess_kwargs)

    if op == "send":
        return session.broadcast_send(
            spec,
            ordered=ordered,
            receiver_permission=receiver_permission,
            timeout_ms=duration_ms,
            observe=observe,
            observe_pkg=observe_pkg,
        )

    return session.broadcast_listen(
        actions=wanted,
        schemes=list(schemes or []),
        categories=[],
        exported=exported,
        duration_ms=duration_ms,
        max_events=max_events,
        observe=observe,
        observe_pkg=observe_pkg,
    )


# ---------------------------------------------------------------------------
# 6. ContentProvider
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_provider",
    description=(
        "ContentProvider operations from the sandbox: query/insert/update/delete/call plus "
        "read/write through openFileDescriptor. Returns rows (bounded by limit), affected "
        "counts, call results, or captured file bytes/hash, with denied outcomes surfaced "
        "as structured data."
    ),
)
@_guard
def catdroid_provider(
    operation: Literal["query", "insert", "update", "delete", "call", "read", "write"],
    uri: str = "",
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    authority: str = "",
    projection: list[str] | None = None,
    selection: str | None = None,
    selection_args: list[str] | None = None,
    sort_order: str | None = None,
    limit: int = 50,
    values: dict[str, Any] | None = None,
    method: str = "",
    arg: str | None = None,
    extras: dict[str, Any] | None = None,
    uri_extra: bool | None = None,
    mode: str = "r",
    max_bytes: int = 65536,
    text: str | None = None,
    data_b64: str | None = None,
    observe: bool = False,
    observe_pkg: str | None = None,
    observe_delay_ms: int = 0,
    observe_filters: list[str] | None = None,
    user_id: int | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (operation or "").strip().lower()
    target_uri = uri or (f"content://{authority}" if authority else "")
    if not target_uri:
        raise ValueError("catdroid_provider requires uri or authority")
    sess_kwargs: dict[str, Any] = {}
    if user_id is not None:
        sess_kwargs["user_id"] = user_id
    if observe_delay_ms > 0:
        sess_kwargs["observe_delay_ms"] = observe_delay_ms
    if observe_filters:
        sess_kwargs["observe_filters"] = list(observe_filters)
    session = _srv_mod._session(serial, alias, pkg, **sess_kwargs)

    if op == "query":
        return session.provider_query(
            target_uri,
            projection=list(projection or []),
            selection=selection or "",
            selection_args=list(selection_args or []),
            sort_order=sort_order or "",
            limit=limit,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if op == "insert":
        if values is None:
            raise ValueError("catdroid_provider operation='insert' requires values")
        return session.provider_insert(
            target_uri, dict(values), observe=observe, observe_pkg=observe_pkg
        )
    if op == "update":
        if values is None:
            raise ValueError("catdroid_provider operation='update' requires values")
        return session.provider_update(
            target_uri,
            dict(values),
            selection=selection or "",
            selection_args=list(selection_args or []),
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if op == "delete":
        return session.provider_delete(
            target_uri,
            selection=selection or "",
            selection_args=list(selection_args or []),
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if op == "call":
        if not method:
            raise ValueError("catdroid_provider operation='call' requires method")
        call_kwargs: dict[str, Any] = {}
        if uri_extra is not None:
            call_kwargs["uri_extra"] = uri_extra
        return session.provider_call(
            target_uri,
            method,
            arg=arg,
            extras=extras,
            observe=observe,
            observe_pkg=observe_pkg,
            **call_kwargs,
        )
    if op == "read":
        return session.provider_read(
            target_uri, mode=mode, max_bytes=max_bytes, observe=observe, observe_pkg=observe_pkg
        )
    if op == "write":
        return session.provider_write(
            target_uri,
            text=text,
            data_b64=data_b64,
            mode=mode,
            observe=observe,
            observe_pkg=observe_pkg,
        )
    raise ValueError(
        "catdroid_provider operation must be query, insert, update, delete, call, read, or write"
    )


# ---------------------------------------------------------------------------
# 7. Service / handles
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_service",
    description=(
        "Service operations from the probe: start/stop/bind by Intent, send a Messenger Message "
        "to a cached handle or one-shot bind (msg), and inspect/release live binder and "
        "ServiceConnection handles (handle_list/handle_release)."
    ),
)
@_guard
def catdroid_service(
    operation: Literal["start", "stop", "bind", "msg", "handle_list", "handle_release"],
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    action: str = "",
    target_pkg: str = "",
    component: str = "",
    extras: dict[str, Any] | None = None,
    handle_id: str = "",
    release_all: bool = False,
    what: int = 0,
    arg1: int = 0,
    arg2: int = 0,
    data: dict[str, Any] | None = None,
    expect_reply: bool = False,
    timeout_s: float = 10.0,
    observe: bool = False,
    observe_pkg: str | None = None,
    observe_delay_ms: int = 0,
    observe_filters: list[str] | None = None,
    user_id: int | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (operation or "").strip().lower()
    sess_kwargs: dict[str, Any] = {"timeout_s": timeout_s}
    if user_id is not None:
        sess_kwargs["user_id"] = user_id
    if observe_delay_ms > 0:
        sess_kwargs["observe_delay_ms"] = observe_delay_ms
    if observe_filters:
        sess_kwargs["observe_filters"] = list(observe_filters)
    session = _srv_mod._session(serial, alias, pkg, **sess_kwargs)

    if op == "handle_list":
        return session.handle_list(observe=observe)
    if op == "handle_release":
        return session.handle_release(
            handle_id=handle_id,
            release_all=release_all,
            observe=observe,
        )

    spec = _intent_spec(action=action, target_pkg=target_pkg, component=component, extras=extras)
    if op == "start":
        return session.service_start(spec, observe=observe, observe_pkg=observe_pkg)
    if op == "stop":
        return session.service_stop(spec, observe=observe, observe_pkg=observe_pkg)
    if op == "bind":
        return session.service_bind(
            spec,
            timeout_ms=int(timeout_s * 1000),
            observe=observe,
            observe_pkg=observe_pkg,
        )
    if op == "msg":
        if not handle_id and not spec:
            raise ValueError("catdroid_service operation='msg' requires handle_id or an Intent spec")
        return session.service_msg(
            handle_id=handle_id,
            intent_spec=spec or None,
            what=what,
            arg1=arg1,
            arg2=arg2,
            data=data,
            expect_reply=expect_reply,
            timeout_ms=int(timeout_s * 1000),
            observe=observe,
            observe_pkg=observe_pkg,
        )
    raise ValueError(
        "catdroid_service operation must be start, stop, bind, msg, handle_list, or handle_release"
    )


# ---------------------------------------------------------------------------
# 10. Sink / bait
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_sink_bait",
    description=(
        "Passive and active interception. sink_events/sink_clear read or clear the probe's "
        "interception ring buffer. sink_pending_intents lists the PendingIntents captured by the "
        "probe's sink components; sink_fire_pending_intent fires one (pi_id) from the probe with an "
        "optional code/fill_in_intent. bait_provider configures the exported ProbeProvider route "
        "(rows, file payload, MIME, delay, call reply; apply_updates=true mutates in-memory rows "
        "on update/delete while insert records sink events); bait_activity configures the result "
        "Intent returned by ProbeActivity; bait_get/bait_clear inspect or reset the bait."
    ),
)
@_guard
def catdroid_sink_bait(
    operation: Literal[
        "sink_events",
        "sink_clear",
        "sink_pending_intents",
        "sink_fire_pending_intent",
        "bait_provider",
        "bait_activity",
        "bait_get",
        "bait_clear",
    ],
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    limit: int = 50,
    since_seq: int = 0,
    component: str = "",
    pi_id: str = "",
    request_code: int = 0,
    fill_in_intent: dict[str, Any] | None = None,
    path: str = "*",
    display_name: str | None = None,
    size: int | None = None,
    mime_type: str | None = None,
    text: str | None = None,
    payload_b64: str | None = None,
    delay_ms: int = 0,
    columns: list[str] | None = None,
    rows: list[list[Any] | dict[str, Any]] | None = None,
    call_reply: dict[str, Any] | None = None,
    apply_updates: bool = False,
    result_code: int = -1,
    reply_intent: dict[str, Any] | None = None,
    auto_read_uri: bool = True,
    target: Literal["all", "provider", "activity"] = "all",
    user_id: int | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (operation or "").strip().lower()
    sess_kwargs: dict[str, Any] = {}
    if user_id is not None:
        sess_kwargs["user_id"] = user_id
    session = _srv_mod._session(serial, alias, pkg, **sess_kwargs)

    if op == "sink_events":
        return session.sink_events(limit=limit, since_seq=since_seq, component=component)
    if op == "sink_clear":
        return session.sink_clear()
    if op == "sink_pending_intents":
        return session.sink_pending_intents()
    if op == "sink_fire_pending_intent":
        if not (pi_id or "").strip():
            raise ValueError("sink_fire_pending_intent requires pi_id")
        return session.sink_fire_pending_intent(pi_id.strip(), code=request_code, fill_in_intent=fill_in_intent)
    if op == "bait_provider":
        bait_kwargs: dict[str, Any] = {
            "path": path,
            "columns": list(columns or []),
            "rows": _srv_mod._bait_rows(rows, columns),
            "display_name": display_name,
            "size": size,
            "text": text,
            "payload_b64": payload_b64,
            "mime_type": mime_type,
            "delay_ms": delay_ms,
            "call_reply": call_reply,
        }
        if apply_updates:
            bait_kwargs["apply_updates"] = True
        return session.bait_set_provider(**bait_kwargs)
    if op == "bait_activity":
        return session.bait_set_activity(
            result_code=result_code,
            auto_read_uri=auto_read_uri,
            intent_spec=reply_intent,
        )
    if op == "bait_get":
        return session.bait_get()
    if op == "bait_clear":
        return session.bait_clear(target=target)
    raise ValueError(
        "catdroid_sink_bait operation must be sink_events, sink_clear, sink_pending_intents, "
        "sink_fire_pending_intent, bait_provider, bait_activity, bait_get, or bait_clear"
    )
