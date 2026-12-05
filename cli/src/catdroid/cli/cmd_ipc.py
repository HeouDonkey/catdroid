"""IPC CLI surfaces: Activity, Broadcast, ContentProvider, Service, handles, sink, and bait."""

from __future__ import annotations

from typing import Any

import typer

from catdroid.cli._common import (
    AliasOpt,
    JsonOpt,
    ObserveDelayOpt,
    ObserveFilterOpt,
    ObserveOpt,
    ObservePkgOpt,
    PkgOpt,
    SerialOpt,
    TimeoutOpt,
)
from catdroid.protocol import build_intent_spec, parse_extras, parse_json_array, parse_json_object

activity_app = typer.Typer(help="Launch Activities directly or through the BAL-bypass trampoline.")
broadcast_app = typer.Typer(help="Send broadcasts and capture broadcast deliveries in probes.")
provider_app = typer.Typer(help="Query, mutate, call, and open files on ContentProviders.")
service_app = typer.Typer(help="Start, stop, bind, and message Android Services.")
handle_app = typer.Typer(help="Inspect and release live binder/service-connection handles.")
sink_app = typer.Typer(help="Read or clear the in-probe interception sink event log.")
bait_app = typer.Typer(help="Configure the exported bait provider/activity used as attack surface.")


def _intent_from(
    *,
    action: str,
    data_uri: str,
    mime_type: str,
    category: list[str],
    target_pkg: str,
    component: str,
    flag: list[str],
    extra: list[str],
    clip_uri: list[str],
    selector_json: str,
) -> dict[str, Any]:
    return build_intent_spec(
        action=action,
        data_uri=data_uri,
        mime_type=mime_type,
        categories=list(category),
        target_pkg=target_pkg,
        component=component,
        flags=list(flag),
        extras=list(extra),
        clip_uris=list(clip_uri),
        selector=parse_json_object(selector_json, what="--selector-json"),
    )


@activity_app.command("start")
def activity_start(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    flag: list[str] = typer.Option([], "--flag", help="Intent flag name, e.g. GRANT_READ_URI_PERMISSION"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    clip_uri: list[str] = typer.Option([], "--clip-uri", help="ClipData URI to attach (repeatable)"),
    selector_json: str = typer.Option("", "--selector-json", help="Intent selector as JSON"),
    mode: str = typer.Option("trampoline", "--mode", help="trampoline | direct"),
    for_result: bool = typer.Option(False, "--for-result", help="Await and return startActivityForResult data"),
    persist_grant: bool = typer.Option(
        False,
        "--persist-grant",
        help="Call takePersistableUriPermission() on returned content:// URIs before Trampoline finishes (implies --for-result)",
    ),
    auto_read_uri: bool = typer.Option(False, "--auto-read-uri", help="Auto-open and hash Intent data URIs"),
    max_uri_bytes: int = typer.Option(0, "--max-uri-bytes", help="Per-URI read cap (0 = default)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Start an Activity with a typed Intent, optionally through the two-phase trampoline."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _intent_from(
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            category=category,
            target_pkg=target_pkg,
            component=component,
            flag=flag,
            extra=extra,
            clip_uri=clip_uri,
            selector_json=selector_json,
        )
        return _main._session_from(opts).activity_start(
            spec,
            mode=mode,
            for_result=for_result,
            **({"persist_grant": True} if persist_grant else {}),
            auto_read_uri=auto_read_uri,
            max_uri_bytes=max_uri_bytes,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Activity Launch")


@broadcast_app.command("send")
def broadcast_send(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    flag: list[str] = typer.Option([], "--flag", help="Intent flag name (repeatable)"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    clip_uri: list[str] = typer.Option([], "--clip-uri", help="ClipData URI to attach (repeatable)"),
    selector_json: str = typer.Option("", "--selector-json", help="Intent selector as JSON"),
    ordered: bool = typer.Option(False, "--ordered", help="Send as an ordered broadcast and capture result"),
    receiver_permission: str = typer.Option("", "--receiver-permission", help="Required receiver permission"),
    timeout_ms: int = typer.Option(5000, "--timeout-ms", help="Ordered broadcast result timeout"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Send a normal or ordered broadcast from the probe."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _intent_from(
            action=action,
            data_uri=data_uri,
            mime_type=mime_type,
            category=category,
            target_pkg=target_pkg,
            component=component,
            flag=flag,
            extra=extra,
            clip_uri=clip_uri,
            selector_json=selector_json,
        )
        return _main._session_from(opts).broadcast_send(
            spec,
            ordered=ordered,
            receiver_permission=receiver_permission,
            timeout_ms=timeout_ms,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Broadcast Send")


@broadcast_app.command("listen")
def broadcast_listen(
    ctx: typer.Context,
    action: list[str] = typer.Option(..., "--action", "-A", help="Action to listen for (repeatable)"),
    scheme: list[str] = typer.Option([], "--scheme", help="Data scheme to listen for (repeatable)"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    priority: int | None = typer.Option(None, "--priority", help="Dynamic receiver filter priority"),
    exported: bool = typer.Option(True, "--exported/--not-exported", help="Register receiver exported"),
    duration_ms: int = typer.Option(5000, "--duration-ms", help="Capture window duration"),
    max_events: int = typer.Option(20, "--max-events", help="Stop after N captured broadcasts"),
    auto_read_uri: bool = typer.Option(False, "--auto-read-uri", help="Auto-open and hash delivered data URIs"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Register a dynamic receiver in the probe and stream captured broadcasts."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).broadcast_listen(
            actions=list(action),
            schemes=list(scheme),
            categories=list(category),
            priority=priority,
            exported=exported,
            duration_ms=duration_ms,
            max_events=max_events,
            auto_read_uri=auto_read_uri,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Broadcast Listen")


def _values_from(values: list[str], values_json: str) -> dict[str, Any]:
    if values_json:
        parsed = parse_json_object(values_json, what="--values-json")
        return dict(parsed or {})
    return parse_extras(values)


@provider_app.command("query")
def provider_query(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to query"),
    projection: list[str] = typer.Option([], "--projection", help="Column projection (repeatable)"),
    selection: str = typer.Option("", "--selection", help="SQL WHERE selection"),
    selection_arg: list[str] = typer.Option([], "--selection-arg", help="Selection argument (repeatable)"),
    sort_order: str = typer.Option("", "--sort-order", help="SQL ORDER BY clause"),
    limit: int = typer.Option(50, "--limit", help="Maximum rows returned"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Query a ContentProvider from the zero-permission sandbox."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).provider_query(
            uri,
            projection=list(projection),
            selection=selection,
            selection_args=list(selection_arg),
            sort_order=sort_order,
            limit=limit,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Provider Query")


@provider_app.command("audit")
def provider_audit(
    ctx: typer.Context,
    authority_or_uri: str = typer.Argument(..., help="Provider authority or content:// URI"),
    path: list[str] = typer.Option([], "--path", help="Extra probe path (repeatable; default safe read-only set)"),
    check_write: bool = typer.Option(False, "--check-write", help="Also probe benign call() and a /catdroid_probe write"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Audit a ContentProvider's read/write boundary with safe, non-destructive probes."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).provider_audit(
            authority_or_uri,
            paths=list(path) or None,
            check_write=check_write,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title=f"Provider Audit: {authority_or_uri}")


@provider_app.command("insert")
def provider_insert(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to insert into"),
    values: list[str] = typer.Option([], "--values", "-v", help="Typed column=value (repeatable)"),
    values_json: str = typer.Option("", "--values-json", help="ContentValues as a JSON object"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Insert a row through a ContentProvider."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).provider_insert(
            uri, _values_from(values, values_json), observe=opts["observe"], observe_pkg=opts["observe_pkg"]
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Provider Insert")


@provider_app.command("update")
def provider_update(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to update"),
    values: list[str] = typer.Option([], "--values", "-v", help="Typed column=value (repeatable)"),
    values_json: str = typer.Option("", "--values-json", help="ContentValues as a JSON object"),
    selection: str = typer.Option("", "--selection", help="SQL WHERE selection"),
    selection_arg: list[str] = typer.Option([], "--selection-arg", help="Selection argument (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Update rows through a ContentProvider."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).provider_update(
            uri,
            _values_from(values, values_json),
            selection=selection,
            selection_args=list(selection_arg),
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Provider Update")


@provider_app.command("delete")
def provider_delete(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to delete from"),
    selection: str = typer.Option("", "--selection", help="SQL WHERE selection"),
    selection_arg: list[str] = typer.Option([], "--selection-arg", help="Selection argument (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Delete rows through a ContentProvider."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).provider_delete(
            uri,
            selection=selection,
            selection_args=list(selection_arg),
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Provider Delete")


@provider_app.command("call")
def provider_call(
    ctx: typer.Context,
    uri: str | None = typer.Argument(None, help="Content URI (authority) to call"),
    method: str = typer.Option(..., "--method", "-m", help="Provider-defined method name"),
    arg: str | None = typer.Option(None, "--arg", help="String argument"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed Bundle extra key=value (repeatable)"),
    uri_opt: str | None = typer.Option(
        None, "--uri", help="Content URI (alternative to the positional URI argument)"
    ),
    uri_extra: bool | None = typer.Option(
        None,
        "--uri-extra/--no-uri-extra",
        help="Inject positional URI into extras['uri'] (default: auto when URI has a non-empty path)",
    ),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Invoke ContentProvider.call() with a typed extras Bundle.

    Examples:
      catdroid provider call content://com.android.settings/settings -m GET_config
      catdroid provider call --uri content://com.android.settings/settings -m GET_config
      catdroid provider call content://com.x.docs/document/42 -m android:renameDocument -e _display_name=new.txt
      catdroid provider call --uri content://com.x.docs -m custom --arg hello --uri-extra
    """
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        if uri and uri_opt and uri != uri_opt:
            raise ValueError("Pass either positional URI or --uri, not both")
        effective_uri = uri or uri_opt
        if not effective_uri:
            raise ValueError("Missing ContentProvider URI: pass a positional URI or --uri <content://...>")
        extra_kwargs: dict[str, Any] = {}
        if uri_extra is not None:
            extra_kwargs["uri_extra"] = uri_extra
        return _main._session_from(opts).provider_call(
            effective_uri,
            method,
            arg=arg,
            extras=parse_extras(extra),
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
            **extra_kwargs,
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Provider Call")


@provider_app.command("read")
def provider_read(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to open for reading"),
    mode: str = typer.Option("r", "--mode", help="ParcelFileDescriptor open mode"),
    max_bytes: int = typer.Option(65536, "--max-bytes", help="Maximum bytes to capture"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Open a provider file descriptor and capture bytes/hash."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).provider_read(
            uri, mode=mode, max_bytes=max_bytes, observe=opts["observe"], observe_pkg=opts["observe_pkg"]
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Provider Read")


@provider_app.command("write")
def provider_write(
    ctx: typer.Context,
    uri: str = typer.Argument(..., help="Content URI to open for writing"),
    text: str | None = typer.Option(None, "--text", help="UTF-8 text payload to write"),
    data_b64: str | None = typer.Option(None, "--data-b64", help="Base64 payload to write"),
    mode: str = typer.Option("w", "--mode", help="ParcelFileDescriptor open mode"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Open a provider file descriptor for writing and push a payload."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        return _main._session_from(opts).provider_write(
            uri,
            text=text,
            data_b64=data_b64,
            mode=mode,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Provider Write")


def _service_intent(
    action: str,
    data_uri: str,
    mime_type: str,
    category: list[str],
    target_pkg: str,
    component: str,
    extra: list[str],
) -> dict[str, Any]:
    return build_intent_spec(
        action=action,
        data_uri=data_uri,
        mime_type=mime_type,
        categories=list(category),
        target_pkg=target_pkg,
        component=component,
        extras=list(extra),
    )


@service_app.command("start")
def service_start(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Start a Service from the probe."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _service_intent(action, data_uri, mime_type, category, target_pkg, component, extra)
        return _main._session_from(opts).service_start(
            spec, observe=opts["observe"], observe_pkg=opts["observe_pkg"]
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Service Start")


@service_app.command("stop")
def service_stop(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Stop a Service from the probe."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _service_intent(action, data_uri, mime_type, category, target_pkg, component, extra)
        return _main._session_from(opts).service_stop(
            spec, observe=opts["observe"], observe_pkg=opts["observe_pkg"]
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Service Stop")


@service_app.command("bind")
def service_bind(
    ctx: typer.Context,
    action: str = typer.Option("", "--action", "-A", help="Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Intent data URI"),
    mime_type: str = typer.Option("", "--mime-type", help="Intent MIME type"),
    category: list[str] = typer.Option([], "--category", "-c", help="Intent category (repeatable)"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Typed extra key=value (repeatable)"),
    flag: list[str] = typer.Option([], "--flag", help="bindService flag name (repeatable)"),
    timeout_ms: int = typer.Option(5000, "--timeout-ms", help="Connection timeout"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Bind a Service and retain its IBinder as a typed handle."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = _service_intent(action, data_uri, mime_type, category, target_pkg, component, extra)
        return _main._session_from(opts).service_bind(
            spec,
            flags=list(flag) or None,
            timeout_ms=timeout_ms,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Service Bind")


@service_app.command("msg")
def service_msg(
    ctx: typer.Context,
    handle_id: str = typer.Option("", "--handle-id", "-H", help="Existing sc_ handle from service bind"),
    action: str = typer.Option("", "--action", "-A", help="Intent action for one-shot bind"),
    target_pkg: str = typer.Option("", "--target-pkg", help="Restrict to an explicit package"),
    component: str = typer.Option("", "--component", "-n", help="Explicit pkg/.Cls component"),
    what: int = typer.Option(0, "--what", help="Message.what"),
    arg1: int = typer.Option(0, "--arg1", help="Message.arg1"),
    arg2: int = typer.Option(0, "--arg2", help="Message.arg2"),
    data: list[str] = typer.Option([], "--data", "-e", help="Typed Bundle data key=value (repeatable)"),
    expect_reply: bool = typer.Option(False, "--expect-reply", help="Await a reply Message from replyTo"),
    timeout_ms: int = typer.Option(5000, "--timeout-ms", help="Bind/reply timeout"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Send a Messenger Message to a bound remote Service and optionally capture its reply."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = (
            build_intent_spec(action=action, target_pkg=target_pkg, component=component)
            if (action or target_pkg or component)
            else None
        )
        return _main._session_from(opts).service_msg(
            handle_id=handle_id,
            intent_spec=spec,
            what=what,
            arg1=arg1,
            arg2=arg2,
            data=parse_extras(data),
            expect_reply=expect_reply,
            timeout_ms=timeout_ms,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Service Message")


@handle_app.command("list")
def handle_list(
    ctx: typer.Context,
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """List live binder and service-connection handles held by the probe."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _main._run_with_errors(lambda: _main._session_from(opts).handle_list(), as_json=opts["json"], title="Live Handles")


@handle_app.command("release")
def handle_release(
    ctx: typer.Context,
    handle_id: str = typer.Argument("", help="Handle id (b_### or sc_###) to release"),
    all_handles: bool = typer.Option(False, "--all", "--all-handles", help="Release every live handle in the probe"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Release one live handle, or every handle with --all."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        if all_handles:
            return _main._session_from(opts).handle_release(handle_id=handle_id, release_all=True)
        if not handle_id:
            raise ValueError("Provide a handle id or pass --all")
        return _main._session_from(opts).handle_release(handle_id)

    _main._run_with_errors(_run, as_json=opts["json"], title="Handle Release")


@sink_app.command("events")
def sink_events(
    ctx: typer.Context,
    limit: int = typer.Option(50, "--limit", help="Maximum events returned"),
    since_seq: int = typer.Option(0, "--since-seq", help="Only return events after this sequence number"),
    component: str = typer.Option("", "--component", help="Filter: provider | service | receiver | activity"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Read the probe's interception sink event log."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _main._run_with_errors(
        lambda: _main._session_from(opts).sink_events(limit=limit, since_seq=since_seq, component=component),
        as_json=opts["json"],
        title="Sink Events",
    )


@sink_app.command("pending-intents")
def sink_pending_intents(
    ctx: typer.Context,
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """List PendingIntents captured by the probe's sink components (pi_001, pi_002, ...)."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, observe=observe, timeout=timeout
    )
    _main._run_with_errors(
        lambda: _main._session_from(opts).sink_pending_intents(observe=opts["observe"]),
        as_json=opts["json"],
        title="Captured PendingIntents",
    )


@sink_app.command("fire-pi")
def sink_fire_pi(
    ctx: typer.Context,
    pi_id: str = typer.Argument(..., help="Captured PendingIntent id, e.g. pi_001"),
    code: int = typer.Option(0, "--code", help="Result code passed to PendingIntent.send()"),
    action: str = typer.Option("", "--action", "-A", help="Fill-in Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Fill-in Intent data URI"),
    component: str = typer.Option("", "--component", "-n", help="Fill-in Intent explicit pkg/.Cls component"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Fill-in Intent typed extra (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    observe: ObserveOpt = False,
    observe_pkg: ObservePkgOpt = None,
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Fire a captured PendingIntent from the probe, optionally merging a fill-in Intent."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        spec = (
            build_intent_spec(action=action, data_uri=data_uri, component=component, extras=list(extra))
            if (action or data_uri or component or extra)
            else None
        )
        return _main._session_from(opts).sink_fire_pending_intent(
            pi_id,
            code=code,
            fill_in_intent=spec,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _main._run_with_errors(_run, as_json=opts["json"], title=f"Fire PendingIntent {pi_id}")


@sink_app.command("clear")
def sink_clear(
    ctx: typer.Context,
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Clear the probe's interception sink event log."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _main._run_with_errors(lambda: _main._session_from(opts).sink_clear(), as_json=opts["json"], title="Sink Clear")


@bait_app.command("provider")
def bait_provider(
    ctx: typer.Context,
    path: str = typer.Option("*", "--path", help="Route path prefix, or * for all"),
    column: list[str] = typer.Option([], "--column", help="MatrixCursor column (repeatable)"),
    rows_json: str = typer.Option("", "--rows-json", help="Rows as a JSON array of objects"),
    display_name: str = typer.Option(None, "--display-name", help="OpenableColumns.DISPLAY_NAME"),
    size: int = typer.Option(None, "--size", help="OpenableColumns.SIZE"),
    text: str = typer.Option(None, "--text", help="Text payload served by openFile"),
    payload_b64: str = typer.Option(None, "--payload-b64", help="Base64 payload served by openFile"),
    mime_type: str = typer.Option(None, "--mime-type", help="getType() result"),
    delay_ms: int = typer.Option(None, "--delay-ms", help="Artificial openFile delay"),
    call_reply_json: str = typer.Option("", "--call-reply-json", help="Bundle returned by call() as JSON"),
    apply_updates: bool = typer.Option(
        False,
        "--apply-updates/--no-apply-updates",
        help="Mutate configured bait rows in-place when update() is called",
    ),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Configure the bait provider's route, rows, file payload, and call() reply."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        rows = parse_json_array(rows_json, what="--rows-json")
        if rows is not None and not all(isinstance(row, dict) for row in rows):
            raise ValueError("--rows-json must contain JSON objects")
        bait_kwargs: dict[str, Any] = {
            "path": path,
            "columns": list(column),
            "rows": rows,
            "display_name": display_name,
            "size": size,
            "text": text,
            "payload_b64": payload_b64,
            "mime_type": mime_type,
            "delay_ms": delay_ms,
            "call_reply": parse_json_object(call_reply_json, what="--call-reply-json"),
        }
        if apply_updates:
            bait_kwargs["apply_updates"] = True
        return _main._session_from(opts).bait_set_provider(**bait_kwargs)

    _main._run_with_errors(_run, as_json=opts["json"], title="Bait Provider")


@bait_app.command("activity")
def bait_activity(
    ctx: typer.Context,
    result_code: int = typer.Option(0, "--result-code", help="setResult result code"),
    auto_read_uri: bool = typer.Option(True, "--auto-read-uri/--no-auto-read-uri", help="Auto-open result data URIs"),
    action: str = typer.Option("", "--action", "-A", help="Result Intent action"),
    data_uri: str = typer.Option("", "--data-uri", "-d", help="Result Intent data URI"),
    extra: list[str] = typer.Option([], "--extra", "-e", help="Result Intent typed extra (repeatable)"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Configure the result Intent that the bait activity returns to its caller."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        spec = (
            build_intent_spec(action=action, data_uri=data_uri, extras=list(extra))
            if (action or data_uri or extra)
            else None
        )
        return _main._session_from(opts).bait_set_activity(
            result_code=result_code, auto_read_uri=auto_read_uri, intent_spec=spec
        )

    _main._run_with_errors(_run, as_json=opts["json"], title="Bait Activity")


@bait_app.command("show")
def bait_show(
    ctx: typer.Context,
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Show the current bait provider and bait activity configuration."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _main._run_with_errors(lambda: _main._session_from(opts).bait_get(), as_json=opts["json"], title="Bait Configuration")


@bait_app.command("clear")
def bait_clear(
    ctx: typer.Context,
    target: str = typer.Option("all", "--target", help="all | provider | activity"),
    serial: SerialOpt = None,
    pkg: PkgOpt = None,
    alias: AliasOpt = None,
    timeout: TimeoutOpt = None,
    json_out: JsonOpt = False,
) -> None:
    """Clear bait provider routes, bait activity reply, or both."""
    import catdroid.cli.main as _main

    opts = _main._ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, json_out=json_out, timeout=timeout
    )
    _main._run_with_errors(
        lambda: _main._session_from(opts).bait_clear(target=target), as_json=opts["json"], title="Bait Clear"
    )
