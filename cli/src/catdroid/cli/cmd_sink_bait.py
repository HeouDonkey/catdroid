"""Sink and Bait CLI commands (`catdroid sink ...`, `catdroid bait ...`)."""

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
from catdroid.protocol import build_intent_spec, parse_json_array, parse_json_object

sink_app = typer.Typer(help="Read or clear the in-probe interception sink event log.")
bait_app = typer.Typer(help="Configure the exported bait provider/activity used as attack surface.")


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
