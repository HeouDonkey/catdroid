"""Broadcast CLI commands (`catdroid broadcast ...`)."""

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
    _intent_from,
)

broadcast_app = typer.Typer(help="Send broadcasts and capture broadcast deliveries in probes.")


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
