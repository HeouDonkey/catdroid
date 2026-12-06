"""Service and Handle CLI commands (`catdroid service ...`, `catdroid handle ...`)."""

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
from catdroid.protocol import build_intent_spec, parse_extras

service_app = typer.Typer(help="Start, stop, bind, and message Android Services.")
handle_app = typer.Typer(help="Inspect and release live binder/service-connection handles.")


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
