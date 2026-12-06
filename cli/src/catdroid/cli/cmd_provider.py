"""ContentProvider CLI commands (`catdroid provider ...`)."""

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
    _values_from,
)
from catdroid.protocol import parse_extras

provider_app = typer.Typer(help="Query, mutate, call, and open files on ContentProviders.")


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
