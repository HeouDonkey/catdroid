"""Activity CLI commands (`catdroid activity ...`)."""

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

activity_app = typer.Typer(help="Launch Activities directly or through the BAL-bypass trampoline.")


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
