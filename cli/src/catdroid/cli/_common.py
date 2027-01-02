"""Shared Typer option aliases, session-option injection, JSON emitters, and error handling."""

from __future__ import annotations

import functools
import inspect
import json
import sys
import typing
from collections.abc import Callable
from typing import Annotated, Any

import typer
from rich.console import Console

from catdroid.adb import AdbError
from catdroid.dex import DexCompileError
from catdroid.protocol import ProtocolError, build_intent_spec, format_tool_error, parse_extras, parse_json_object

SerialOpt = Annotated[str | None, typer.Option("-s", "--serial", help="ADB device serial")]
PkgOpt = Annotated[str | None, typer.Option("-p", "--pkg", help="CatDroid probe package name")]
AliasOpt = Annotated[str | None, typer.Option("-a", "--alias", help="Spawned probe alias")]
JsonOpt = Annotated[bool, typer.Option("--json", help="Emit structured JSON output")]
ObserveOpt = Annotated[bool, typer.Option("--observe", help="Capture host-side logcat/AVC/activity window")]
ObservePkgOpt = Annotated[str | None, typer.Option("--observe-pkg", help="Package PID to monitor for crashes")]
ObserveDelayOpt = Annotated[
    int,
    typer.Option(
        "--observe-delay-ms",
        min=0,
        max=30000,
        help="Wait this many ms after the probe before collecting --observe output",
    ),
]
ObserveFilterOpt = Annotated[
    list[str],
    typer.Option(
        "--observe-filter",
        help="Additional case-insensitive substring filter for --observe logcat lines (repeatable)",
    ),
]
TimeoutOpt = Annotated[float | None, typer.Option("--timeout", help="Request timeout in seconds")]
UserOpt = Annotated[int | None, typer.Option("--user", help="Android user id (e.g. work profile) to target")]

console = Console()
err_console = Console(stderr=True)

_SESSION_BASE_PARAMS: tuple[inspect.Parameter, ...] = (
    inspect.Parameter("serial", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=SerialOpt),
    inspect.Parameter("pkg", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=PkgOpt),
    inspect.Parameter("alias", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=AliasOpt),
    inspect.Parameter("user", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=UserOpt),
    inspect.Parameter("timeout", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=TimeoutOpt),
    inspect.Parameter("json_out", inspect.Parameter.KEYWORD_ONLY, default=False, annotation=JsonOpt),
)
_SESSION_OBSERVE_PARAMS: tuple[inspect.Parameter, ...] = (
    inspect.Parameter("observe", inspect.Parameter.KEYWORD_ONLY, default=False, annotation=ObserveOpt),
    inspect.Parameter("observe_pkg", inspect.Parameter.KEYWORD_ONLY, default=None, annotation=ObservePkgOpt),
    inspect.Parameter("observe_delay_ms", inspect.Parameter.KEYWORD_ONLY, default=0, annotation=ObserveDelayOpt),
    inspect.Parameter("observe_filter", inspect.Parameter.KEYWORD_ONLY, default=[], annotation=ObserveFilterOpt),
)


def with_session_options(
    *, observe: bool = False
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Inject canonical session-scoped CLI options onto a Typer command from one single source.

    Merges trailing subcommand flags into ``ctx.obj`` via ``catdroid.cli.main._ctx_opts`` before
    invoking the command handler so every session command consistently accepts ``--serial``,
    ``--pkg``, ``--alias``, ``--user``, ``--timeout``, and ``--json`` (plus ``--observe*`` when
    ``observe=True``) without duplicating boilerplate across 50+ command signatures.
    """
    extra_params = (
        (*_SESSION_BASE_PARAMS[:4], *_SESSION_OBSERVE_PARAMS, *_SESSION_BASE_PARAMS[4:])
        if observe
        else _SESSION_BASE_PARAMS
    )
    extra_names = frozenset(p.name for p in extra_params)

    def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        hints = typing.get_type_hints(fn, include_extras=True)
        orig_sig = inspect.signature(fn)
        new_params: list[inspect.Parameter] = []
        new_annotations: dict[str, Any] = {}
        for name, param in orig_sig.parameters.items():
            ann = hints.get(name, param.annotation)
            new_params.append(param.replace(annotation=ann))
            if ann is not inspect.Parameter.empty:
                new_annotations[name] = ann
        for ep in extra_params:
            if ep.name not in orig_sig.parameters:
                new_params.append(ep)
                new_annotations[ep.name] = ep.annotation
        if "return" in hints:
            new_annotations["return"] = hints["return"]

        @functools.wraps(fn)
        def _wrapper(*args: Any, **kwargs: Any) -> Any:
            import catdroid.cli.main as _main

            session_kw = {k: kwargs.pop(k) for k in list(kwargs) if k in extra_names}
            ctx = kwargs.get("ctx")
            if ctx is None and args and hasattr(args[0], "obj"):
                ctx = args[0]
            if ctx is not None and hasattr(ctx, "obj"):
                ctx.obj = _main._ctx_opts(ctx, **session_kw)
            return fn(*args, **kwargs)

        _wrapper.__signature__ = orig_sig.replace(parameters=new_params)  # type: ignore[attr-defined]
        _wrapper.__annotations__ = new_annotations
        return _wrapper

    return _decorator


def _ctx_opts(
    ctx: typer.Context,
    *,
    serial: str | None = None,
    pkg: str | None = None,
    alias: str | None = None,
    json_out: bool = False,
    observe: bool = False,
    observe_pkg: str | None = None,
    observe_delay_ms: int = 0,
    observe_filter: list[str] | None = None,
    timeout: float | None = None,
    user: int | None = None,
) -> dict[str, Any]:
    base = ctx.obj if isinstance(ctx.obj, dict) else {}
    return {
        "serial": serial if serial is not None else base.get("serial"),
        "pkg": pkg if pkg is not None else base.get("pkg"),
        "alias": alias if alias is not None else base.get("alias"),
        "json": json_out or bool(base.get("json", False)),
        "observe": observe or bool(base.get("observe", False)),
        "observe_pkg": observe_pkg if observe_pkg is not None else base.get("observe_pkg"),
        "observe_delay_ms": observe_delay_ms if observe_delay_ms > 0 else int(base.get("observe_delay_ms", 0)),
        "observe_filter": list(observe_filter) if observe_filter else list(base.get("observe_filter") or []),
        "timeout": timeout if timeout is not None else float(base.get("timeout", 10.0)),
        "user": user if user is not None else base.get("user"),
    }


def _emit_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()


_HUMAN_COMPACT_PERM_KEYS = frozenset(
    {
        "declared",
        "granted",
        "denied",
        "kept_normal_permissions",
        "requested_permissions",
        "granted_permissions",
        "permissions",
    }
)
_HUMAN_COMPACT_THRESHOLD = 25


def _compact_human_data(value: Any, *, threshold: int = _HUMAN_COMPACT_THRESHOLD) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if (
                k in _HUMAN_COMPACT_PERM_KEYS
                and isinstance(v, list)
                and len(v) > threshold
            ):
                out[k] = f"<{len(v)} items; pass --json for full list>"
            else:
                out[k] = _compact_human_data(v, threshold=threshold)
        return out
    if isinstance(value, list):
        return [_compact_human_data(item, threshold=threshold) for item in value]
    return value


def _handle_result(payload: dict[str, Any], *, as_json: bool, title: str = "Result") -> None:
    ok = bool(payload.get("ok", True))
    if as_json:
        _emit_json(payload)
        raise typer.Exit(code=0 if ok else 1)

    outcome = payload.get("outcome", "unknown")
    if not ok:
        err = payload.get("error") or {}
        err_console.print(f"[red]Error[/red] ({err.get('code', outcome)}): {err.get('message', payload)}")
        raise typer.Exit(code=1)

    console.print(f"[bold cyan]{title}[/bold cyan]  outcome=[green]{outcome}[/green]")
    err = payload.get("error")
    if isinstance(err, dict) and err:
        err_console.print(
            f"[yellow]{err.get('code', outcome)}[/yellow]: {err.get('message', err)}"
        )
    data = payload.get("data") if "data" in payload else payload
    console.print_json(data=_compact_human_data(data))
    if payload.get("observation"):
        console.print("[bold yellow]Observation[/bold yellow]")
        console.print_json(data=_compact_human_data(payload["observation"]))


def _run_with_errors(fn: Any, *, as_json: bool, title: str) -> None:
    try:
        res = fn()
        _handle_result(res, as_json=as_json, title=title)
    except DexCompileError as exc:
        err_payload = {"ok": False, "outcome": "error", "error": exc.to_dict()}
        if as_json:
            _emit_json(err_payload)
        else:
            err_console.print(f"[red]{exc.code}[/red]: {exc.message}")
            if exc.diagnostics:
                err_console.print(exc.diagnostics)
        raise typer.Exit(code=1)
    except (AdbError, ProtocolError, KeyError, ValueError) as exc:
        err_payload = format_tool_error(exc)
        if as_json:
            _emit_json(err_payload)
        else:
            err_console.print(f"[red]{err_payload['error']['code']}[/red]: {err_payload['error']['message']}")
        raise typer.Exit(code=1)


def _session_from(opts: dict[str, Any]) -> Any:
    """Build the session bound to the resolved global options.

    ``CatDroidSession`` is resolved through ``catdroid.cli.main`` at call time so tests and
    embedders can swap it via ``monkeypatch.setattr("catdroid.cli.main.CatDroidSession", ...)``.
    ``user_id`` is only forwarded when ``--user`` was given so session doubles that predate it
    keep working.
    """
    import catdroid.cli.main as _main

    kwargs: dict[str, Any] = {
        "serial": opts["serial"], "pkg": opts["pkg"], "alias": opts["alias"], "timeout_s": opts["timeout"]
    }
    if opts.get("user") is not None:
        kwargs["user_id"] = opts["user"]
    if opts.get("observe_delay_ms"):
        kwargs["observe_delay_ms"] = opts["observe_delay_ms"]
    if opts.get("observe_filter"):
        kwargs["observe_filters"] = list(opts["observe_filter"])
    return _main.CatDroidSession(**kwargs)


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


def _values_from(values: list[str], values_json: str) -> dict[str, Any]:
    if values_json:
        parsed = parse_json_object(values_json, what="--values-json")
        return dict(parsed or {})
    return parse_extras(values)
