"""M3 CLI surfaces: binder, UNIX-domain socket, and in-memory DEX commands."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import typer

from catdroid.cli._common import ObserveDelayOpt, ObserveFilterOpt, UserOpt
from catdroid.protocol.typed import (
    parse_extras,
    parse_invoke_arg,
    parse_json_array,
    parse_json_object,
    parse_parcel_arg,
)

binder_app = typer.Typer(help="Enumerate services, ping binders, and transact declarative Parcels.")
socket_app = typer.Typer(help="Probe abstract or filesystem UNIX-domain sockets from the sandbox.")
dex_app = typer.Typer(help="Compile and run Java DEX snippets in memory through InMemoryDexClassLoader.")


@binder_app.command("list")
def binder_list(
    ctx: typer.Context,
    filter_str: str = typer.Option("", "--filter", help="Substring filter on service name"),
    probe: bool = typer.Option(False, "--probe", "--probe-reachability", help="Probe reachability and interface descriptors"),
    limit: int = typer.Option(200, "--limit", help="Maximum services returned"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    user: UserOpt = None,
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """List ServiceManager services, optionally probing SELinux find reachability."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, user=user, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).binder_list(
            filter_str=filter_str, probe_reachability=probe, limit=limit
        )

    _run_with_errors(_run, as_json=opts["json"], title="Binder Services")


@binder_app.command("ping")
def binder_ping(
    ctx: typer.Context,
    service: str = typer.Option("", "--service", help="ServiceManager service name"),
    handle_id: str = typer.Option("", "--handle", "-H", help="Existing b_ handle id"),
    cache_handle: bool = typer.Option(False, "--cache-handle", help="Store the binder as a b_ handle"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    user: UserOpt = None,
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Ping a service binder or a cached handle and read its interface descriptor."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, user=user, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).binder_ping(
            service=service, handle_id=handle_id, cache_handle=cache_handle
        )

    _run_with_errors(_run, as_json=opts["json"], title="Binder Ping")


@binder_app.command("inspect")
def binder_inspect(
    ctx: typer.Context,
    service: str = typer.Option("", "--service", help="ServiceManager service name"),
    handle_id: str = typer.Option("", "--handle", "-H", help="Existing b_ handle id"),
    interface_name: str = typer.Option("", "--interface", help="Explicit AIDL interface class name"),
    filter_str: str = typer.Option("", "--filter", help="Substring filter on method/transaction name"),
    limit: int = typer.Option(200, "--limit", help="Maximum methods returned"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    user: UserOpt = None,
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Inspect a service binder's hidden AIDL Stub methods and TRANSACTION_* codes."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, user=user, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).binder_inspect(
            service=service,
            handle_id=handle_id,
            interface_name=interface_name,
            filter_str=filter_str,
            limit=limit,
        )

    _run_with_errors(_run, as_json=opts["json"], title="Binder AIDL Inspect")


@binder_app.command("invoke")
def binder_invoke(
    ctx: typer.Context,
    service: str = typer.Option("", "--service", help="ServiceManager service name"),
    handle_id: str = typer.Option("", "--handle", "-H", help="Existing b_ handle id"),
    method: str = typer.Option(..., "--method", "-m", help="AIDL method name on <descriptor>$Stub"),
    interface_name: str = typer.Option("", "--interface", help="Explicit AIDL interface class name"),
    arg: list[str] = typer.Option(
        [],
        "--arg",
        help="Method arg (plain string, JSON scalar/container, or typed shorthand like i32:1, parcelable:intent:{...})",
    ),
    args_json: str = typer.Option("", "--args-json", help="Method arguments as a JSON array"),
    param_type: list[str] = typer.Option(
        [],
        "--param-type",
        help="Expected parameter type name per arg to disambiguate overloads (repeatable)",
    ),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    user: UserOpt = None,
    observe: bool = typer.Option(False, "--observe"),
    observe_pkg: str | None = typer.Option(None, "--observe-pkg"),
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Invoke a hidden AIDL method via Stub.asInterface(binder) after HiddenApiBypass."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        user=user,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        if args_json.strip() and arg:
            raise ValueError("Pass either --args-json or repeatable --arg, not both")
        parsed_args = (
            parse_json_array(args_json, what="--args-json")
            if args_json.strip()
            else [parse_invoke_arg(raw) for raw in arg]
        )
        return _session_from(opts).binder_invoke(
            method,
            service=service,
            handle_id=handle_id,
            interface_name=interface_name,
            args=parsed_args,
            param_types=list(param_type) or None,
            observe=opts["observe"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Binder AIDL Invoke")


@binder_app.command("transact")
def binder_transact(
    ctx: typer.Context,
    service: str = typer.Option("", "--service", help="ServiceManager service name"),
    handle_id: str = typer.Option("", "--handle", "-H", help="Existing b_ handle id"),
    code: str = typer.Option("PING", "--code", help="Numeric code or PING/INTERFACE/DUMP/SHELL/FIRST"),
    method: str = typer.Option(
        "", "--method", help="Resolve Stub.TRANSACTION_<method> code automatically via HiddenApiBypass"
    ),
    interface_token: str = typer.Option("", "--interface-token", help="Explicit writeInterfaceToken value"),
    auto_token: bool = typer.Option(
        True, "--auto-token/--no-auto-token", help="Auto-write binder.getInterfaceDescriptor()"
    ),
    arg: list[str] = typer.Option([], "--arg", help="Typed Parcel arg, e.g. token:android.app.IActivityManager (repeatable)"),
    reply: list[str] = typer.Option([], "--reply", "--reply-spec", help="Ordered reply type, e.g. str or i32 (repeatable)"),
    oneway: bool = typer.Option(False, "--oneway", help="Send with FLAG_ONEWAY (no reply)"),
    read_exception: bool = typer.Option(
        True, "--read-exception/--no-read-exception", help="Call Parcel.readException() before decoding"
    ),
    max_reply_bytes: int = typer.Option(4096, "--max-reply-bytes", help="Reply preview cap"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    user: UserOpt = None,
    observe: bool = typer.Option(False, "--observe"),
    observe_pkg: str | None = typer.Option(None, "--observe-pkg"),
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Perform a raw Binder transact with declarative Parcel arguments and reply decoding."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        user=user,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        args = [parse_parcel_arg(raw) for raw in arg]
        extra: dict[str, Any] = {"method": method} if method else {}
        return _session_from(opts).binder_transact(
            service=service,
            handle_id=handle_id,
            code=code,
            interface_token=interface_token,
            auto_token=auto_token,
            args=args,
            reply_spec=list(reply),
            oneway=oneway,
            read_exception=read_exception,
            max_reply_bytes=max_reply_bytes,
            observe=opts["observe"],
            **extra,
        )

    _run_with_errors(_run, as_json=opts["json"], title="Binder Transact")


@socket_app.command("probe")
def socket_probe(
    ctx: typer.Context,
    address: str = typer.Argument(..., help="Socket name or filesystem path"),
    namespace: str = typer.Option("", "--namespace", help="abstract | filesystem | reserved (auto by leading /)"),
    sock_type: str = typer.Option("stream", "--type", "--sock-type", help="stream | dgram | seqpacket"),
    text: str | None = typer.Option(None, "--text", "--send-text", help="UTF-8 payload to send"),
    data_b64: str | None = typer.Option(None, "--b64", "--send-b64", help="Base64 payload to send"),
    shutdown_output: bool = typer.Option(False, "--shutdown-output", help="Half-close after sending"),
    read_bytes: int = typer.Option(4096, "--read-bytes", help="Maximum bytes to read"),
    timeout_ms: int = typer.Option(2000, "--timeout-ms", help="Read timeout in milliseconds"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    observe: bool = typer.Option(False, "--observe"),
    observe_pkg: str | None = typer.Option(None, "--observe-pkg"),
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Connect to a UNIX-domain socket, optionally send bytes, and capture the reply."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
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
        return _session_from(opts).socket_probe(
            address,
            namespace=namespace,
            sock_type=sock_type,
            send_text=text,
            send_b64=data_b64,
            shutdown_output=shutdown_output,
            read_bytes=read_bytes,
            timeout_ms=timeout_ms,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
        )

    _run_with_errors(_run, as_json=opts["json"], title="Socket Probe")


@dex_app.command("run")
def dex_run(
    ctx: typer.Context,
    code: str | None = typer.Option(None, "--code", help="Inline Java source"),
    file: Path | None = typer.Option(None, "--file", exists=True, dir_okay=False, help="Java source file"),
    dex_file: Path | None = typer.Option(None, "--dex", "--dex-file", exists=True, dir_okay=False, help="Precompiled .dex file"),
    class_name: str | None = typer.Option(None, "--class", "--class-name", help="Fully-qualified entrypoint class"),
    method_name: str = typer.Option("run", "--method", "--method-name", help="Static entrypoint method name"),
    arg: list[str] = typer.Option([], "--arg", help="Typed key=value entrypoint arg (repeatable)"),
    args_json: str = typer.Option("", "--args-json", help="Entrypoint args as a JSON object"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Bypass the SHA-256 DEX compile cache"),
    exempt_hidden_api: bool = typer.Option(
        True,
        "--exempt-hidden-api/--no-exempt-hidden-api",
        help="Apply HiddenApiBypass before loading the DEX (default: enabled)",
    ),
    extra_classpath: list[Path] = typer.Option(
        [],
        "--cp",
        "--classpath",
        help="Compile-only extra JAR or classes directory (repeatable)",
    ),
    aidl_files: list[Path] = typer.Option(
        [],
        "--aidl",
        help="AIDL file to compile with aidl -> javac -> d8 before running (repeatable)",
    ),
    aidl_include: list[Path] = typer.Option(
        [],
        "--aidl-include",
        help="Additional -I search root for .aidl imports (repeatable)",
    ),
    capture_stdout: bool = typer.Option(
        True, "--capture-stdout/--no-capture-stdout", help="Capture per-thread stdout/stderr"
    ),
    session: str = typer.Option(
        "", "--session", help="Reuse or update a named persistent DEX session inside the probe"
    ),
    reset_session: bool = typer.Option(
        False, "--reset-session", help="Discard the named DEX session and reload the DEX cleanly"
    ),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    user: UserOpt = None,
    observe: bool = typer.Option(False, "--observe"),
    observe_pkg: str | None = typer.Option(None, "--observe-pkg"),
    observe_delay_ms: ObserveDelayOpt = 0,
    observe_filter: ObserveFilterOpt = [],
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Compile Java on the host and run a static entrypoint from an in-memory DEX."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx,
        serial=serial,
        pkg=pkg,
        alias=alias,
        user=user,
        json_out=json_out,
        observe=observe,
        observe_pkg=observe_pkg,
        observe_delay_ms=observe_delay_ms,
        observe_filter=observe_filter,
        timeout=timeout,
    )

    def _run() -> dict[str, Any]:
        provided = [value is not None for value in (code, file, dex_file)]
        count = sum(provided)
        if count > 1:
            raise ValueError("dex run requires at most one of --code, --file, or --dex")
        if count == 0 and not (session.strip() and class_name and class_name.strip()):
            raise ValueError(
                "dex run requires one of --code, --file, or --dex "
                "(or --session + --class to reuse an already-loaded session)"
            )

        parsed_args = parse_json_object(args_json, what="--args-json") or {}
        parsed_args.update(parse_extras(arg))

        extra: dict[str, Any] = {}
        if extra_classpath:
            extra["extra_classpath"] = [str(p) for p in extra_classpath]
        if aidl_files:
            extra["aidl_files"] = [str(p) for p in aidl_files]
        if aidl_include:
            extra["aidl_include_dirs"] = [str(p) for p in aidl_include]
        if session.strip():
            extra["session"] = session.strip()
        if reset_session:
            extra["reset_session"] = True

        return _session_from(opts).dex_run_java(
            code=code,
            file=file,
            dex_file=dex_file,
            class_name=class_name,
            method_name=method_name,
            args=parsed_args,
            use_cache=not no_cache,
            capture_stdout=capture_stdout,
            exempt_hidden_api=exempt_hidden_api,
            observe=opts["observe"],
            observe_pkg=opts["observe_pkg"],
            **extra,
        )

    _run_with_errors(_run, as_json=opts["json"], title="DEX Run")


@dex_app.command("status")
def dex_status(
    ctx: typer.Context,
    session: str = typer.Option("", "--session", help="Filter sessions and threads to one DEX session name"),
    all_threads: bool = typer.Option(False, "--all-threads", help="Include all JVM threads, not just DEX-spawned ones"),
    stack: bool = typer.Option(False, "--stack", help="Include Java stack frames for each live thread"),
    filter_str: str = typer.Option("", "--filter", help="Substring filter on thread name"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    user: UserOpt = None,
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Inspect persistent DEX sessions, shared state keys, and live DEX-spawned threads."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, user=user, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).dex_status(
            session=session,
            all_threads=all_threads,
            include_stack=stack,
            name_filter=filter_str,
        )

    _run_with_errors(_run, as_json=opts["json"], title="DEX Status")


@dex_app.command("reset")
def dex_reset(
    ctx: typer.Context,
    session: str = typer.Option("", "--session", help="Clear one named DEX session"),
    reset_all: bool = typer.Option(False, "--all", help="Clear all DEX sessions and shared state"),
    clear_state: bool = typer.Option(False, "--clear-state", help="Clear ProbeContext shared state map"),
    interrupt_all: bool = typer.Option(False, "--interrupt-all", help="Interrupt all live DEX-spawned threads (scoped to --session when given)"),
    interrupt_thread_id: int | None = typer.Option(None, "--interrupt-thread-id", help="Interrupt a live DEX-spawned thread by numeric ID"),
    interrupt_name: str = typer.Option("", "--interrupt-name", help="Interrupt live DEX-spawned threads matching substring"),
    serial: str | None = typer.Option(None, "-s", "--serial"),
    pkg: str | None = typer.Option(None, "-p", "--pkg"),
    alias: str | None = typer.Option(None, "-a", "--alias"),
    user: UserOpt = None,
    timeout: float | None = typer.Option(None, "--timeout"),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Clear DEX sessions/state and optionally interrupt live DEX-spawned background threads."""
    from catdroid.cli.main import _ctx_opts, _run_with_errors, _session_from

    opts = _ctx_opts(
        ctx, serial=serial, pkg=pkg, alias=alias, user=user, json_out=json_out, timeout=timeout
    )

    def _run() -> dict[str, Any]:
        return _session_from(opts).dex_reset(
            session=session,
            reset_all=reset_all,
            clear_state=clear_state,
            interrupt_all=interrupt_all,
            interrupt_thread_id=interrupt_thread_id,
            interrupt_name=interrupt_name,
        )

    _run_with_errors(_run, as_json=opts["json"], title="DEX Reset")