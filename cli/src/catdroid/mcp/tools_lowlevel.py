"""MCP tools: raw Binder transacts, UNIX-domain sockets, and in-memory DEX execution."""

from __future__ import annotations

from typing import Any

from catdroid.mcp._core import _guard, mcp_server
from catdroid.protocol import parse_invoke_arg

# ---------------------------------------------------------------------------
# 8. Binder
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_binder",
    description=(
        "Raw & hidden-AIDL Binder access without root. operation='list' enumerates ServiceManager "
        "services; operation='ping' resolves a service/handle and reads its descriptor; "
        "operation='inspect' reflects <descriptor>$Stub methods and TRANSACTION_* codes after "
        "HiddenApiBypass; operation='invoke' calls a hidden AIDL method through Stub.asInterface "
        "with JSON or typed args; operation='transact' performs a raw Parcel transact (pass code "
        "or method name to auto-resolve Stub.TRANSACTION_<method>). Args accept typed dicts "
        "{'t','v'} or shorthand strings ('s:x', 'i32:1', 'token:android.app.IActivityManager', "
        "'parcelable:intent:{...}', 'parcel_blob:[...]')."
    ),
)
@_guard
def catdroid_binder(
    operation: str,
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    service: str = "",
    handle_id: str = "",
    filter_str: str = "",
    probe_reachability: bool = False,
    limit: int = 100,
    cache_handle: bool = False,
    code: str = "PING",
    method: str = "",
    interface_name: str = "",
    param_types: list[str] | None = None,
    interface_token: str = "",
    auto_token: bool = True,
    args: list[Any] | None = None,
    reply_spec: list[str] | None = None,
    oneway: bool = False,
    read_exception: bool = True,
    max_reply_bytes: int = 4096,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    op = (operation or "").strip().lower()
    session = _srv_mod._session(serial, alias, pkg)

    if op == "list":
        return session.binder_list(
            filter_str=filter_str,
            probe_reachability=probe_reachability,
            limit=limit,
            observe=observe,
        )
    if op == "ping":
        return session.binder_ping(
            service=service,
            handle_id=handle_id,
            cache_handle=cache_handle,
            observe=observe,
        )
    if op == "inspect":
        return session.binder_inspect(
            service=service,
            handle_id=handle_id,
            interface_name=interface_name or interface_token,
            filter_str=filter_str,
            limit=limit,
            observe=observe,
        )
    if op == "invoke":
        parsed = [parse_invoke_arg(item) for item in (args or [])]
        return session.binder_invoke(
            method,
            service=service,
            handle_id=handle_id,
            interface_name=interface_name or interface_token,
            args=parsed,
            param_types=list(param_types) if param_types else None,
            observe=observe,
        )
    if op == "transact":
        extra: dict[str, Any] = {"method": method} if method else {}
        return session.binder_transact(
            service=service,
            handle_id=handle_id,
            code=code,
            interface_token=interface_token,
            auto_token=auto_token,
            args=_srv_mod._parcel_args(args),
            reply_spec=list(reply_spec) if reply_spec is not None else None,
            oneway=oneway,
            read_exception=read_exception,
            max_reply_bytes=max_reply_bytes,
            observe=observe,
            **extra,
        )
    raise ValueError("catdroid_binder operation must be list, ping, inspect, invoke, or transact")


# ---------------------------------------------------------------------------
# 9. UNIX domain socket
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_socket",
    description=(
        "Connect to an abstract or filesystem UNIX-domain socket from the Java sandbox, "
        "optionally send text/base64, half-close the write side, and capture a bounded reply. "
        "Reveals SELinux/socket-ownership enforcement that adb shell cannot observe."
    ),
)
@_guard
def catdroid_socket(
    address: str,
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    namespace: str = "",
    sock_type: str = "stream",
    send_text: str | None = None,
    send_b64: str | None = None,
    shutdown_output: bool = False,
    read_bytes: int = 4096,
    timeout_ms: int = 2000,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    return _srv_mod._session(serial, alias, pkg).socket_probe(
        address,
        namespace=namespace,
        sock_type=sock_type,
        send_text=send_text,
        send_b64=send_b64,
        shutdown_output=shutdown_output,
        read_bytes=read_bytes,
        timeout_ms=timeout_ms,
        observe=observe,
        observe_pkg=observe_pkg,
    )


# ---------------------------------------------------------------------------
# 11. In-memory DEX
# ---------------------------------------------------------------------------


@mcp_server.tool(
    name="catdroid_dex_run",
    description=(
        "Compile Java (with optional .aidl files and compile-only extra_classpath JARs) on the "
        "host (aidl + javac + d8, SHA-256 cached) and execute it inside the probe from an "
        "in-memory DEX via InMemoryDexClassLoader (exempt_hidden_api defaults to true). Provide "
        "exactly one of code, file, or dex_file."
    ),
)
@_guard
def catdroid_dex_run(
    serial: str | None = None,
    alias: str | None = None,
    pkg: str | None = None,
    code: str | None = None,
    file: str | None = None,
    dex_file: str | None = None,
    class_name: str | None = None,
    method_name: str = "run",
    args: dict[str, Any] | None = None,
    use_cache: bool = True,
    capture_stdout: bool = True,
    exempt_hidden_api: bool = True,
    extra_classpath: list[str] | None = None,
    aidl_files: list[str] | None = None,
    aidl_include_dirs: list[str] | None = None,
    observe: bool = False,
    observe_pkg: str | None = None,
) -> dict[str, Any]:
    import catdroid.mcp.server as _srv_mod

    extra: dict[str, Any] = {}
    if extra_classpath:
        extra["extra_classpath"] = list(extra_classpath)
    if aidl_files:
        extra["aidl_files"] = list(aidl_files)
    if aidl_include_dirs:
        extra["aidl_include_dirs"] = list(aidl_include_dirs)

    return _srv_mod._session(serial, alias, pkg).dex_run_java(
        code=code,
        file=file,
        dex_file=dex_file,
        class_name=class_name,
        method_name=method_name,
        args=args,
        use_cache=use_cache,
        capture_stdout=capture_stdout,
        exempt_hidden_api=exempt_hidden_api,
        observe=observe,
        observe_pkg=observe_pkg,
        **extra,
    )
