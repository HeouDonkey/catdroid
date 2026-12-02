"""Low-level probes: raw Binder transacts, UNIX-domain sockets, and in-memory DEX execution."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import TYPE_CHECKING, Any, Sequence

if TYPE_CHECKING:  # pragma: no cover - import-time only for static type checkers
    from catdroid.dex import DexResult


class _LowLevelMixin:
    """Binder, LocalSocket, and DexClassLoader probes beneath the Intent-level IPC surface."""

    # ------------------------------------------------------------------
    # Binder
    # ------------------------------------------------------------------

    def binder_list(
        self,
        *,
        filter_str: str = "",
        probe_reachability: bool = False,
        limit: int = 200,
        observe: bool = False,
    ) -> dict[str, Any]:
        return self._call(
            "binder.list",
            {
                "filter": filter_str,
                "probe_reachability": bool(probe_reachability),
                "limit": int(limit),
            },
            observe=observe,
        )

    def binder_ping(
        self,
        service: str = "",
        *,
        handle_id: str = "",
        cache_handle: bool = False,
        observe: bool = False,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"cache_handle": bool(cache_handle)}
        if service:
            params["service"] = service
        if handle_id:
            params["handle_id"] = handle_id
        if not service and not handle_id:
            raise ValueError("binder_ping requires service or handle_id")
        return self._call("binder.ping", params, observe=observe)

    def binder_inspect(
        self,
        service: str = "",
        *,
        handle_id: str = "",
        interface_name: str = "",
        filter_str: str = "",
        limit: int = 200,
        observe: bool = False,
    ) -> dict[str, Any]:
        if not service and not handle_id and not interface_name:
            raise ValueError("binder_inspect requires service, handle_id, or interface_name")
        params: dict[str, Any] = {"filter": filter_str, "limit": int(limit)}
        if service:
            params["service"] = service
        if handle_id:
            params["handle_id"] = handle_id
        if interface_name:
            params["interface_name"] = interface_name
        return self._call("binder.inspect", params, observe=observe)

    def binder_invoke(
        self,
        method: str,
        *,
        service: str = "",
        handle_id: str = "",
        interface_name: str = "",
        args: list[Any] | None = None,
        param_types: list[str] | None = None,
        observe: bool = False,
    ) -> dict[str, Any]:
        if not service and not handle_id:
            raise ValueError("binder_invoke requires service or handle_id")
        if not method or not method.strip():
            raise ValueError("binder_invoke requires a non-empty method name")
        params: dict[str, Any] = {"method": method.strip()}
        if service:
            params["service"] = service
        if handle_id:
            params["handle_id"] = handle_id
        if interface_name:
            params["interface_name"] = interface_name
        if args is not None:
            params["args"] = list(args)
        if param_types:
            params["param_types"] = list(param_types)
        return self._call("binder.invoke", params, observe=observe)

    def binder_transact(
        self,
        service: str = "",
        *,
        handle_id: str = "",
        code: int | str = "PING",
        method: str = "",
        interface_token: str = "",
        auto_token: bool = True,
        args: list[dict[str, Any]] | None = None,
        reply_spec: list[str] | None = None,
        oneway: bool = False,
        read_exception: bool = True,
        max_reply_bytes: int = 4096,
        observe: bool = False,
    ) -> dict[str, Any]:
        if not service and not handle_id:
            raise ValueError("binder_transact requires service or handle_id")
        params: dict[str, Any] = {
            "code": code,
            "auto_token": bool(auto_token),
            "oneway": bool(oneway),
            "read_exception": bool(read_exception),
            "max_reply_bytes": int(max_reply_bytes),
        }
        if method:
            params["method"] = method
        if service:
            params["service"] = service
        if handle_id:
            params["handle_id"] = handle_id
        if interface_token:
            params["interface_token"] = interface_token
        if args is not None:
            params["args"] = args
        if reply_spec is not None:
            params["reply_spec"] = reply_spec
        return self._call("binder.transact", params, observe=observe)

    # ------------------------------------------------------------------
    # LocalSocket
    # ------------------------------------------------------------------

    def socket_probe(
        self,
        address: str,
        *,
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
        params: dict[str, Any] = {
            "address": address,
            "sock_type": sock_type,
            "shutdown_output": bool(shutdown_output),
            "read_bytes": int(read_bytes),
            "timeout_ms": int(timeout_ms),
        }
        if namespace:
            params["namespace"] = namespace
        if send_b64 is not None:
            params["send_b64"] = send_b64
        elif send_text is not None:
            params["send_text"] = send_text
        return self._call(
            "socket.probe",
            params,
            observe=observe,
            observe_pkg=observe_pkg,
            timeout_s=max(self.timeout_s, timeout_ms / 1000.0 + 5.0),
        )

    # ------------------------------------------------------------------
    # In-memory DEX
    # ------------------------------------------------------------------

    def dex_run(
        self,
        class_name: str,
        *,
        dex_b64: str = "",
        dex_bytes: bytes | None = None,
        method_name: str = "run",
        args: dict[str, Any] | None = None,
        capture_stdout: bool = True,
        exempt_hidden_api: bool = True,
        timeout_s: float | None = None,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        if dex_bytes is not None:
            dex_b64 = base64.b64encode(dex_bytes).decode("ascii")
        if not dex_b64:
            raise ValueError("dex_run requires dex_b64 or dex_bytes")
        params: dict[str, Any] = {
            "dex_b64": dex_b64,
            "class_name": class_name,
            "method_name": method_name,
            "args": dict(args or {}),
            "capture_stdout": bool(capture_stdout),
            "exempt_hidden_api": bool(exempt_hidden_api),
        }
        return self._call(
            "dex.run",
            params,
            observe=observe,
            observe_pkg=observe_pkg,
            timeout_s=timeout_s if timeout_s is not None else max(self.timeout_s, 20.0),
        )

    def dex_run_java(
        self,
        *,
        code: str | None = None,
        file: str | Path | None = None,
        dex_file: str | Path | None = None,
        class_name: str | None = None,
        method_name: str = "run",
        args: dict[str, Any] | None = None,
        use_cache: bool = True,
        capture_stdout: bool = True,
        exempt_hidden_api: bool = True,
        extra_classpath: Sequence[str | Path] | None = None,
        aidl_files: Sequence[str | Path] | None = None,
        aidl_include_dirs: Sequence[str | Path] | None = None,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        """Compile Java (and optional AIDL/extra JARs) on the host, then run via InMemoryDexClassLoader."""
        import catdroid.sdk.session as _session_mod

        provided = [value is not None for value in (code, file, dex_file)]
        if sum(provided) != 1:
            raise ValueError("dex_run_java requires exactly one of code, file, or dex_file")

        compiled: DexResult
        if dex_file is not None:
            if not class_name:
                raise ValueError("dex_file requires class_name")
            compiled = _session_mod.load_precompiled_dex(dex_file, class_name)
            precompiled = True
        else:
            source = code if code is not None else Path(file).read_text(encoding="utf-8")  # type: ignore[arg-type]
            compile_kwargs: dict[str, Any] = {}
            if extra_classpath:
                compile_kwargs["extra_classpath"] = list(extra_classpath)
            if aidl_files:
                compile_kwargs["aidl_files"] = list(aidl_files)
            if aidl_include_dirs:
                compile_kwargs["aidl_include_dirs"] = list(aidl_include_dirs)
            compiled = _session_mod.compile_java(
                source, class_name, use_cache=use_cache, **compile_kwargs
            )
            precompiled = False

        payload = self.dex_run(
            class_name=compiled.class_name,
            dex_bytes=compiled.dex_bytes,
            method_name=method_name,
            args=args,
            capture_stdout=capture_stdout,
            exempt_hidden_api=exempt_hidden_api,
            observe=observe,
            observe_pkg=observe_pkg,
        )
        payload["compile"] = compiled.to_dict()
        payload["compile"]["precompiled"] = precompiled
        return payload
