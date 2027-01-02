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
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "binder.list",
            {
                "filter": filter_str,
                "probe_reachability": bool(probe_reachability),
                "limit": int(limit),
            },
            observe=observe,
            observe_pkg=observe_pkg,
        )

    def binder_ping(
        self,
        service: str = "",
        *,
        handle_id: str = "",
        cache_handle: bool = False,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"cache_handle": bool(cache_handle)}
        if service:
            params["service"] = service
        if handle_id:
            params["handle_id"] = handle_id
        if not service and not handle_id:
            raise ValueError("binder_ping requires service or handle_id")
        return self._call("binder.ping", params, observe=observe, observe_pkg=observe_pkg)

    def binder_inspect(
        self,
        service: str = "",
        *,
        handle_id: str = "",
        interface_name: str = "",
        filter_str: str = "",
        limit: int = 200,
        observe: bool = False,
        observe_pkg: str | None = None,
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
        return self._call("binder.inspect", params, observe=observe, observe_pkg=observe_pkg)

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
        observe_pkg: str | None = None,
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
        return self._call("binder.invoke", params, observe=observe, observe_pkg=observe_pkg)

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
        observe_pkg: str | None = None,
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
        return self._call("binder.transact", params, observe=observe, observe_pkg=observe_pkg)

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
        session: str = "",
        reset_session: bool = False,
        timeout_s: float | None = None,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        if dex_bytes is not None:
            dex_b64 = base64.b64encode(dex_bytes).decode("ascii")
        clean_session = (session or "").strip()
        if not dex_b64 and not clean_session:
            raise ValueError("dex_run requires dex_b64 or dex_bytes (unless reusing a session)")
        params: dict[str, Any] = {
            "class_name": class_name,
            "method_name": method_name,
            "args": dict(args or {}),
            "capture_stdout": bool(capture_stdout),
            "exempt_hidden_api": bool(exempt_hidden_api),
        }
        if dex_b64:
            params["dex_b64"] = dex_b64
        if clean_session:
            params["session"] = clean_session
        if reset_session:
            params["reset_session"] = True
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
        session: str = "",
        reset_session: bool = False,
        extra_classpath: Sequence[str | Path] | None = None,
        aidl_files: Sequence[str | Path] | None = None,
        aidl_include_dirs: Sequence[str | Path] | None = None,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        """Compile Java (and optional AIDL/extra JARs) on the host, then run via InMemoryDexClassLoader."""
        import catdroid.sdk.session as _session_mod

        provided = [value is not None for value in (code, file, dex_file)]
        count = sum(provided)
        if count > 1:
            raise ValueError("dex_run_java requires exactly one of code, file, or dex_file")

        clean_session = (session or "").strip()
        if count == 0:
            if not (clean_session and class_name and class_name.strip()):
                raise ValueError(
                    "dex_run_java requires one of code, file, or dex_file "
                    "(or session + class_name to reuse an already-loaded DEX session)"
                )
            run_kwargs: dict[str, Any] = {
                "class_name": class_name.strip(),
                "method_name": method_name,
                "args": args,
                "capture_stdout": capture_stdout,
                "exempt_hidden_api": exempt_hidden_api,
                "session": clean_session,
                "observe": observe,
                "observe_pkg": observe_pkg,
            }
            if reset_session:
                run_kwargs["reset_session"] = True
            payload = self.dex_run(**run_kwargs)
            payload["compile"] = {
                "session": clean_session,
                "session_cached": True,
                "class_name": class_name.strip(),
                "precompiled": False,
            }
            return payload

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

        run_kwargs = {
            "class_name": compiled.class_name,
            "dex_bytes": compiled.dex_bytes,
            "method_name": method_name,
            "args": args,
            "capture_stdout": capture_stdout,
            "exempt_hidden_api": exempt_hidden_api,
            "observe": observe,
            "observe_pkg": observe_pkg,
        }
        if clean_session:
            run_kwargs["session"] = clean_session
        if reset_session:
            run_kwargs["reset_session"] = True
        payload = self.dex_run(**run_kwargs)
        payload["compile"] = compiled.to_dict()
        payload["compile"]["precompiled"] = precompiled
        return payload

    def dex_status(
        self,
        *,
        session: str = "",
        all_threads: bool = False,
        include_stack: bool = False,
        name_filter: str = "",
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        """Inspect loaded DEX sessions, shared state keys, and live DEX-spawned threads."""
        params: dict[str, Any] = {
            "all_threads": bool(all_threads),
            "include_stack": bool(include_stack),
        }
        if session and session.strip():
            params["session"] = session.strip()
        if name_filter and name_filter.strip():
            params["name_filter"] = name_filter.strip()
        return self._call("dex.status", params, observe=observe, observe_pkg=observe_pkg)

    def dex_reset(
        self,
        *,
        session: str = "",
        reset_all: bool = False,
        clear_state: bool = False,
        interrupt_all: bool = False,
        interrupt_thread_id: int | None = None,
        interrupt_name: str = "",
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        """Clear DEX sessions/state and optionally interrupt live DEX-spawned background threads."""
        params: dict[str, Any] = {
            "all": bool(reset_all),
            "clear_state": bool(clear_state),
        }
        if session and session.strip():
            params["session"] = session.strip()
        if interrupt_all:
            params["interrupt_all"] = True
        if interrupt_thread_id is not None:
            params["interrupt_thread_id"] = int(interrupt_thread_id)
        if interrupt_name and interrupt_name.strip():
            params["interrupt_name"] = interrupt_name.strip()
        return self._call("dex.reset", params, observe=observe, observe_pkg=observe_pkg)
