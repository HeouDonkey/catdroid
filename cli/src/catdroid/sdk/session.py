"""High-level Python SDK session combining ADB control, spawn, protocol calls, and observation."""

from __future__ import annotations

import base64
import time
from pathlib import Path
from typing import Any

from catdroid import state
from catdroid.adb import (
    AdbClient,
    ObservationSession,
    merge_sandbox_visibility,
    parse_dumpsys_package,
)
from catdroid.dex import compile_java, load_precompiled_dex
from catdroid.protocol import AgentClient
from catdroid.spawn import ManifestSpec, build_probe_apk


class CatDroidSession:
    """High-level programmatic session bound to one device serial and probe persona."""

    def __init__(
        self,
        *,
        serial: str | None = None,
        pkg: str | None = None,
        alias: str | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        self.adb = AdbClient(serial=serial)
        self.serial = self.adb.serial
        self.alias = alias or "default"
        self.pkg = state.resolve_package(self.serial, pkg=pkg, alias=alias)
        self.timeout_s = timeout_s
        self.agent = AgentClient(self.adb, self.pkg)

    def spawn(
        self,
        spec: ManifestSpec,
        *,
        alias: str = "default",
        fresh_key: bool = False,
        bypass_low_target_sdk: bool | None = None,
        install_timeout: float = 25.0,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        apk_bytes, meta = build_probe_apk(spec, fresh_key=fresh_key)
        install_res = self.adb.install_apk(
            apk_bytes,
            target_sdk=spec.target_sdk,
            bypass_low_target_sdk=bypass_low_target_sdk,
            install_timeout=install_timeout,
        )
        # Clear any stale forward before updating state and verifying wakeup
        self.adb.remove_forward_for_socket(f"catdroid_{spec.package_name}")
        rec = state.record_spawn(self.serial, alias, meta)

        self.alias = alias
        self.pkg = spec.package_name
        self.agent = AgentClient(self.adb, self.pkg)
        ping_res = self.agent.request("ping", {}, timeout_s=self.timeout_s)

        return {
            "ok": bool(ping_res.get("ok", True)),
            "outcome": ping_res.get("outcome", "allowed"),
            "serial": self.serial,
            "alias": alias,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "apk": meta,
            "install": install_res,
            "state": rec,
            "probe_ping": ping_res.get("data"),
        }

    def despawn(self, *, alias: str | None = None, pkg: str | None = None) -> dict[str, Any]:
        target_pkg = state.resolve_package(self.serial, pkg=pkg, alias=alias)
        removed_forwards = self.adb.remove_forward_for_socket(f"catdroid_{target_pkg}")
        uninstall_res = self.adb.uninstall(target_pkg)
        removed_state = state.remove_probe(
            self.serial,
            alias=alias if pkg is None else None,
            pkg=target_pkg,
        )
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "package_name": target_pkg,
            "removed_forwards": removed_forwards,
            "uninstall": uninstall_res,
            "removed_state": removed_state,
        }

    def _call(
        self,
        op: str,
        params: dict[str, Any] | None = None,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        call_timeout = timeout_s if timeout_s is not None else self.timeout_s
        if not observe:
            return self.agent.request(op, params, timeout_s=call_timeout)

        with ObservationSession(self.adb, observe_pkg=observe_pkg) as obs:
            res = self.agent.request(op, params, timeout_s=call_timeout)
            res["observation"] = obs.collect()
            return res

    def ping(self, *, observe: bool = False, observe_pkg: str | None = None) -> dict[str, Any]:
        return self._call("ping", {}, observe=observe, observe_pkg=observe_pkg)

    def env(self, *, observe: bool = False, observe_pkg: str | None = None) -> dict[str, Any]:
        return self._call("env.info", {}, observe=observe, observe_pkg=observe_pkg)

    def vis_packages(
        self,
        *,
        filter_str: str = "",
        third_party_only: bool = False,
        limit: int = 200,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "vis.packages",
            {"filter": filter_str, "third_party_only": third_party_only, "limit": limit},
            observe=observe,
            observe_pkg=observe_pkg,
        )

    def vis_package(
        self,
        target_pkg: str,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "vis.package",
            {"package": target_pkg},
            observe=observe,
            observe_pkg=observe_pkg or target_pkg,
        )

    def vis_resolve(
        self,
        *,
        kind: str = "activity",
        action: str = "",
        data_uri: str = "",
        mime_type: str = "",
        categories: list[str] | None = None,
        target_pkg: str = "",
        component: str = "",
        match_default_only: bool = False,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "vis.resolve",
            {
                "kind": kind,
                "action": action,
                "data_uri": data_uri,
                "mime_type": mime_type,
                "categories": categories or [],
                "package": target_pkg,
                "component": component,
                "match_default_only": match_default_only,
            },
            observe=observe,
            observe_pkg=observe_pkg or (target_pkg or None),
        )

    def fs_check(
        self,
        paths: list[str],
        *,
        read_bytes: int = 0,
        list_dir: bool = False,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "fs.check",
            {"paths": paths, "read_bytes": read_bytes, "list_dir": list_dir},
            observe=observe,
            observe_pkg=observe_pkg,
        )

    def spike_hidden_api(
        self,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call("spike.hidden_api", {}, observe=observe, observe_pkg=observe_pkg)

    # ------------------------------------------------------------------
    # Activity
    # ------------------------------------------------------------------

    def activity_start(
        self,
        intent_spec: dict[str, Any],
        *,
        mode: str = "trampoline",
        for_result: bool = False,
        auto_read_uri: bool = False,
        max_uri_bytes: int = 0,
        timeout_s: float | None = None,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        """Launch an Activity directly or through the two-phase BAL-bypass trampoline.

        Trampoline mode: ``activity.prepare`` registers a random launch_id, ``adb shell am start``
        starts the exported translucent TrampolineActivity, and (with ``for_result``)
        ``activity.await`` returns the target's result Intent, extras, and granted URI reads.
        """
        params = dict(intent_spec)
        if auto_read_uri:
            params["auto_read_uri"] = True
        if max_uri_bytes:
            params["max_uri_bytes"] = max_uri_bytes

        if mode == "direct":
            return self._call(
                "activity.start", params, observe=observe, observe_pkg=observe_pkg
            )
        if mode != "trampoline":
            raise ValueError(f"Unsupported activity launch mode: {mode!r}")

        params["for_result"] = bool(for_result)
        prep = self._call(
            "activity.prepare", params, observe=observe, observe_pkg=observe_pkg
        )
        if not prep.get("ok", False):
            return prep
        data = prep.get("data") or {}
        launch_id = data.get("launch_id")
        if not launch_id:
            return prep

        started = self.adb.start_trampoline(self.pkg, str(launch_id))
        prep["trampoline"] = started
        if not started.get("started"):
            # Consume the pending launch immediately so it cannot linger as an open proxy.
            try:
                self.agent.request(
                    "activity.await",
                    {"launch_id": launch_id, "timeout_ms": 1},
                    timeout_s=max(self.timeout_s, 5.0),
                )
            except Exception:
                pass
            raw = str(started.get("raw") or "").lower()
            if "permission denial" in raw or "securityexception" in raw:
                outcome = "denied"
            elif "does not exist" in raw or "unable to find" in raw:
                outcome = "not_found"
            else:
                outcome = "target_exception"
            return {
                "id": prep.get("id"),
                "type": "result",
                "ok": True,
                "outcome": outcome,
                "epoch": prep.get("epoch"),
                "pid": prep.get("pid"),
                "duration_ms": prep.get("duration_ms", 0),
                "data": data,
                "error": {
                    "code": "ERR_TRAMPOLINE_START_FAILED",
                    "message": started.get("raw") or "am start failed",
                },
                "trampoline": started,
            }

        if not for_result:
            return prep

        await_timeout = timeout_s if timeout_s is not None else max(self.timeout_s, 15.0)
        awaited = self._call(
            "activity.await",
            {"launch_id": launch_id, "timeout_ms": int(await_timeout * 1000)},
            observe=observe,
            observe_pkg=observe_pkg,
            timeout_s=await_timeout + 5.0,
        )
        if isinstance(awaited, dict):
            awaited["trampoline"] = started
        return awaited

    # ------------------------------------------------------------------
    # Broadcast
    # ------------------------------------------------------------------

    def broadcast_send(
        self,
        intent_spec: dict[str, Any],
        *,
        ordered: bool = False,
        receiver_permission: str = "",
        timeout_ms: int = 5000,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params = dict(intent_spec)
        params["ordered"] = bool(ordered)
        params["timeout_ms"] = int(timeout_ms)
        if receiver_permission:
            params["receiver_permission"] = receiver_permission
        return self._call(
            "broadcast.send",
            params,
            observe=observe,
            observe_pkg=observe_pkg,
            timeout_s=max(self.timeout_s, timeout_ms / 1000.0 + 5.0),
        )

    def broadcast_listen(
        self,
        *,
        actions: list[str],
        schemes: list[str] | None = None,
        categories: list[str] | None = None,
        priority: int | None = None,
        exported: bool = True,
        duration_ms: int = 5000,
        max_events: int = 20,
        auto_read_uri: bool = False,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "actions": list(actions),
            "schemes": list(schemes or []),
            "categories": list(categories or []),
            "exported": bool(exported),
            "duration_ms": int(duration_ms),
            "max_events": int(max_events),
            "auto_read_uri": bool(auto_read_uri),
        }
        if priority is not None:
            params["priority"] = int(priority)
        return self._call(
            "broadcast.listen",
            params,
            observe=observe,
            observe_pkg=observe_pkg,
            timeout_s=max(self.timeout_s, duration_ms / 1000.0 + 10.0),
        )

    # ------------------------------------------------------------------
    # ContentProvider
    # ------------------------------------------------------------------

    def provider_query(
        self,
        uri: str,
        *,
        projection: list[str] | None = None,
        selection: str = "",
        selection_args: list[str] | None = None,
        sort_order: str = "",
        limit: int = 50,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"uri": uri, "limit": int(limit)}
        if projection:
            params["projection"] = list(projection)
        if selection:
            params["selection"] = selection
        if selection_args:
            params["selection_args"] = list(selection_args)
        if sort_order:
            params["sort_order"] = sort_order
        return self._call("provider.query", params, observe=observe, observe_pkg=observe_pkg)

    def provider_insert(
        self,
        uri: str,
        values: dict[str, Any],
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "provider.insert",
            {"uri": uri, "values": values},
            observe=observe,
            observe_pkg=observe_pkg,
        )

    def provider_update(
        self,
        uri: str,
        values: dict[str, Any],
        *,
        selection: str = "",
        selection_args: list[str] | None = None,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"uri": uri, "values": values}
        if selection:
            params["selection"] = selection
        if selection_args:
            params["selection_args"] = list(selection_args)
        return self._call("provider.update", params, observe=observe, observe_pkg=observe_pkg)

    def provider_delete(
        self,
        uri: str,
        *,
        selection: str = "",
        selection_args: list[str] | None = None,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"uri": uri}
        if selection:
            params["selection"] = selection
        if selection_args:
            params["selection_args"] = list(selection_args)
        return self._call("provider.delete", params, observe=observe, observe_pkg=observe_pkg)

    def provider_call(
        self,
        uri: str,
        method: str,
        *,
        arg: str = "",
        extras: dict[str, Any] | None = None,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"uri": uri, "method": method, "arg": arg}
        if extras:
            params["extras"] = extras
        return self._call("provider.call", params, observe=observe, observe_pkg=observe_pkg)

    def provider_read(
        self,
        uri: str,
        *,
        mode: str = "r",
        max_bytes: int = 65536,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "provider.read",
            {"uri": uri, "mode": mode, "max_bytes": int(max_bytes)},
            observe=observe,
            observe_pkg=observe_pkg,
        )

    def provider_write(
        self,
        uri: str,
        *,
        text: str | None = None,
        data_b64: str | None = None,
        mode: str = "w",
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"uri": uri, "mode": mode}
        if data_b64 is not None:
            params["data_b64"] = data_b64
        else:
            params["text"] = text or ""
        return self._call("provider.write", params, observe=observe, observe_pkg=observe_pkg)

    # ------------------------------------------------------------------
    # Service
    # ------------------------------------------------------------------

    def service_start(
        self,
        intent_spec: dict[str, Any],
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call("service.start", dict(intent_spec), observe=observe, observe_pkg=observe_pkg)

    def service_stop(
        self,
        intent_spec: dict[str, Any],
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call("service.stop", dict(intent_spec), observe=observe, observe_pkg=observe_pkg)

    def service_bind(
        self,
        intent_spec: dict[str, Any],
        *,
        flags: list[str] | int | None = None,
        timeout_ms: int = 5000,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params = dict(intent_spec)
        params["timeout_ms"] = int(timeout_ms)
        if flags is not None:
            params["flags"] = flags
        return self._call(
            "service.bind",
            params,
            observe=observe,
            observe_pkg=observe_pkg,
            timeout_s=max(self.timeout_s, timeout_ms / 1000.0 + 5.0),
        )

    def service_msg(
        self,
        *,
        handle_id: str = "",
        intent_spec: dict[str, Any] | None = None,
        what: int = 0,
        arg1: int = 0,
        arg2: int = 0,
        data: dict[str, Any] | None = None,
        expect_reply: bool = False,
        timeout_ms: int = 5000,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "what": int(what),
            "arg1": int(arg1),
            "arg2": int(arg2),
            "expect_reply": bool(expect_reply),
            "timeout_ms": int(timeout_ms),
        }
        if handle_id:
            params["handle_id"] = handle_id
        elif intent_spec:
            params.update(intent_spec)
        else:
            raise ValueError("service_msg requires handle_id or an intent spec")
        if data:
            params["data"] = data
        return self._call(
            "service.msg",
            params,
            observe=observe,
            observe_pkg=observe_pkg,
            timeout_s=max(self.timeout_s, timeout_ms / 1000.0 + 5.0),
        )

    # ------------------------------------------------------------------
    # Handles
    # ------------------------------------------------------------------

    def handle_list(self, *, observe: bool = False) -> dict[str, Any]:
        return self._call("handle.list", {}, observe=observe)

    def handle_release(
        self,
        handle_id: str = "",
        *,
        release_all: bool = False,
        observe: bool = False,
    ) -> dict[str, Any]:
        if release_all:
            return self._call("handle.release", {"all": True}, observe=observe)
        if not handle_id:
            raise ValueError("handle_release requires handle_id or release_all=True")
        return self._call("handle.release", {"handle_id": handle_id}, observe=observe)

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

    def binder_transact(
        self,
        service: str = "",
        *,
        handle_id: str = "",
        code: int | str = "PING",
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
        exempt_hidden_api: bool = False,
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
        exempt_hidden_api: bool = False,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        """Compile Java on the host, then execute its entrypoint from an in-memory DEX.

        Exactly one of ``code``, ``file`` or ``dex_file`` must be supplied. Inline/file
        sources go through ``javac + d8`` (SHA-256 cached unless ``use_cache=False``);
        ``dex_file`` loads a precompiled ``classes.dex`` (``class_name`` is required).
        The resulting ``compile`` metadata mirrors ``catdroid dex run --json``.
        """
        provided = [value is not None for value in (code, file, dex_file)]
        if sum(provided) != 1:
            raise ValueError("dex_run_java requires exactly one of code, file, or dex_file")

        if dex_file is not None:
            if not class_name:
                raise ValueError("dex_file requires class_name")
            compiled = load_precompiled_dex(dex_file, class_name)
            precompiled = True
        else:
            source = code if code is not None else Path(file).read_text(encoding="utf-8")  # type: ignore[arg-type]
            compiled = compile_java(source, class_name, use_cache=use_cache)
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

    # ------------------------------------------------------------------
    # Sink
    # ------------------------------------------------------------------

    def sink_events(
        self,
        *,
        limit: int = 50,
        since_seq: int = 0,
        component: str = "",
        observe: bool = False,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": int(limit), "since_seq": int(since_seq)}
        if component:
            params["component"] = component
        return self._call("sink.events", params, observe=observe)

    def sink_clear(self, *, observe: bool = False) -> dict[str, Any]:
        return self._call("sink.clear", {}, observe=observe)

    # ------------------------------------------------------------------
    # Bait
    # ------------------------------------------------------------------

    def bait_set_provider(
        self,
        *,
        path: str = "*",
        columns: list[str] | None = None,
        rows: list[dict[str, Any]] | None = None,
        display_name: str | None = None,
        size: int | None = None,
        text: str | None = None,
        payload_b64: str | None = None,
        mime_type: str | None = None,
        delay_ms: int | None = None,
        call_reply: dict[str, Any] | None = None,
        observe: bool = False,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"path": path}
        if columns:
            params["columns"] = list(columns)
        if rows:
            params["rows"] = rows
        if display_name is not None:
            params["display_name"] = display_name
        if size is not None:
            params["size"] = int(size)
        if text is not None:
            params["text"] = text
        if payload_b64 is not None:
            params["payload_b64"] = payload_b64
        if mime_type is not None:
            params["mime_type"] = mime_type
        if delay_ms is not None:
            params["delay_ms"] = int(delay_ms)
        if call_reply:
            params["call_reply"] = call_reply
        return self._call("bait.set_provider", params, observe=observe)

    def bait_set_activity(
        self,
        *,
        result_code: int = 0,
        auto_read_uri: bool = True,
        intent_spec: dict[str, Any] | None = None,
        observe: bool = False,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "result_code": int(result_code),
            "auto_read_uri": bool(auto_read_uri),
            "intent": dict(intent_spec or {}),
        }
        return self._call("bait.set_activity", params, observe=observe)

    def bait_get(self, *, observe: bool = False) -> dict[str, Any]:
        return self._call("bait.get", {}, observe=observe)

    def bait_clear(self, *, target: str = "all", observe: bool = False) -> dict[str, Any]:
        return self._call("bait.clear", {"target": target}, observe=observe)

    def surface(self, target_pkg: str, *, with_agent: bool = True) -> dict[str, Any]:
        t0 = time.monotonic()
        raw_dump = self.adb.dumpsys_package(target_pkg)
        parsed = parse_dumpsys_package(raw_dump, target_pkg)

        sandbox_probe_pkg: str | None = None
        if with_agent and parsed.get("exists_on_device"):
            vis_res = self.vis_package(target_pkg)
            sandbox_probe_pkg = self.pkg
            parsed = merge_sandbox_visibility(parsed, vis_res.get("data"))

        return {
            "ok": True,
            "outcome": "allowed" if parsed.get("exists_on_device") else "not_found",
            "serial": self.serial,
            "probe_package": sandbox_probe_pkg,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": parsed,
            "error": None,
        }
