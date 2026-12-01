"""High-level Python SDK session combining ADB control, spawn, protocol calls, and observation."""

from __future__ import annotations

import base64
import threading
import time
from pathlib import Path
from typing import Any

from catdroid import state
from catdroid.adb import (
    AdbClient,
    ObservationSession,
    auto_confirm_ui,
    merge_sandbox_visibility,
    parse_dumpsys_package,
    try_auto_confirm_once,
)
from catdroid.dex import compile_java, load_precompiled_dex
from catdroid.protocol import AgentClient, ProtocolError
from catdroid.spawn import (
    SPECIAL_PERMISSION_APPOPS,
    ManifestSpec,
    appop_for_permission,
    build_probe_apk,
    list_permission_presets,
    resolve_permissions,
)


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
        grant_permissions: bool = False,
        auto_confirm: bool = True,
        reinstall_on_conflict: bool = True,
        install_timeout: float = 35.0,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        apk_bytes, meta = build_probe_apk(spec, fresh_key=fresh_key)
        install_res = self.adb.install_apk(
            apk_bytes,
            package_name=spec.package_name,
            target_sdk=spec.target_sdk,
            bypass_low_target_sdk=bypass_low_target_sdk,
            grant_permissions=grant_permissions,
            reinstall_on_conflict=reinstall_on_conflict,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )
        # Clear any stale forward before updating state and verifying wakeup
        self.adb.remove_forward_for_socket(f"catdroid_{spec.package_name}")
        rec = state.record_spawn(self.serial, alias, meta)

        self.alias = alias
        self.pkg = spec.package_name
        self.agent = AgentClient(self.adb, self.pkg)
        ping_res = self.agent.request("ping", {}, timeout_s=self.timeout_s)

        out: dict[str, Any] = {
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
        if grant_permissions and getattr(spec, "permissions", None):
            live = self._read_live_perm_state()
            grant_actions = self._apply_runtime_grants(
                list(spec.permissions),
                set(live["granted"]),
                auto_confirm=auto_confirm,
            )
            out["permission_grants"] = grant_actions
        out["duration_ms"] = int((time.monotonic() - t0) * 1000)
        return out

    def install_apk(
        self,
        apk_path: str | Path,
        *,
        package_name: str | None = None,
        target_sdk: int | None = None,
        bypass_low_target_sdk: bool | None = None,
        grant_permissions: bool = False,
        reinstall_on_conflict: bool = False,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
    ) -> dict[str, Any]:
        """Install an arbitrary local APK file onto the device with optional UI auto-confirmation."""
        t0 = time.monotonic()
        resolved_path = Path(apk_path).expanduser()
        install_res = self.adb.install_apk(
            resolved_path,
            package_name=package_name,
            target_sdk=target_sdk,
            bypass_low_target_sdk=bypass_low_target_sdk,
            grant_permissions=grant_permissions,
            reinstall_on_conflict=reinstall_on_conflict,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "apk_path": str(resolved_path),
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "install": install_res,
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

    # ------------------------------------------------------------------
    # Dynamic permissions & composable presets
    # ------------------------------------------------------------------

    @staticmethod
    def perm_presets() -> dict[str, Any]:
        """List built-in composable permission presets and special AppOps mappings."""
        presets = list_permission_presets()
        return {
            "ok": True,
            "outcome": "allowed",
            "data": {
                "presets": presets,
                "special_appops": dict(SPECIAL_PERMISSION_APPOPS),
                "count": len(presets),
            },
            "error": None,
        }

    def _load_or_infer_manifest_spec(
        self,
        current_requested: list[str] | None = None,
    ) -> ManifestSpec:
        rec = state.get_probe_record(self.serial, alias=self.alias, pkg=self.pkg)
        if rec and isinstance(rec.get("manifest_spec"), dict):
            try:
                spec = ManifestSpec(**rec["manifest_spec"])
                if spec.package_name == self.pkg:
                    return spec
            except Exception:
                pass
        return ManifestSpec(
            package_name=self.pkg,
            permissions=list(current_requested or []),
            target_sdk=int(rec.get("target_sdk") or 35) if rec else 35,
            min_sdk=int(rec.get("min_sdk") or 29) if rec else 29,
        )

    def _read_live_perm_state(self) -> dict[str, Any]:
        env_res = self.agent.request("env.info", {}, timeout_s=self.timeout_s)
        if not env_res.get("ok", False):
            raise ProtocolError(
                "ERR_ENV_UNAVAILABLE",
                f"Failed to query env.info from {self.pkg}",
                {"env_result": env_res},
            )
        data = env_res.get("data") or {}
        declared = [str(p) for p in (data.get("requested_permissions") or [])]
        granted = [str(p) for p in (data.get("granted_permissions") or [])]
        granted_set = set(granted)
        declared_set = set(declared)
        denied = [p for p in declared if p not in granted_set]

        appops = self.adb.appops_get(self.pkg)
        appops_allowed = [
            perm
            for perm, op in SPECIAL_PERMISSION_APPOPS.items()
            if perm in declared_set and appops.get(op) == "allow"
        ]
        appops_relevant = {
            op: appops.get(op, "default")
            for perm, op in SPECIAL_PERMISSION_APPOPS.items()
            if perm in declared_set or op in appops
        }
        return {
            "package_name": self.pkg,
            "pid": env_res.get("pid"),
            "epoch": env_res.get("epoch"),
            "declared": declared,
            "granted": granted,
            "denied": denied,
            "appops": appops_relevant,
            "appops_allowed": appops_allowed,
        }

    def _apply_runtime_grants(
        self,
        perms: list[str],
        current_granted: set[str],
        *,
        auto_confirm: bool = True,
    ) -> dict[str, Any]:
        granted: list[str] = []
        granted_via_ui: list[str] = []
        already_granted: list[str] = []
        appops_allowed: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        shell_denied_items: list[tuple[str, dict[str, Any]]] = []
        ui_fallback_steps: list[dict[str, Any]] = []

        for perm in perms:
            op = appop_for_permission(perm)
            if op:
                res = self.adb.appops_set(self.pkg, op, "allow")
                if res.get("ok"):
                    appops_allowed.append({"permission": perm, "op": op, "mode": "allow"})
                else:
                    failed.append({"permission": perm, **res})
                continue

            if perm in current_granted:
                already_granted.append(perm)
                continue

            res = self.adb.pm_grant(self.pkg, perm)
            if res.get("ok"):
                granted.append(perm)
            elif res.get("status") == "shell_denied":
                shell_denied_items.append((perm, res))
            else:
                failed.append(res)

        if shell_denied_items:
            if not auto_confirm:
                for _, orig_res in shell_denied_items:
                    failed.append(orig_res)
            else:
                denied_perms = [perm for perm, _ in shell_denied_items]
                try:
                    ui_res = self.perm_request(
                        denied_perms,
                        auto_morph=False,
                        auto_confirm=True,
                    )
                    ui_data = ui_res.get("data") or {}
                    ui_granted = set(ui_data.get("granted") or [])
                    ui_fallback_steps = list(ui_data.get("auto_confirmed_steps") or [])
                    for perm, orig_res in shell_denied_items:
                        if perm in ui_granted:
                            granted.append(perm)
                            granted_via_ui.append(perm)
                        else:
                            failed.append(
                                {
                                    **orig_res,
                                    "ui_outcome": ui_res.get("outcome"),
                                    "ui_error": ui_res.get("error"),
                                }
                            )
                except Exception as exc:
                    for _, orig_res in shell_denied_items:
                        failed.append({**orig_res, "ui_error": str(exc)})

        return {
            "granted": granted,
            "granted_via_ui": granted_via_ui,
            "already_granted": already_granted,
            "appops_allowed": appops_allowed,
            "ui_fallback_steps": ui_fallback_steps,
            "failed": failed,
        }

    def _apply_runtime_revokes(
        self,
        perms: list[str],
        declared_set: set[str] | None = None,
    ) -> dict[str, Any]:
        revoked: list[str] = []
        appops_denied: list[dict[str, Any]] = []
        requires_morph: list[str] = []
        requires_reinstall: list[str] = []
        not_requested: list[str] = []
        failed: list[dict[str, Any]] = []

        for perm in perms:
            op = appop_for_permission(perm)
            if op:
                res = self.adb.appops_set(self.pkg, op, "deny")
                if res.get("ok"):
                    appops_denied.append({"permission": perm, "op": op, "mode": "deny"})
                else:
                    failed.append({"permission": perm, **res})
                continue

            res = self.adb.pm_revoke(self.pkg, perm)
            status = res.get("status")
            if res.get("ok"):
                revoked.append(perm)
            elif status == "shell_denied":
                if declared_set is None or perm in declared_set:
                    requires_reinstall.append(perm)
                else:
                    not_requested.append(perm)
            elif status == "not_changeable":
                if declared_set is None or perm in declared_set:
                    requires_morph.append(perm)
                else:
                    not_requested.append(perm)
            elif status == "not_requested":
                not_requested.append(perm)
            else:
                failed.append(res)

        return {
            "revoked": revoked,
            "appops_denied": appops_denied,
            "requires_morph": requires_morph,
            "requires_reinstall": requires_reinstall,
            "not_requested": not_requested,
            "failed": failed,
        }

    def perm_status(self) -> dict[str, Any]:
        """Inspect declared, granted, denied, and AppOps permissions of the installed probe."""
        if not self.adb.is_package_installed(self.pkg):
            raise ProtocolError(
                "ERR_PROBE_NOT_INSTALLED",
                f"Probe package {self.pkg} is not installed on {self.serial}",
                {"package_name": self.pkg, "serial": self.serial},
            )
        live = self._read_live_perm_state()
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": live["epoch"],
            "pid": live["pid"],
            "data": {
                "package_name": live["package_name"],
                "declared": live["declared"],
                "granted": live["granted"],
                "denied": live["denied"],
                "appops": live["appops"],
                "appops_allowed": live["appops_allowed"],
            },
            "error": None,
        }

    def perm_grant(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        auto_morph: bool = True,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
    ) -> dict[str, Any]:
        """Grant composable permissions/presets, auto-morphing Manifest when undeclared."""
        t0 = time.monotonic()
        target_perms = resolve_permissions(perms, presets)
        if not target_perms:
            raise ValueError("Specify at least one permission or preset to grant")

        morphed = False
        added_to_manifest: list[str] = []
        spawn_install: dict[str, Any] | None = None

        if not self.adb.is_package_installed(self.pkg):
            if not auto_morph:
                raise ProtocolError(
                    "ERR_PROBE_NOT_INSTALLED",
                    f"Probe package {self.pkg} is not installed (enable auto_morph to spawn)",
                    {"package_name": self.pkg},
                )
            spec = self._load_or_infer_manifest_spec([])
            spec.permissions = resolve_permissions([*spec.permissions, *target_perms])
            spawn_res = self.spawn(
                spec,
                alias=self.alias,
                grant_permissions=False,
                auto_confirm=auto_confirm,
                reinstall_on_conflict=True,
                install_timeout=install_timeout,
            )
            morphed = True
            added_to_manifest = list(target_perms)
            spawn_install = spawn_res.get("install")
            live = self._read_live_perm_state()
        else:
            live = self._read_live_perm_state()
            declared_set = set(live["declared"])
            missing_in_manifest = [p for p in target_perms if p not in declared_set]
            if missing_in_manifest:
                if not auto_morph:
                    raise ProtocolError(
                        "ERR_PERMISSION_NOT_DECLARED",
                        f"Permissions not declared in {self.pkg} Manifest: {', '.join(missing_in_manifest)}",
                        {"missing_permissions": missing_in_manifest, "package_name": self.pkg},
                    )
                spec = self._load_or_infer_manifest_spec(live["declared"])
                spec.permissions = resolve_permissions([*spec.permissions, *missing_in_manifest])
                spawn_res = self.spawn(
                    spec,
                    alias=self.alias,
                    grant_permissions=False,
                    auto_confirm=auto_confirm,
                    reinstall_on_conflict=True,
                    install_timeout=install_timeout,
                )
                morphed = True
                added_to_manifest = missing_in_manifest
                spawn_install = spawn_res.get("install")
                live = self._read_live_perm_state()

        actions = self._apply_runtime_grants(
            target_perms,
            set(live["granted"]),
            auto_confirm=auto_confirm,
        )
        final_live = self._read_live_perm_state()
        return {
            "ok": True,
            "outcome": "allowed" if not actions["failed"] else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": final_live["epoch"],
            "pid": final_live["pid"],
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "target_permissions": target_perms,
                "morphed": morphed,
                "added_to_manifest": added_to_manifest,
                "actions": actions,
                **({"install": spawn_install} if spawn_install is not None else {}),
                "declared": final_live["declared"],
                "granted": final_live["granted"],
                "denied": final_live["denied"],
                "appops_allowed": final_live["appops_allowed"],
            },
            "error": None,
        }

    def perm_revoke(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        revoke_all: bool = False,
        auto_morph: bool = True,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
    ) -> dict[str, Any]:
        """Revoke runtime/AppOps permissions or strip non-revocable permissions via Manifest morph."""
        t0 = time.monotonic()
        if not self.adb.is_package_installed(self.pkg):
            raise ProtocolError(
                "ERR_PROBE_NOT_INSTALLED",
                f"Probe package {self.pkg} is not installed on {self.serial}",
                {"package_name": self.pkg, "serial": self.serial},
            )

        live = self._read_live_perm_state()
        if revoke_all:
            target_perms = list(dict.fromkeys([*live["granted"], *live["appops_allowed"]]))
            if not target_perms:
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "serial": self.serial,
                    "alias": self.alias,
                    "package_name": self.pkg,
                    "epoch": live["epoch"],
                    "pid": live["pid"],
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                    "data": {
                        "target_permissions": [],
                        "morphed": False,
                        "removed_from_manifest": [],
                        "actions": {
                            "revoked": [],
                            "appops_denied": [],
                            "requires_morph": [],
                            "requires_reinstall": [],
                            "not_requested": [],
                            "failed": [],
                        },
                        "declared": live["declared"],
                        "granted": live["granted"],
                        "denied": live["denied"],
                        "appops_allowed": live["appops_allowed"],
                    },
                    "error": None,
                }
        else:
            target_perms = resolve_permissions(perms, presets)
            if not target_perms:
                raise ValueError("Specify permissions, --preset, or --all to revoke")

        declared_set = set(live["declared"])
        actions = self._apply_runtime_revokes(target_perms, declared_set=declared_set)

        morphed = False
        removed_from_manifest: list[str] = []
        spawn_install: dict[str, Any] | None = None
        need_clean_reinstall = bool(actions["requires_reinstall"])
        if (actions["requires_morph"] or need_clean_reinstall) and auto_morph:
            target_set = set(target_perms)
            keep_runtime = (
                [
                    p
                    for p in live["granted"]
                    if p not in target_set and appop_for_permission(p) is None
                ]
                if need_clean_reinstall
                else []
            )
            keep_appops = (
                [p for p in live["appops_allowed"] if p not in target_set]
                if need_clean_reinstall
                else []
            )

            strip_set = set(actions["requires_morph"])
            spec = self._load_or_infer_manifest_spec(live["declared"])
            spec.permissions = [p for p in spec.permissions if p not in strip_set]

            if need_clean_reinstall:
                self.adb.uninstall(self.pkg)

            spawn_res = self.spawn(
                spec,
                alias=self.alias,
                grant_permissions=False,
                auto_confirm=auto_confirm,
                reinstall_on_conflict=True,
                install_timeout=install_timeout,
            )
            morphed = True
            removed_from_manifest = list(actions["requires_morph"])
            spawn_install = spawn_res.get("install")
            actions["requires_morph"] = []
            if need_clean_reinstall:
                actions["revoked"].extend(actions["requires_reinstall"])
                actions["requires_reinstall"] = []
                spec_set = set(spec.permissions)
                restore_perms = [p for p in [*keep_runtime, *keep_appops] if p in spec_set]
                if restore_perms:
                    cur_live = self._read_live_perm_state()
                    self._apply_runtime_grants(
                        restore_perms,
                        set(cur_live["granted"]),
                        auto_confirm=auto_confirm,
                    )

        final_live = self._read_live_perm_state()
        still_granted = [
            p for p in target_perms
            if p in set(final_live["granted"]) or p in set(final_live["appops_allowed"])
        ]
        if still_granted:
            self._apply_runtime_revokes(still_granted, declared_set=set(final_live["declared"]))
            final_live = self._read_live_perm_state()

        has_blockers = bool(
            actions["requires_morph"] or actions["requires_reinstall"] or actions["failed"]
        )
        return {
            "ok": True,
            "outcome": "allowed" if not has_blockers else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": final_live["epoch"],
            "pid": final_live["pid"],
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "target_permissions": target_perms,
                "morphed": morphed,
                "removed_from_manifest": removed_from_manifest,
                "actions": actions,
                **({"install": spawn_install} if spawn_install is not None else {}),
                "declared": final_live["declared"],
                "granted": final_live["granted"],
                "denied": final_live["denied"],
                "appops_allowed": final_live["appops_allowed"],
            },
            "error": None,
        }

    def perm_set(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        grant: bool = True,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
    ) -> dict[str, Any]:
        """Declaratively converge the probe onto an exact combination of permissions/presets."""
        t0 = time.monotonic()
        if perms is None and presets is None:
            raise ValueError("Specify permissions or --preset (use --preset zero for none)")
        desired = resolve_permissions(perms, presets)
        desired_set = set(desired)

        morphed = False
        spawn_install: dict[str, Any] | None = None
        revoke_actions: dict[str, Any] = {
            "revoked": [],
            "appops_denied": [],
            "requires_morph": [],
            "requires_reinstall": [],
            "not_requested": [],
            "failed": [],
        }
        grant_actions: dict[str, Any] = {
            "granted": [],
            "granted_via_ui": [],
            "already_granted": [],
            "appops_allowed": [],
            "ui_fallback_steps": [],
            "failed": [],
        }

        if not self.adb.is_package_installed(self.pkg):
            spec = self._load_or_infer_manifest_spec([])
            spec.permissions = desired
            spawn_res = self.spawn(
                spec,
                alias=self.alias,
                grant_permissions=False,
                auto_confirm=auto_confirm,
                reinstall_on_conflict=True,
                install_timeout=install_timeout,
            )
            morphed = True
            spawn_install = spawn_res.get("install")
            live = self._read_live_perm_state()
        else:
            live = self._read_live_perm_state()
            declared_set = set(live["declared"])
            need_morph = any(p not in declared_set for p in desired)

            extra_active = [
                p
                for p in dict.fromkeys([*live["granted"], *live["appops_allowed"]])
                if p not in desired_set
            ]
            if extra_active:
                revoke_actions = self._apply_runtime_revokes(extra_active, declared_set=declared_set)
                if revoke_actions["requires_morph"] or revoke_actions["requires_reinstall"]:
                    need_morph = True

            if need_morph:
                need_clean_reinstall = bool(revoke_actions.get("requires_reinstall"))
                spec = self._load_or_infer_manifest_spec(live["declared"])
                spec.permissions = desired
                if need_clean_reinstall:
                    self.adb.uninstall(self.pkg)
                spawn_res = self.spawn(
                    spec,
                    alias=self.alias,
                    grant_permissions=False,
                    auto_confirm=auto_confirm,
                    reinstall_on_conflict=True,
                    install_timeout=install_timeout,
                )
                morphed = True
                spawn_install = spawn_res.get("install")
                revoke_actions["requires_morph"] = []
                if need_clean_reinstall:
                    revoke_actions["revoked"].extend(revoke_actions["requires_reinstall"])
                    revoke_actions["requires_reinstall"] = []
                live = self._read_live_perm_state()

        # Reconcile any lingering grants/appops outside the desired set
        stray_active = [
            p
            for p in dict.fromkeys([*live["granted"], *live["appops_allowed"]])
            if p not in desired_set
        ]
        if stray_active:
            extra_revokes = self._apply_runtime_revokes(
                stray_active, declared_set=set(live["declared"])
            )
            for k in revoke_actions:
                revoke_actions[k].extend(extra_revokes.get(k, []))
            live = self._read_live_perm_state()

        if grant and desired:
            grant_actions = self._apply_runtime_grants(
                desired,
                set(live["granted"]),
                auto_confirm=auto_confirm,
            )
            live = self._read_live_perm_state()

        return {
            "ok": True,
            "outcome": "allowed" if not (revoke_actions["failed"] or grant_actions["failed"]) else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": live["epoch"],
            "pid": live["pid"],
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "desired": desired,
                "morphed": morphed,
                "revoke_actions": revoke_actions,
                "grant_actions": grant_actions,
                **({"install": spawn_install} if spawn_install is not None else {}),
                "declared": live["declared"],
                "granted": live["granted"],
                "denied": live["denied"],
                "appops_allowed": live["appops_allowed"],
            },
            "error": None,
        }

    def perm_request(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        auto_morph: bool = True,
        auto_confirm: bool = True,
        timeout_s: float | None = None,
        install_timeout: float = 35.0,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        """Trigger a real on-device Activity.requestPermissions() flow via TrampolineActivity."""
        t0 = time.monotonic()
        target_perms = resolve_permissions(perms, presets)
        if not target_perms:
            raise ValueError("Specify at least one permission or preset to request")

        morphed = False
        added_to_manifest: list[str] = []
        if not self.adb.is_package_installed(self.pkg):
            if not auto_morph:
                raise ProtocolError(
                    "ERR_PROBE_NOT_INSTALLED",
                    f"Probe package {self.pkg} is not installed (enable auto_morph to spawn)",
                    {"package_name": self.pkg},
                )
            spec = self._load_or_infer_manifest_spec([])
            spec.permissions = resolve_permissions([*spec.permissions, *target_perms])
            self.spawn(
                spec,
                alias=self.alias,
                grant_permissions=False,
                auto_confirm=auto_confirm,
                reinstall_on_conflict=True,
                install_timeout=install_timeout,
            )
            morphed = True
            added_to_manifest = list(target_perms)
        else:
            live = self._read_live_perm_state()
            declared_set = set(live["declared"])
            missing = [p for p in target_perms if p not in declared_set]
            if missing:
                if not auto_morph:
                    raise ProtocolError(
                        "ERR_PERMISSION_NOT_DECLARED",
                        f"Permissions not declared in {self.pkg} Manifest: {', '.join(missing)}",
                        {"missing_permissions": missing, "package_name": self.pkg},
                    )
                spec = self._load_or_infer_manifest_spec(live["declared"])
                spec.permissions = resolve_permissions([*spec.permissions, *missing])
                self.spawn(
                    spec,
                    alias=self.alias,
                    grant_permissions=False,
                    auto_confirm=auto_confirm,
                    reinstall_on_conflict=True,
                    install_timeout=install_timeout,
                )
                morphed = True
                added_to_manifest = missing

        await_timeout = timeout_s if timeout_s is not None else max(self.timeout_s, 15.0)
        obs_session = (
            ObservationSession(self.adb, observe_pkg=observe_pkg) if observe else None
        )
        if obs_session is not None:
            obs_session.__enter__()
        try:
            prep = self.agent.request(
                "perm.prepare",
                {"permissions": target_perms},
                timeout_s=self.timeout_s,
            )
            if not prep.get("ok", False):
                return prep
            launch_id = (prep.get("data") or {}).get("launch_id")
            if not launch_id:
                return prep

            if auto_confirm:
                ensure_fn = getattr(self.adb, "ensure_screen_awake", None)
                if callable(ensure_fn):
                    try:
                        ensure_fn()
                    except Exception:
                        pass

            started = self.adb.start_trampoline(self.pkg, str(launch_id))
            if not started.get("started"):
                try:
                    self.agent.request(
                        "perm.await",
                        {"launch_id": launch_id, "timeout_ms": 1},
                        timeout_s=max(self.timeout_s, 5.0),
                    )
                except Exception:
                    pass
                raw = str(started.get("raw") or "").lower()
                outcome = (
                    "denied"
                    if ("permission denial" in raw or "securityexception" in raw)
                    else "target_exception"
                )
                result: dict[str, Any] = {
                    "id": prep.get("id"),
                    "type": "result",
                    "ok": True,
                    "outcome": outcome,
                    "epoch": prep.get("epoch"),
                    "pid": prep.get("pid"),
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                    "data": {
                        "launch_id": launch_id,
                        "permissions": target_perms,
                        "morphed": morphed,
                        "added_to_manifest": added_to_manifest,
                    },
                    "error": {
                        "code": "ERR_TRAMPOLINE_START_FAILED",
                        "message": started.get("raw") or "am start failed",
                    },
                    "trampoline": started,
                }
                if obs_session is not None:
                    result["observation"] = obs_session.collect()
                return result

            await_box: dict[str, Any] = {}
            tapped_steps: list[dict[str, Any]] = []

            if not auto_confirm:
                await_box["result"] = self.agent.request(
                    "perm.await",
                    {"launch_id": launch_id, "timeout_ms": int(await_timeout * 1000)},
                    timeout_s=await_timeout + 5.0,
                )
            else:
                done_evt = threading.Event()

                def _await_worker() -> None:
                    try:
                        await_box["result"] = self.agent.request(
                            "perm.await",
                            {
                                "launch_id": launch_id,
                                "timeout_ms": int(await_timeout * 1000),
                            },
                            timeout_s=await_timeout + 5.0,
                        )
                    except BaseException as exc:  # noqa: BLE001
                        await_box["exc"] = exc
                    finally:
                        done_evt.set()

                worker = threading.Thread(target=_await_worker, daemon=True)
                worker.start()
                done_evt.wait(0.6)
                deadline = time.monotonic() + await_timeout
                last_tap: tuple[str, str, int, int, float] | None = None
                while not done_evt.is_set() and time.monotonic() < deadline and len(tapped_steps) < 10:
                    try:
                        res = try_auto_confirm_once(
                            self.adb, kind="permission", last_tap=last_tap
                        )
                    except Exception:
                        res = {"status": "error"}
                    if res.get("status") == "auth_required":
                        break
                    if res.get("status") == "tapped":
                        tapped_steps.append(
                            {
                                "activity": res.get("activity"),
                                "label": res.get("label"),
                                "x": res.get("x"),
                                "y": res.get("y"),
                                "step_kind": res.get("step_kind"),
                            }
                        )
                        last_tap = (
                            str(res.get("activity") or ""),
                            str(res.get("label") or ""),
                            int(res["x"]),
                            int(res["y"]),
                            float(res["timestamp"]),
                        )
                    done_evt.wait(0.45)
                worker.join()
                if "exc" in await_box:
                    raise await_box["exc"]

            awaited = dict(await_box["result"])
            awaited["trampoline"] = started
            awaited_data = awaited.get("data")
            if isinstance(awaited_data, dict):
                awaited_data["morphed"] = morphed
                awaited_data["added_to_manifest"] = added_to_manifest
                awaited_data["auto_confirmed_steps"] = tapped_steps
            if awaited.get("outcome") == "timeout":
                try:
                    locked = bool(self.adb.is_screen_locked())
                except Exception:
                    locked = False
                if locked:
                    if isinstance(awaited_data, dict):
                        awaited_data["screen_locked"] = True
                    err_obj = awaited.get("error")
                    if isinstance(err_obj, dict):
                        err_obj["screen_locked"] = True
                        err_obj["message"] = (
                            f"{err_obj.get('message', 'Timed out waiting for runtime permission result')} "
                            "(device screen is locked; unlock screen or use headless `catdroid perm grant`)"
                        )
            if obs_session is not None:
                awaited["observation"] = obs_session.collect()
            return awaited
        finally:
            if obs_session is not None:
                obs_session.__exit__(None, None, None)

    def ui_confirm(
        self,
        *,
        kind: str = "auto",
        timeout_s: float = 8.0,
        max_taps: int = 10,
    ) -> dict[str, Any]:
        """Auto-confirm visible install or permission dialogs safely via ADB UIAutomator."""
        t0 = time.monotonic()
        res = auto_confirm_ui(self.adb, kind=kind, timeout_s=timeout_s, max_taps=max_taps)
        return {
            "ok": bool(res.get("ok", True)),
            "outcome": res.get("outcome", "not_found"),
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": (
                {
                    "code": "ERR_INSTALL_REQUIRES_AUTH",
                    "message": str(res.get("reason") or "Authentication required in UI dialog"),
                }
                if res.get("status") == "auth_required"
                else None
            ),
        }
