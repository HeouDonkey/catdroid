"""Sandbox IPC probes: Activity, Broadcast, ContentProvider, Service, handles, sink, and bait."""

from __future__ import annotations

from typing import Any


class _IpcMixin:
    """Intent- and Binder-level IPC probes executed from inside the probe's sandbox."""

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
