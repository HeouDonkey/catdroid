"""NDJSON socket client with keep-alive reuse, automatic BootstrapProvider wakeup, and retry."""

from __future__ import annotations

import inspect
import json
import socket
import threading
import time
import uuid
from typing import Any, Self

from catdroid.adb.client import AdbClient
from catdroid.core.errors import AdbError, ProtocolError, format_tool_error


class _Connection:
    """One live TCP connection to the forwarded agent socket plus its buffered line reader."""

    __slots__ = ("sock", "reader", "port", "last_used")

    def __init__(self, sock: socket.socket, port: int) -> None:
        self.sock = sock
        self.reader = sock.makefile("rb")
        self.port = port
        self.last_used = time.monotonic()

    def close(self) -> None:
        try:
            self.reader.close()
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


IDEMPOTENT_OPS: frozenset[str] = frozenset({
    "ping",
    "env.info",
    "vis.packages",
    "vis.package",
    "vis.resolve",
    "fs.check",
    "provider.query",
    "provider.read",
    "broadcast.listen",
    "handle.list",
    "sink.events",
    "sink.pending_intents",
    "bait.get",
    "binder.list",
    "binder.ping",
    "binder.inspect",
    "dex.status",
})

# Fast read-only ops expected to reply in milliseconds when the probe is awake. Using a short
# pre-wakeup probe timeout lets an Android Cached-App-Freezer frozen socket fail fast (~1.5s)
# and immediately wake BootstrapProvider instead of stalling for the full 10-20s timeout.
_FAST_PRE_WAKEUP_OPS: frozenset[str] = frozenset({
    "ping",
    "env.info",
    "vis.packages",
    "vis.package",
    "vis.resolve",
    "fs.check",
    "binder.list",
    "binder.ping",
})
_PRE_WAKEUP_FAST_TIMEOUT_S = 1.5


class AgentClient:
    """Communicates with a specific installed CatDroid probe package over adb-forwarded NDJSON.

    With ``keep_alive`` (the default) the TCP connection to the agent is reused across requests:
    the agent's ``ControlServer`` loops over NDJSON lines on one socket. A stale cached socket
    (agent restarted, forward recreated) fails fast with EOF and is silently replaced once
    before the heavier ``wakeup_provider`` path runs.
    """

    def __init__(
        self,
        adb: AdbClient,
        pkg: str,
        *,
        keep_alive: bool = True,
        keep_alive_ttl_s: float = 15.0,
    ) -> None:
        self.adb = adb
        self.pkg = pkg
        self.socket_name = f"catdroid_{pkg}"
        self.keep_alive = keep_alive
        self.keep_alive_ttl_s = max(0.0, float(keep_alive_ttl_s))
        self._lock = threading.Lock()
        self._conn: _Connection | None = None
        self._last_epoch: str | None = None
        self._send_trace = threading.local()

    # ------------------------------------------------------------------
    # Keep-alive connection cache
    # ------------------------------------------------------------------

    def _take_conn(self, port: int) -> _Connection | None:
        """Detach the cached connection, dropping it if its port changed or TTL expired."""
        with self._lock:
            conn, self._conn = self._conn, None
        if conn is None:
            return None
        if conn.port != port:
            conn.close()
            return None
        if self.keep_alive_ttl_s > 0 and (time.monotonic() - conn.last_used) >= self.keep_alive_ttl_s:
            conn.close()
            return None
        return conn

    def _keep_or_close(self, conn: _Connection) -> None:
        with self._lock:
            if self.keep_alive and self._conn is None:
                self._conn = conn
                return
        conn.close()

    def close(self) -> None:
        """Close the cached keep-alive socket (if any). The client stays usable afterwards."""
        with self._lock:
            conn, self._conn = self._conn, None
        if conn is not None:
            conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def _ensure_forward(self, *, force_refresh: bool = False) -> int:
        if force_refresh:
            # Evict the memoized port first; adb objects without a cache (test doubles) just
            # re-run their own ensure_forward below.
            invalidate = getattr(self.adb, "invalidate_forward_cache", None)
            if callable(invalidate):
                invalidate(self.socket_name)
        return self.adb.ensure_forward(self.socket_name)

    # ------------------------------------------------------------------
    # Request path
    # ------------------------------------------------------------------

    def _record_epoch(self, res: dict[str, Any]) -> None:
        epoch = res.get("epoch")
        if isinstance(epoch, str) and epoch:
            self._last_epoch = epoch

    @staticmethod
    def _annotate_retry(res: dict[str, Any], *, count: int, reason: str) -> dict[str, Any]:
        if count > 0:
            res["retried"] = True
            res["retry_count"] = count
            res["retry_reason"] = reason
        return res

    def _warm_non_idempotent(self, timeout_s: float) -> str | None:
        ping_res = self.request("ping", {}, timeout_s=min(timeout_s, 5.0))
        epoch = ping_res.get("epoch")
        if isinstance(epoch, str) and epoch:
            self._last_epoch = epoch
            return epoch
        return self._last_epoch

    def _build_ping_line(self, timeout_s: float) -> bytes:
        ping_id = f"req_{uuid.uuid4().hex[:8]}"
        return (
            json.dumps(
                {
                    "id": ping_id,
                    "op": "ping",
                    "timeout_ms": int(min(timeout_s, 3.0) * 1000),
                    "params": {},
                },
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")

    def _probe_same_epoch(self, timeout_s: float) -> tuple[str | None, int | None]:
        ping_timeout = min(timeout_s, 3.0)
        for attempt in range(2):
            try:
                if attempt == 0:
                    port = self._ensure_forward()
                else:
                    try:
                        port = self._ensure_forward(force_refresh=True)
                    except TypeError:
                        port = self._ensure_forward()
                res = self._open_and_send(port, self._build_ping_line(timeout_s), ping_timeout)
                epoch = res.get("epoch")
                if isinstance(epoch, str) and epoch:
                    self._last_epoch = epoch
                    return epoch, port
                return None, port
            except (OSError, ProtocolError):
                if attempt == 1:
                    return None, None
        return None, None

    def _send_with_cached_or_new(self, port: int, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        conn = self._take_conn(port)
        self._send_trace.attempted = False
        if conn is not None:
            return self._exchange(conn, raw_line, timeout_s)
        return self._open_and_send(port, raw_line, timeout_s)

    def _request_non_idempotent(
        self,
        op: str,
        req_id: str,
        payload: dict[str, Any],
        raw_line: bytes,
        timeout_s: float,
    ) -> dict[str, Any]:
        expected_epoch = self._warm_non_idempotent(timeout_s)
        port = self._ensure_forward()
        retry_count = 0
        retry_reason = ""

        try:
            res = self._send_with_cached_or_new(port, raw_line, timeout_s)
            self._record_epoch(res)
            return res
        except (OSError, ProtocolError) as first_exc:
            exc: Exception = first_exc
            if not getattr(self._send_trace, "attempted", False):
                # Connect failed before any bytes were written: wake via idempotent ping first
                # (never pass a non-idempotent payload into _request_with_wakeup's retry loop).
                ping_res = self._request_with_wakeup(
                    self._build_ping_line(timeout_s), min(timeout_s, 5.0)
                )
                self._record_epoch(ping_res)
                ping_epoch = ping_res.get("epoch")
                if isinstance(ping_epoch, str) and ping_epoch:
                    expected_epoch = ping_epoch
                retry_count = 1
                retry_reason = "pre_send_connect_wakeup"
                port = self._ensure_forward()
                try:
                    res = self._send_with_cached_or_new(port, raw_line, timeout_s)
                    self._record_epoch(res)
                    return self._annotate_retry(res, count=retry_count, reason=retry_reason)
                except (OSError, ProtocolError) as second_exc:
                    exc = second_exc
                    if not getattr(self._send_trace, "attempted", False):
                        raise ProtocolError(
                            "ERR_AGENT_UNREACHABLE",
                            f"Probe {self.pkg} remained unreachable before sending {op!r}: {second_exc}",
                            {"package_name": self.pkg, "socket": self.socket_name, "op": op, "req_id": req_id},
                        ) from second_exc

            if isinstance(exc, ProtocolError) and exc.code == "ERR_SOCKET_TIMEOUT":
                raise ProtocolError(
                    "ERR_AMBIGUOUS_EXECUTION",
                    f"Non-idempotent op {op!r} ({req_id}) timed out after send ({exc}); "
                    "refusing automatic retry because execution state is ambiguous.",
                    {
                        "op": op,
                        "req_id": req_id,
                        "expected_epoch": expected_epoch,
                        "reason": "socket_timeout",
                    },
                ) from exc

            current_epoch, probe_port = self._probe_same_epoch(timeout_s)
            if (
                expected_epoch is not None
                and current_epoch == expected_epoch
                and probe_port is not None
            ):
                # Enforce expected_epoch atomically on the agent so even if the probe restarts
                # between _probe_same_epoch and this retry, a new epoch refuses execution.
                guarded_payload = dict(payload)
                guarded_payload["expected_epoch"] = expected_epoch
                guarded_line = (json.dumps(guarded_payload, separators=(",", ":")) + "\n").encode("utf-8")
                try:
                    res = self._send_with_cached_or_new(probe_port, guarded_line, timeout_s)
                except (OSError, ProtocolError) as retry_exc:
                    raise ProtocolError(
                        "ERR_AMBIGUOUS_EXECUTION",
                        f"Non-idempotent op {op!r} ({req_id}) failed again on same-epoch "
                        f"dedupe retry ({retry_exc}); refusing further automatic retries.",
                        {
                            "op": op,
                            "req_id": req_id,
                            "expected_epoch": expected_epoch,
                            "current_epoch": current_epoch,
                            "reason": "dedupe_retry_failed",
                        },
                    ) from retry_exc
                err_obj = res.get("error") if isinstance(res, dict) else None
                if (
                    not res.get("ok", True)
                    and isinstance(err_obj, dict)
                    and err_obj.get("code") == "ERR_EPOCH_MISMATCH"
                ):
                    actual_epoch = err_obj.get("actual_epoch") or res.get("epoch")
                    raise ProtocolError(
                        "ERR_AMBIGUOUS_EXECUTION",
                        f"Refusing retry for non-idempotent op {op!r} ({req_id}): agent epoch "
                        f"changed before dedupe retry ({expected_epoch!r} -> {actual_epoch!r}).",
                        {
                            "op": op,
                            "req_id": req_id,
                            "expected_epoch": expected_epoch,
                            "current_epoch": actual_epoch,
                            "reason": "epoch_mismatch",
                        },
                    )
                self._record_epoch(res)
                return self._annotate_retry(res, count=retry_count + 1, reason="same_epoch_dedupe")

            raise ProtocolError(
                "ERR_AMBIGUOUS_EXECUTION",
                f"Refusing automatic retry for non-idempotent op {op!r} ({req_id}) after "
                f"transport failure: agent epoch changed or restarted "
                f"({expected_epoch!r} -> {current_epoch!r}). Verify target state before re-issuing.",
                {
                    "op": op,
                    "req_id": req_id,
                    "expected_epoch": expected_epoch,
                    "current_epoch": current_epoch,
                    "reason": "epoch_changed",
                },
            ) from exc

    def request(
        self,
        op: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 10.0,
    ) -> dict[str, Any]:
        req_id = f"req_{uuid.uuid4().hex[:8]}"
        payload = {
            "id": req_id,
            "op": op,
            "timeout_ms": int(timeout_s * 1000),
            "params": params or {},
        }
        raw_line = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")

        if op not in IDEMPOTENT_OPS:
            return self._request_non_idempotent(op, req_id, payload, raw_line, timeout_s)

        port = self._ensure_forward()
        conn = self._take_conn(port)
        # A reused keep-alive socket may be stale (server closed it), so allow one silent
        # reconnect on EOF/I/O errors before wakeup. Timeouts (e.g. Cached App Freezer) must
        # never retry without calling wakeup_provider first.
        attempts = 2 if conn is not None else 1
        pre_wakeup_timeout = (
            min(float(timeout_s), _PRE_WAKEUP_FAST_TIMEOUT_S)
            if op in _FAST_PRE_WAKEUP_OPS
            else float(timeout_s)
        )
        retry_count = 0
        retry_reason = ""
        for idx in range(attempts):
            try:
                if conn is not None:
                    res = self._exchange(conn, raw_line, pre_wakeup_timeout)
                else:
                    res = self._open_and_send(port, raw_line, pre_wakeup_timeout)
                self._record_epoch(res)
                return self._annotate_retry(res, count=retry_count, reason=retry_reason)
            except (OSError, ProtocolError) as exc:
                conn = None
                is_timeout = isinstance(exc, TimeoutError) or (
                    isinstance(exc, ProtocolError) and exc.code == "ERR_SOCKET_TIMEOUT"
                )
                if is_timeout:
                    break
                if idx == 0 and attempts == 2:
                    retry_count = 1
                    retry_reason = "stale_keepalive_reconnect"
        res = self._request_with_wakeup(raw_line, timeout_s)
        self._record_epoch(res)
        return self._annotate_retry(res, count=retry_count + 1, reason="agent_wakeup")

    def _call_wakeup_provider(self, timeout_s: float) -> None:
        wakeup_fn = self.adb.wakeup_provider
        wakeup_timeout = max(float(timeout_s), 20.0)
        accepts_timeout = False
        try:
            sig = inspect.signature(wakeup_fn)
            accepts_timeout = "timeout" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            accepts_timeout = False
        if accepts_timeout:
            wakeup_fn(self.pkg, timeout=wakeup_timeout)
        else:
            wakeup_fn(self.pkg)

    def _request_with_wakeup(self, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        # Wake probe via BootstrapProvider (clears Cached App Freezer / cold start) and retry
        try:
            self._call_wakeup_provider(timeout_s)
        except Exception:
            try:
                self.adb.remove_forward_for_socket(self.socket_name)
            except Exception:
                pass
            raise
        port = self._ensure_forward(force_refresh=True)

        last_exc: Exception | None = None
        for attempt in range(4):
            try:
                return self._open_and_send(port, raw_line, timeout_s)
            except (OSError, ProtocolError) as exc:
                last_exc = exc
                if attempt < 3:
                    time.sleep(0.05 * (attempt + 1))
        raise ProtocolError(
            "ERR_AGENT_UNREACHABLE",
            f"Probe {self.pkg} failed to respond after wakeup: {last_exc}",
            {"package_name": self.pkg, "socket": self.socket_name},
        ) from last_exc

    def _open_and_send(self, port: int, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        sock = socket.create_connection(("127.0.0.1", port), timeout=timeout_s)
        return self._exchange(_Connection(sock, port), raw_line, timeout_s)

    def _exchange(self, conn: _Connection, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        """Run one request on ``conn``, caching it afterwards when keep-alive is enabled."""
        try:
            parsed = self._send_once_on_sock(conn, raw_line, timeout_s)
        except BaseException:
            conn.close()
            raise
        conn.last_used = time.monotonic()
        self._keep_or_close(conn)
        return parsed

    def _send_once(self, port: int, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        """Open a throw-away connection, run one request, and always close it."""
        conn = _Connection(socket.create_connection(("127.0.0.1", port), timeout=timeout_s), port)
        try:
            return self._send_once_on_sock(conn, raw_line, timeout_s)
        finally:
            conn.close()

    def _send_once_on_sock(self, conn: _Connection, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        """Write one request line and read NDJSON frames until the terminal ``type: result`` frame.

        Streaming operations (e.g. ``broadcast.listen``) emit zero or more ``type: event`` frames
        first; their ``data`` payloads are collected into ``result["events"]``.
        """
        sock = conn.sock
        sock.settimeout(timeout_s)
        self._send_trace.attempted = True
        sock.sendall(raw_line)
        events: list[Any] = []
        reader = conn.reader
        while True:
            try:
                line = reader.readline()
            except TimeoutError as exc:
                raise ProtocolError(
                    "ERR_SOCKET_TIMEOUT",
                    f"Timed out waiting for probe response after {timeout_s}s: {exc}",
                ) from exc
            except OSError as exc:
                raise ProtocolError(
                    "ERR_SOCKET_IO",
                    f"Socket I/O error waiting for probe response: {exc}",
                ) from exc
            if not line:
                if events:
                    raise ProtocolError(
                        "ERR_EMPTY_RESPONSE",
                        "Probe closed socket after streaming events without a final result",
                    )
                raise ProtocolError("ERR_EMPTY_RESPONSE", "Probe closed socket without response")
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProtocolError(
                    "ERR_INVALID_JSON", f"Malformed NDJSON from probe: {exc}"
                ) from exc
            if not isinstance(parsed, dict):
                raise ProtocolError("ERR_INVALID_ENVELOPE", "Probe frame must be a JSON object")
            if parsed.get("type") == "event":
                events.append(parsed.get("data", parsed))
                continue
            if events:
                data = parsed.get("data")
                echoed = data.get("events") if isinstance(data, dict) else None
                if echoed != events:
                    parsed["events"] = events
            return parsed
