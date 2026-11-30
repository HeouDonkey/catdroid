"""NDJSON socket client with automatic BootstrapProvider wakeup and retry."""

from __future__ import annotations

import json
import socket
import time
import uuid
from typing import Any

from catdroid.adb.client import AdbClient, AdbError


class ProtocolError(RuntimeError):
    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            **({"details": self.details} if self.details else {}),
        }


class AgentClient:
    """Communicates with a specific installed CatDroid probe package over adb-forwarded NDJSON."""

    def __init__(self, adb: AdbClient, pkg: str) -> None:
        self.adb = adb
        self.pkg = pkg
        self.socket_name = f"catdroid_{pkg}"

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

        port = self.adb.ensure_forward(self.socket_name)
        try:
            return self._send_once(port, raw_line, timeout_s)
        except (OSError, ProtocolError):
            # Wake probe via BootstrapProvider (clears Cached App Freezer / cold start) and retry
            try:
                self.adb.wakeup_provider(self.pkg)
            except Exception:
                try:
                    self.adb.remove_forward_for_socket(self.socket_name)
                except Exception:
                    pass
                raise
            port = self.adb.ensure_forward(self.socket_name)

            last_exc: Exception | None = None
            for attempt in range(4):
                try:
                    return self._send_once(port, raw_line, timeout_s)
                except (OSError, ProtocolError) as exc:
                    last_exc = exc
                    if attempt < 3:
                        time.sleep(0.05 * (attempt + 1))
            raise ProtocolError(
                "ERR_AGENT_UNREACHABLE",
                f"Probe {self.pkg} failed to respond after wakeup: {last_exc}",
                {"package_name": self.pkg, "socket": self.socket_name},
            ) from last_exc

    def _send_once(self, port: int, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        """Write one request line and read NDJSON frames until the terminal ``type: result`` frame.

        Streaming operations (e.g. ``broadcast.listen``) emit zero or more ``type: event`` frames
        first; their ``data`` payloads are collected into ``result["events"]``.
        """
        with socket.create_connection(("127.0.0.1", port), timeout=timeout_s) as sock:
            sock.settimeout(timeout_s)
            sock.sendall(raw_line)
            events: list[Any] = []
            reader = sock.makefile("rb")
            try:
                while True:
                    try:
                        line = reader.readline()
                    except OSError as exc:
                        raise ProtocolError(
                            "ERR_SOCKET_TIMEOUT",
                            f"Timed out waiting for probe response after {timeout_s}s: {exc}",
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
            finally:
                try:
                    reader.close()
                except OSError:
                    pass


def format_tool_error(err: AdbError | ProtocolError | Exception) -> dict[str, Any]:
    if isinstance(err, (AdbError, ProtocolError)):
        err_dict = err.to_dict()
    else:
        # Preserve structured details from errors that expose ``to_dict`` (e.g. dex compile)
        to_dict = getattr(err, "to_dict", None)
        if callable(to_dict):
            err_dict = dict(to_dict())
        else:
            err_dict = {"code": "ERR_INTERNAL", "message": str(err)}
        err_dict.setdefault("type", type(err).__name__)
    return {
        "id": None,
        "type": "result",
        "ok": False,
        "outcome": "error",
        "epoch": None,
        "pid": None,
        "duration_ms": 0,
        "data": None,
        "error": err_dict,
    }
