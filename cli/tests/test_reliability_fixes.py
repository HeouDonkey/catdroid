"""Regression tests for replay safety, provider denial metadata, bait updates, observe filters, and devices -s."""

from __future__ import annotations

import json
import re
import socket
import threading
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.adb.client import DeviceRecord
from catdroid.adb.observer import ObservationSession
from catdroid.protocol.client import IDEMPOTENT_OPS, AgentClient, ProtocolError
from catdroid.sdk._ipc import _missing_permissions
from catdroid.sdk.session import CatDroidSession


class _FakeAdb:
    def __init__(self, port: int = 0, *, allow_wakeup: bool = True, on_wakeup: Any = None) -> None:
        self.serial = "SER_TEST"
        self.user_id = None
        self.port = port
        self.woke = 0
        self.allow_wakeup = allow_wakeup
        self.on_wakeup = on_wakeup
        self.removed_sockets: list[str] = []

    def ensure_forward(self, socket_name: str) -> int:
        return self.port

    def invalidate_forward_cache(self, socket_name: str) -> None:
        return None

    def remove_forward_for_socket(self, socket_name: str) -> int:
        self.removed_sockets.append(socket_name)
        return 1

    def wakeup_provider(self, pkg: str) -> dict[str, Any]:
        self.woke += 1
        if not self.allow_wakeup:
            raise AssertionError("wakeup not allowed")
        if callable(self.on_wakeup):
            self.on_wakeup(pkg)
        return {"uri": f"content://{pkg}.catdroid.bootstrap/wakeup"}


class _ScriptedAgentServer:
    """Thread-backed loopback TCP NDJSON server scripted per received line."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.requests: list[dict[str, Any]] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop:
            try:
                self._sock.settimeout(0.2)
                conn, _ = self._sock.accept()
            except OSError:
                continue
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            reader = conn.makefile("rb")
            while not self._stop:
                line = reader.readline()
                if not line:
                    return
                req = json.loads(line.decode("utf-8"))
                self.requests.append(req)
                action = self._handler(req, conn)
                if action == "close":
                    return
                if action == "hang":
                    threading.Event().wait(1.0)
                    return

    def close(self) -> None:
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


def _reply(conn: socket.socket, req: dict[str, Any], *, epoch: str = "ep1", **extra: Any) -> None:
    payload = {
        "id": req["id"],
        "type": "result",
        "ok": True,
        "outcome": "allowed",
        "epoch": epoch,
        "pid": 1001,
        "duration_ms": 1,
        "data": {"op": req["op"]},
        "error": None,
    }
    payload.update(extra)
    conn.sendall((json.dumps(payload) + "\n").encode("utf-8"))


def test_non_idempotent_warms_cold_connection_without_marking_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert "broadcast.send" not in IDEMPOTENT_OPS
    assert "provider.update" not in IDEMPOTENT_OPS
    assert "ping" in IDEMPOTENT_OPS
    assert "provider.query" in IDEMPOTENT_OPS

    def handler(req: dict[str, Any], conn: socket.socket) -> str:
        _reply(conn, req, epoch="ep_warm")
        return "keep"

    srv = _ScriptedAgentServer(handler)
    try:
        client = AgentClient(_FakeAdb(), "dev.catdroid.test")  # type: ignore[arg-type]
        monkeypatch.setattr(client, "_ensure_forward", lambda: srv.port)
        res = client.request("broadcast.send", {"action": "x.A"})
        assert [r["op"] for r in srv.requests] == ["ping", "broadcast.send"]
        assert "retried" not in res
        assert "retry_count" not in res
    finally:
        client.close()
        srv.close()


def test_non_idempotent_same_epoch_eof_uses_dedupe_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_send_ids: list[str] = []

    def handler(req: dict[str, Any], conn: socket.socket) -> str:
        if req["op"] == "ping":
            _reply(conn, req, epoch="ep_same")
            return "keep"
        seen_send_ids.append(req["id"])
        if len(seen_send_ids) == 1:
            return "close"
        _reply(conn, req, epoch="ep_same", deduped=True)
        return "keep"

    srv = _ScriptedAgentServer(handler)
    client = AgentClient(_FakeAdb(), "dev.catdroid.test")  # type: ignore[arg-type]
    try:
        monkeypatch.setattr(client, "_ensure_forward", lambda: srv.port)
        res = client.request("broadcast.send", {"action": "x.B"})
        assert len(seen_send_ids) == 2
        assert seen_send_ids[0] == seen_send_ids[1]
        assert res["deduped"] is True
        assert res["retried"] is True
        assert res["retry_count"] == 1
        assert res["retry_reason"] == "same_epoch_dedupe"
    finally:
        client.close()
        srv.close()


def test_non_idempotent_epoch_change_raises_ambiguous_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pings = 0
    sends = 0

    def handler(req: dict[str, Any], conn: socket.socket) -> str:
        nonlocal pings, sends
        if req["op"] == "ping":
            pings += 1
            _reply(conn, req, epoch="ep1" if pings == 1 else "ep2")
            return "keep"
        sends += 1
        return "close"

    srv = _ScriptedAgentServer(handler)
    client = AgentClient(_FakeAdb(), "dev.catdroid.test")  # type: ignore[arg-type]
    try:
        monkeypatch.setattr(client, "_ensure_forward", lambda: srv.port)
        with pytest.raises(ProtocolError) as exc_info:
            client.request("broadcast.send", {"action": "x.CRASH"})
        assert exc_info.value.code == "ERR_AMBIGUOUS_EXECUTION"
        assert sends == 1
    finally:
        client.close()
        srv.close()


def test_non_idempotent_timeout_raises_ambiguous_execution_without_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sends = 0

    def handler(req: dict[str, Any], conn: socket.socket) -> str:
        nonlocal sends
        if req["op"] == "ping":
            _reply(conn, req, epoch="ep1")
            return "keep"
        sends += 1
        return "hang"

    srv = _ScriptedAgentServer(handler)
    client = AgentClient(_FakeAdb(), "dev.catdroid.test")  # type: ignore[arg-type]
    try:
        monkeypatch.setattr(client, "_ensure_forward", lambda: srv.port)
        with pytest.raises(ProtocolError) as exc_info:
            client.request("provider.update", {"uri": "content://a/b"}, timeout_s=0.15)
        assert exc_info.value.code == "ERR_AMBIGUOUS_EXECUTION"
        assert sends == 1
    finally:
        client.close()
        srv.close()


def test_idempotent_stale_keepalive_reports_retried_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0

    def handler(req: dict[str, Any], conn: socket.socket) -> str:
        nonlocal calls
        calls += 1
        if calls == 2:
            # Drop the second request on the pooled keep-alive socket.
            return "close"
        _reply(conn, req, epoch="ep1")
        return "keep"

    srv = _ScriptedAgentServer(handler)
    client = AgentClient(_FakeAdb(), "dev.catdroid.test")  # type: ignore[arg-type]
    try:
        monkeypatch.setattr(client, "_ensure_forward", lambda: srv.port)
        first = client.request("env.info")
        assert "retried" not in first
        second = client.request("env.info")
        assert second["retried"] is True
        assert second["retry_count"] == 1
        assert second["retry_reason"] == "stale_keepalive_reconnect"
    finally:
        client.close()
        srv.close()


def test_missing_permissions_extracts_provider_permission_field() -> None:
    res = {
        "ok": True,
        "outcome": "denied",
        "error": {
            "code": "ERR_PROVIDER_PERMISSION",
            "message": "Provider com.android.bluetooth.opp requires android.permission.ACCESS_BLUETOOTH_SHARE",
            "missing_permission": "android.permission.ACCESS_BLUETOOTH_SHARE",
        },
    }
    assert _missing_permissions(res) == ["android.permission.ACCESS_BLUETOOTH_SHARE"]


def test_bait_set_provider_apply_updates_plumbing(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, dict[str, Any]]] = []
    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent", timeout_s=2.0)
    monkeypatch.setattr(
        session.agent,
        "request",
        lambda op, params=None, timeout_s=10.0: seen.append((op, dict(params or {})))
        or {"ok": True, "outcome": "allowed", "data": {}},
    )

    session.bait_set_provider(path="/items", rows=[{"_id": 1, "v": "a"}])
    assert "apply_updates" not in seen[-1][1]

    session.bait_set_provider(path="/items", rows=[{"_id": 1, "v": "a"}], apply_updates=True)
    assert seen[-1][1]["apply_updates"] is True


def test_cli_bait_provider_apply_updates_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    calls: list[dict[str, Any]] = []

    class _FakeSess:
        def __init__(self, **_kw: Any) -> None:
            pass

        def bait_set_provider(self, **kw: Any) -> dict[str, Any]:
            calls.append(kw)
            return {"ok": True, "outcome": "allowed", "data": kw}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeSess)
    res = CliRunner().invoke(
        cli_app,
        ["bait", "provider", "--apply-updates", "--rows-json", '[{"_id":1}]', "--json"],
    )
    assert res.exit_code == 0, res.output
    assert calls[0]["apply_updates"] is True


def test_observation_delay_and_case_insensitive_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr("catdroid.adb.observer.time.sleep", lambda s: slept.append(s))

    class _MockObsAdb:
        def device_logcat_marker(self) -> tuple[str, set[str]]:
            return "12-02 10:00:00.000", set()

        def top_activity(self) -> str:
            return "com.pkg/.Main"

        def pidof(self, pkg: str) -> int | None:
            return 42

        def logcat_since(self, marker: str, prev: set[str]) -> list[str]:
            return [
                "12-02 10:00:00.100  I/NoiseTag: ignore me",
                "12-02 10:00:00.200  D/BtOppService: Received OPP intent",
                "12-02 10:00:00.250  E/SecurityException: Permission Denial",
            ]

    with ObservationSession(
        _MockObsAdb(),  # type: ignore[arg-type]
        delay_ms=250,
        extra_filters=["btoppservice"],
    ) as obs:
        collected = obs.collect()

    assert slept == [pytest.approx(0.25)]
    assert collected["observe_delay_ms"] == 250
    assert collected["observe_filters"] == ["btoppservice"]
    assert len(collected["logcat_lines"]) == 2
    assert any("BtOppService" in line for line in collected["logcat_lines"])
    assert not any("NoiseTag" in line for line in collected["logcat_lines"])


def test_cli_devices_serial_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli import main as main_mod

    monkeypatch.setattr(
        main_mod,
        "list_devices",
        lambda **_kw: [
            DeviceRecord(serial="SER1", state="device", model="Pixel"),
            DeviceRecord(serial="SER2", state="device", model="OnePlus"),
        ],
    )
    runner = CliRunner()

    res_all = runner.invoke(main_mod.app, ["devices", "--json"])
    assert res_all.exit_code == 0, res_all.output
    assert json.loads(res_all.stdout)["count"] == 2

    res_after = runner.invoke(main_mod.app, ["devices", "-s", "SER2", "--json"])
    assert res_after.exit_code == 0, res_after.output
    data_after = json.loads(res_after.stdout)
    assert data_after["count"] == 1
    assert data_after["data"]["devices"][0]["serial"] == "SER2"

    res_before = runner.invoke(main_mod.app, ["-s", "SER1", "devices", "--json"])
    assert res_before.exit_code == 0, res_before.output
    data_before = json.loads(res_before.stdout)
    assert data_before["count"] == 1
    assert data_before["data"]["devices"][0]["serial"] == "SER1"


def test_cli_observe_delay_and_filter_plumbing(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    init_kwargs: list[dict[str, Any]] = []

    class _ObsSess:
        def __init__(self, **kw: Any) -> None:
            init_kwargs.append(kw)

        def provider_query(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _ObsSess)
    res = CliRunner().invoke(
        cli_app,
        [
            "provider",
            "query",
            "content://a/b",
            "--observe",
            "--observe-delay-ms",
            "300",
            "--observe-filter",
            "BtOpp",
            "--observe-filter",
            "CustomTag",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    assert init_kwargs[0]["observe_delay_ms"] == 300
    assert init_kwargs[0]["observe_filters"] == ["BtOpp", "CustomTag"]


def test_idempotent_ops_match_command_router_and_exclude_mutating_ops() -> None:
    router_src = (
        Path(__file__).resolve().parents[2]
        / "agent/src/dev/catdroid/agent/server/CommandRouter.java"
    ).read_text(encoding="utf-8")
    router_ops = set(re.findall(r'case\s+"([a-z0-9_.]+)"\s*:', router_src))
    assert IDEMPOTENT_OPS <= router_ops, f"Unknown ops in IDEMPOTENT_OPS: {IDEMPOTENT_OPS - router_ops}"
    for non_idempotent in (
        "broadcast.send",
        "provider.insert",
        "provider.update",
        "provider.delete",
        "provider.call",
        "provider.write",
        "activity.start",
        "service.start",
        "binder.invoke",
        "binder.transact",
        "dex.run",
        "sink.fire_pending_intent",
    ):
        assert non_idempotent not in IDEMPOTENT_OPS


def test_non_idempotent_same_epoch_retry_sends_expected_epoch_and_handles_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_reqs: list[dict[str, Any]] = []

    def handler(req: dict[str, Any], conn: socket.socket) -> str:
        if req["op"] == "ping":
            _reply(conn, req, epoch="ep_a")
            return "keep"
        seen_reqs.append(req)
        if len(seen_reqs) == 1:
            return "close"
        # Simulate probe restarting right between _probe_same_epoch and the guarded retry.
        payload = {
            "id": req["id"],
            "type": "result",
            "ok": False,
            "outcome": "error",
            "epoch": "ep_b",
            "pid": 2002,
            "duration_ms": 1,
            "data": None,
            "error": {
                "code": "ERR_EPOCH_MISMATCH",
                "message": "Agent epoch mismatch",
                "expected_epoch": req.get("expected_epoch"),
                "actual_epoch": "ep_b",
            },
        }
        conn.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        return "keep"

    srv = _ScriptedAgentServer(handler)
    client = AgentClient(_FakeAdb(srv.port), "dev.catdroid.test", keep_alive=False)  # type: ignore[arg-type]
    try:
        with pytest.raises(ProtocolError) as exc_info:
            client.request("broadcast.send", {"action": "x.RACE"})
        assert exc_info.value.code == "ERR_AMBIGUOUS_EXECUTION"
        assert exc_info.value.details.get("reason") == "epoch_mismatch"
        assert exc_info.value.details.get("expected_epoch") == "ep_a"
        assert exc_info.value.details.get("current_epoch") == "ep_b"
        assert len(seen_reqs) == 2
        assert seen_reqs[0]["id"] == seen_reqs[1]["id"]
        assert "expected_epoch" not in seen_reqs[0]
        assert seen_reqs[1]["expected_epoch"] == "ep_a"
    finally:
        client.close()
        srv.close()


def test_non_idempotent_pre_send_wakeup_pings_first_and_never_replays_on_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sends = 0

    def handler(req: dict[str, Any], conn: socket.socket) -> str:
        nonlocal sends
        if req["op"] == "ping":
            _reply(conn, req, epoch="ep_woke")
            return "keep"
        sends += 1
        return "hang"

    srv = _ScriptedAgentServer(handler)
    closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_sock.bind(("127.0.0.1", 0))
    dead_port = closed_sock.getsockname()[1]
    closed_sock.close()

    adb = _FakeAdb(srv.port)
    client = AgentClient(adb, "dev.catdroid.test", keep_alive=False)  # type: ignore[arg-type]
    port_calls = 0

    def _dynamic_forward(*, force_refresh: bool = False) -> int:
        nonlocal port_calls
        port_calls += 1
        # 1st call: warm ping succeeds on srv.port; 2nd call: connect fails before send;
        # after wakeup ping, 3rd+ calls return live srv.port.
        return dead_port if port_calls == 2 else srv.port

    monkeypatch.setattr(client, "_ensure_forward", _dynamic_forward)
    try:
        with pytest.raises(ProtocolError) as exc_info:
            client.request("provider.delete", {"uri": "content://a/b"}, timeout_s=0.15)
        assert exc_info.value.code == "ERR_AMBIGUOUS_EXECUTION"
        assert adb.woke == 1
        # Must execute at most once after wakeup ping (never 4x inside _request_with_wakeup).
        assert sends == 1
    finally:
        client.close()
        srv.close()


def test_cli_m3_and_mcp_observe_delay_and_filter_plumbing(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app
    from catdroid.mcp import server as mcp_srv

    cli_kwargs: list[dict[str, Any]] = []

    class _FakeSess:
        def __init__(self, **kw: Any) -> None:
            cli_kwargs.append(kw)

        def socket_probe(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {}}

        def provider_query(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeSess)
    res = CliRunner().invoke(
        cli_app,
        [
            "socket",
            "probe",
            "my_sock",
            "--observe",
            "--observe-delay-ms",
            "400",
            "--observe-filter",
            "SocketTag",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    assert cli_kwargs[-1]["observe_delay_ms"] == 400
    assert cli_kwargs[-1]["observe_filters"] == ["SocketTag"]

    mcp_kwargs: list[dict[str, Any]] = []

    def _capture_session(*_a: Any, **kw: Any) -> _FakeSess:
        mcp_kwargs.append(kw)
        return _FakeSess()

    monkeypatch.setattr(mcp_srv, "_session", _capture_session)
    out = mcp_srv.catdroid_provider(
        operation="query",
        uri="content://a/b",
        observe=True,
        observe_delay_ms=250,
        observe_filters=["BtOpp"],
    )
    assert out["ok"] is True
    assert mcp_kwargs[-1]["observe_delay_ms"] == 250
    assert mcp_kwargs[-1]["observe_filters"] == ["BtOpp"]
