"""Regression tests for Cuttlefish full-stack audit edge-case fixes.

Covers:
1. ``CatDroidSession.reconcile_probes()`` with empty or non-default-alias devices (persist True/False).
2. ``AdbTransport/AdbClient.start_trampoline(..., wait=False)`` default omitting ``-W`` vs ``wait=True``.
3. ``AgentClient`` keep-alive TTL eviction (``keep_alive_ttl_s``) and ``_probe_same_epoch`` single
   forward-refresh retry without waking the probe or weakening ``ERR_AMBIGUOUS_EXECUTION``.
"""

from __future__ import annotations

import json
import socket
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest

from catdroid import state
from catdroid.adb.client import AdbClient
from catdroid.protocol.client import AgentClient, ProtocolError
from catdroid.sdk import CatDroidSession


def _make_ndjson_server(
    handler: Any,
) -> tuple[socket.socket, int, list[int], threading.Event]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    srv.settimeout(0.05)
    port = srv.getsockname()[1]
    accepted = [0]
    stop_evt = threading.Event()

    def _serve_conn(conn: socket.socket) -> None:
        with conn:
            reader = conn.makefile("rb")
            while not stop_evt.is_set():
                try:
                    raw = reader.readline()
                except OSError:
                    break
                if not raw:
                    break
                req = json.loads(raw.decode("utf-8"))
                action = handler(req, conn)
                if action == "close":
                    break

    def _loop() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            accepted[0] += 1
            threading.Thread(target=_serve_conn, args=(conn,), daemon=True).start()

    threading.Thread(target=_loop, daemon=True).start()
    return srv, port, accepted, stop_evt


def _send_reply(conn: socket.socket, req: dict[str, Any], *, epoch: str = "ep_1") -> None:
    payload = {
        "id": req["id"],
        "type": "result",
        "ok": True,
        "outcome": "allowed",
        "epoch": epoch,
        "pid": 1234,
        "duration_ms": 1,
        "data": {"op": req["op"]},
        "error": None,
    }
    conn.sendall((json.dumps(payload) + "\n").encode("utf-8"))


# ---------------------------------------------------------------------------
# Fix 1: reconcile_probes() without a "default" alias
# ---------------------------------------------------------------------------


def test_reconcile_probes_handles_empty_and_non_default_aliases_without_keyerror(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_path = tmp_path / "state.json"
    monkeypatch.setattr(state, "state_file_path", lambda: state_path)

    class _FakeAdb:
        serial = "SER_RECON"
        user_id = None

        def __init__(self, probes: list[dict[str, Any]]) -> None:
            self._probes = probes

        def reconcile_probes(self, *, persist: bool = True) -> list[dict[str, Any]]:
            return list(self._probes)

    def _make_sess(probes: list[dict[str, Any]]) -> CatDroidSession:
        sess = CatDroidSession.__new__(CatDroidSession)
        sess.adb = _FakeAdb(probes)  # type: ignore[assignment]
        sess.serial = "SER_RECON"
        sess.alias = "default"
        sess.user_id = None
        sess.pkg = "dev.catdroid.agent"
        sess.timeout_s = 5.0
        sess.agent = None  # type: ignore[assignment]
        return sess

    # 1. Empty device (persist=True and persist=False) -> falls back to "dev.catdroid.agent"
    for persist in (True, False):
        res_empty = _make_sess([]).reconcile_probes(persist=persist)
        assert res_empty["ok"] is True
        assert res_empty["outcome"] == "allowed"
        assert res_empty["data"]["default_package"] == "dev.catdroid.agent"
        assert res_empty["data"]["count"] == 0

    # 2. Only non-default alias (e.g. universal) -> no KeyError, falls back cleanly
    non_default = [{"alias": "universal", "package_name": "dev.catdroid.agent.universal"}]
    for persist in (True, False):
        res_non_def = _make_sess(non_default).reconcile_probes(persist=persist)
        assert res_non_def["ok"] is True
        assert res_non_def["data"]["default_package"] == "dev.catdroid.agent"
        assert res_non_def["data"]["count"] == 1

    # 3. Probes list carries an alias="default" record with persist=False -> resolves from probes directly
    with_default = [
        {"alias": "universal", "package_name": "dev.catdroid.agent.universal"},
        {"alias": "default", "package_name": "dev.catdroid.agent.permbox"},
    ]
    res_def_nopersist = _make_sess(with_default).reconcile_probes(persist=False)
    assert res_def_nopersist["ok"] is True
    assert res_def_nopersist["data"]["default_package"] == "dev.catdroid.agent.permbox"
    assert not state_path.exists()

    # 4. Persisted "default" in state.json is honored even if probes omits alias="default"
    state.record_spawn("SER_RECON", "default", {"package_name": "dev.catdroid.agent.persisted"}, path=state_path)
    res_persisted = _make_sess(non_default).reconcile_probes(persist=True)
    assert res_persisted["data"]["default_package"] == "dev.catdroid.agent.persisted"


# ---------------------------------------------------------------------------
# Fix 2: start_trampoline default omits -W, wait=True includes -W
# ---------------------------------------------------------------------------


def test_start_trampoline_wait_flag_default_and_explicit(monkeypatch: pytest.MonkeyPatch) -> None:
    client = AdbClient(serial="SER_TRAMP", adb_path="/usr/bin/adb", user_id=10)
    seen: list[list[str]] = []

    def _fake_run(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        seen.append(list(args))
        return subprocess.CompletedProcess(
            args, 0, "Starting: Intent { cmp=dev.catdroid.agent/.TrampolineActivity }\n", ""
        )

    monkeypatch.setattr(client.transport, "run", _fake_run)

    r_default = client.start_trampoline("dev.catdroid.agent", "lid_1")
    assert r_default["started"] is True
    assert "-W" not in seen[0]
    assert seen[0] == [
        "shell",
        "am",
        "start",
        "--user",
        "10",
        "--activity-multiple-task",
        "-n",
        "dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity",
        "--es",
        "catdroid_launch_id",
        "lid_1",
    ]

    r_wait = client.start_trampoline("dev.catdroid.agent", "lid_2", wait=True)
    assert r_wait["started"] is True
    assert seen[1] == [
        "shell",
        "am",
        "start",
        "--user",
        "10",
        "-W",
        "--activity-multiple-task",
        "-n",
        "dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity",
        "--es",
        "catdroid_launch_id",
        "lid_2",
    ]


# ---------------------------------------------------------------------------
# Fix 3: AgentClient keep-alive TTL eviction and _probe_same_epoch refresh
# ---------------------------------------------------------------------------


def test_agent_client_keep_alive_ttl_eviction_and_zero_disables(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = {"t": 100.0}
    monkeypatch.setattr("catdroid.protocol.client.time.monotonic", lambda: clock["t"])

    def handler(req: dict[str, Any], conn: socket.socket) -> str:
        _send_reply(conn, req, epoch="ep_ttl")
        return "keep"

    srv, port, accepted, stop_evt = _make_ndjson_server(handler)

    class _FakeAdb:
        woke = 0

        def ensure_forward(self, socket_name: str) -> int:
            return port

        def wakeup_provider(self, pkg: str) -> dict[str, Any]:
            self.woke += 1
            return {"ok": True}

    adb = _FakeAdb()
    client = AgentClient(adb, "dev.catdroid.ttl", keep_alive=True, keep_alive_ttl_s=15.0)  # type: ignore[arg-type]
    client_no_ttl = AgentClient(adb, "dev.catdroid.nottl", keep_alive=True, keep_alive_ttl_s=0.0)  # type: ignore[arg-type]
    try:
        # 1st request opens conn #1; 2nd at +10s (< 15s TTL) reuses conn #1 and refreshes last_used
        client.request("ping")
        assert accepted[0] == 1
        clock["t"] = 110.0
        client.request("env.info")
        assert accepted[0] == 1

        # At +10s from last_used (120.0), still within 15s TTL -> reuses conn #1
        clock["t"] = 120.0
        client.request("env.info")
        assert accepted[0] == 1

        # At +15.0s from last_used (135.0 >= 15.0 TTL), cached conn is evicted & conn #2 opened
        clock["t"] = 135.0
        client.request("env.info")
        assert accepted[0] == 2
        assert adb.woke == 0

        # keep_alive_ttl_s=0 disables TTL eviction completely
        client_no_ttl.request("ping")
        assert accepted[0] == 3
        clock["t"] = 5000.0
        client_no_ttl.request("env.info")
        assert accepted[0] == 3
    finally:
        client.close()
        client_no_ttl.close()
        stop_evt.set()
        srv.close()


def test_probe_same_epoch_refreshes_forward_once_without_wakeup_and_preserves_ambiguity() -> None:
    # Part A: Stale forward fails first _probe_same_epoch ping, force_refresh recovers same epoch
    # without ever calling wakeup_provider -> same-epoch guarded dedupe retry succeeds.
    op_attempts: list[dict[str, Any]] = []

    def handler_live(req: dict[str, Any], conn: socket.socket) -> str:
        if req["op"] == "ping":
            _send_reply(conn, req, epoch="ep_same")
            return "keep"
        op_attempts.append(req)
        if len(op_attempts) == 1:
            return "close"
        _send_reply(conn, req, epoch="ep_same")
        return "keep"

    srv_live, live_port, _, stop_live = _make_ndjson_server(handler_live)

    # Dead port that refuses connections
    dead_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dead_sock.bind(("127.0.0.1", 0))
    dead_port = dead_sock.getsockname()[1]
    dead_sock.close()

    class _RefreshableAdb:
        def __init__(self) -> None:
            self.woke = 0
            self.invalidated = 0
            self.ensure_calls = 0

        def invalidate_forward_cache(self, socket_name: str | None = None) -> None:
            self.invalidated += 1

        def ensure_forward(self, socket_name: str) -> int:
            self.ensure_calls += 1
            # 1: _warm_non_idempotent ping -> live
            # 2: initial broadcast.send -> live (drops mid-exchange)
            # 3: _probe_same_epoch attempt 0 (cached stale forward) -> dead_port
            # 4+: after invalidate_forward_cache -> live_port
            if self.ensure_calls == 3:
                return dead_port
            return live_port

        def wakeup_provider(self, pkg: str) -> dict[str, Any]:
            self.woke += 1
            return {"ok": True}

    adb_refresh = _RefreshableAdb()
    client_ok = AgentClient(adb_refresh, "dev.catdroid.probe", keep_alive=False)  # type: ignore[arg-type]
    try:
        res = client_ok.request("broadcast.send", {"action": "catdroid.TEST"})
        assert res["ok"] is True
        assert res["retried"] is True
        assert res["retry_reason"] == "same_epoch_dedupe"
        assert adb_refresh.invalidated == 1
        assert adb_refresh.woke == 0
        assert len(op_attempts) == 2
        assert op_attempts[1]["expected_epoch"] == "ep_same"
    finally:
        client_ok.close()
        stop_live.set()
        srv_live.close()

    # Part B: Epoch changed after forward refresh -> still raises ERR_AMBIGUOUS_EXECUTION, 0 wakeup
    state_b = {"epoch": "ep_old", "sent": 0}

    def handler_changed(req: dict[str, Any], conn: socket.socket) -> str:
        if req["op"] == "ping":
            _send_reply(conn, req, epoch=state_b["epoch"])
            return "keep"
        state_b["sent"] += 1
        state_b["epoch"] = "ep_new"
        return "close"

    srv_chg, chg_port, _, stop_chg = _make_ndjson_server(handler_changed)

    class _ChangedAdb:
        woke = 0
        invalidated = 0
        calls = 0

        def invalidate_forward_cache(self, socket_name: str | None = None) -> None:
            self.invalidated += 1

        def ensure_forward(self, socket_name: str) -> int:
            self.calls += 1
            return dead_port if self.calls == 3 else chg_port

        def wakeup_provider(self, pkg: str) -> dict[str, Any]:
            self.woke += 1
            return {"ok": True}

    adb_chg = _ChangedAdb()
    client_chg = AgentClient(adb_chg, "dev.catdroid.chg", keep_alive=False)  # type: ignore[arg-type]
    try:
        with pytest.raises(ProtocolError) as exc_chg:
            client_chg.request("broadcast.send", {"action": "catdroid.CHG"})
        assert exc_chg.value.code == "ERR_AMBIGUOUS_EXECUTION"
        assert exc_chg.value.details["expected_epoch"] == "ep_old"
        assert exc_chg.value.details["current_epoch"] == "ep_new"
        assert adb_chg.invalidated == 1
        assert adb_chg.woke == 0
        assert state_b["sent"] == 1
    finally:
        client_chg.close()
        stop_chg.set()
        srv_chg.close()

    # Part C: Probe completely dead on both initial & refreshed forward -> ERR_AMBIGUOUS_EXECUTION, 0 wakeup
    state_c = {"sent": 0}

    def handler_die(req: dict[str, Any], conn: socket.socket) -> str:
        if req["op"] == "ping":
            _send_reply(conn, req, epoch="ep_alive")
            return "keep"
        state_c["sent"] += 1
        return "close"

    srv_die, die_port, _, stop_die = _make_ndjson_server(handler_die)

    class _DeadAfterSendAdb:
        woke = 0
        invalidated = 0
        calls = 0

        def invalidate_forward_cache(self, socket_name: str | None = None) -> None:
            self.invalidated += 1

        def ensure_forward(self, socket_name: str) -> int:
            self.calls += 1
            # First 2 calls succeed (warm ping + initial send); subsequent _probe_same_epoch calls die
            return die_port if self.calls <= 2 else dead_port

        def wakeup_provider(self, pkg: str) -> dict[str, Any]:
            self.woke += 1
            return {"ok": True}

    adb_dead = _DeadAfterSendAdb()
    client_dead = AgentClient(adb_dead, "dev.catdroid.dead", keep_alive=False)  # type: ignore[arg-type]
    try:
        with pytest.raises(ProtocolError) as exc_dead:
            client_dead.request("broadcast.send", {"action": "catdroid.DEAD"})
        assert exc_dead.value.code == "ERR_AMBIGUOUS_EXECUTION"
        assert exc_dead.value.details["expected_epoch"] == "ep_alive"
        assert exc_dead.value.details["current_epoch"] is None
        assert adb_dead.invalidated == 1
        assert adb_dead.woke == 0
        assert state_c["sent"] == 1
    finally:
        client_dead.close()
        stop_die.set()
        srv_die.close()
