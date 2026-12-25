"""Tests for M2: typed shorthand parsing, streaming NDJSON transport, and trampoline orchestration."""

from __future__ import annotations

import json
import socket
import threading
from typing import Any

import pytest

from catdroid.adb import AdbError
from catdroid.protocol import AgentClient, ProtocolError, build_intent_spec, parse_extras, parse_shorthand
from catdroid.sdk import CatDroidSession


def test_parse_shorthand_scalars_and_containers() -> None:
    assert parse_shorthand("s:hello: world") == {"t": "s", "v": "hello: world"}
    assert parse_shorthand("i:42") == {"t": "i", "v": 42}
    assert parse_shorthand("l:9000000000") == {"t": "l", "v": 9000000000}
    assert parse_shorthand("z:yes") == {"t": "z", "v": True}
    assert parse_shorthand("f:1.5") == {"t": "f", "v": 1.5}
    assert parse_shorthand("d:2.5") == {"t": "d", "v": 2.5}
    assert parse_shorthand("b64:AAECAw==") == {"t": "b64", "v": "AAECAw=="}
    assert parse_shorthand("uri:content://a/b") == {"t": "uri", "v": "content://a/b"}
    assert parse_shorthand("comp:com.a/.B") == {"t": "comp", "v": "com.a/.B"}
    assert parse_shorthand("ia:1,2,3") == {"t": "ia", "v": [1, 2, 3]}
    assert parse_shorthand("la:4,5") == {"t": "la", "v": [4, 5]}
    assert parse_shorthand("sa:a,b") == {"t": "sa", "v": ["a", "b"]}
    assert parse_shorthand("sal:x,y") == {"t": "sal", "v": ["x", "y"]}
    assert parse_shorthand("ial:7,8") == {"t": "ial", "v": [7, 8]}
    assert parse_shorthand("binder:b_001") == {"t": "binder", "v": "b_001"}
    assert parse_shorthand('bundle:{"k":1}') == {"t": "bundle", "v": {"k": 1}}
    assert parse_shorthand('intent:{"action":"a"}') == {"t": "intent", "v": {"action": "a"}}
    assert parse_shorthand('pending_intent:{"kind":"activity"}') == {
        "t": "pending_intent",
        "v": {"kind": "activity"},
    }


def test_parse_shorthand_untyped_fallbacks() -> None:
    assert parse_shorthand("true") is True
    assert parse_shorthand("false") is False
    assert parse_shorthand("null") is None
    assert parse_shorthand("17") == 17
    assert parse_shorthand("-3") == -3
    assert parse_shorthand("2.25") == 2.25
    assert parse_shorthand('{"a":[1,2]}') == {"a": [1, 2]}
    # Unknown prefix and bare text both degrade to strings.
    assert parse_shorthand("unknown:thing") == "unknown:thing"
    assert parse_shorthand("plain text") == "plain text"
    assert parse_shorthand("a:b:c") == "a:b:c"


def test_parse_extras_and_intent_spec() -> None:
    extras = parse_extras(["count=i:3", "flag=z:0", "name=s:catdroid", "blob=b64:AAE="])
    assert extras == {
        "count": {"t": "i", "v": 3},
        "flag": {"t": "z", "v": False},
        "name": {"t": "s", "v": "catdroid"},
        "blob": {"t": "b64", "v": "AAE="},
    }
    with pytest.raises(ValueError):
        parse_extras(["novalue"])

    spec = build_intent_spec(
        action="android.intent.action.VIEW",
        data_uri="content://x/y",
        mime_type="text/plain",
        categories=["android.intent.category.DEFAULT"],
        target_pkg="com.x",
        component="com.x/.Main",
        flags=["GRANT_READ_URI_PERMISSION"],
        extras=["k=s:v"],
        clip_uris=["content://x/z"],
        selector={"action": "android.intent.action.MAIN"},
    )
    assert spec == {
        "action": "android.intent.action.VIEW",
        "data_uri": "content://x/y",
        "mime_type": "text/plain",
        "categories": ["android.intent.category.DEFAULT"],
        "package": "com.x",
        "component": "com.x/.Main",
        "flags": ["GRANT_READ_URI_PERMISSION"],
        "extras": {"k": {"t": "s", "v": "v"}},
        "clip_data_uris": ["content://x/z"],
        "selector": {"action": "android.intent.action.MAIN"},
    }
    assert build_intent_spec(action="") == {}


class _StreamingServer:
    """Tiny NDJSON server emitting fixed event frames before the final result."""

    def __init__(self, events: list[dict[str, Any]], result: dict[str, Any]) -> None:
        self.events = events
        self.result = result
        self.requests: list[dict[str, Any]] = []
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]

    def __enter__(self) -> _StreamingServer:
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.srv.close()

    def _serve(self) -> None:
        try:
            conn, _ = self.srv.accept()
        except OSError:
            return
        with conn:
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
            self.requests.append(json.loads(buf.decode("utf-8")))
            for event in self.events:
                conn.sendall((json.dumps({"type": "event", **event}) + "\n").encode("utf-8"))
            conn.sendall((json.dumps(self.result) + "\n").encode("utf-8"))


class _FakeAdb:
    def __init__(self, *, started: bool = True, raw: str = "Starting: Intent", port: int = 0) -> None:
        self.socket_name: str | None = None
        self.started = started
        self.raw = raw
        self.port = port
        self.trampolines: list[tuple[str, str]] = []

    def ensure_forward(self, socket_name: str) -> int:
        self.socket_name = socket_name
        return self.port

    def wakeup_provider(self, pkg: str) -> dict[str, Any]:
        return {"uri": f"content://{pkg}.catdroid.bootstrap"}

    def start_trampoline(self, pkg: str, launch_id: str, *, component: str | None = None) -> dict[str, Any]:
        self.trampolines.append((pkg, launch_id))
        return {
            "component": component or f"{pkg}/dev.catdroid.agent.TrampolineActivity",
            "launch_id": launch_id,
            "started": self.started,
            "returncode": 0 if self.started else 1,
            "raw": self.raw,
        }

    def remove_forward_for_socket(self, socket_name: str) -> int:
        return 0


def _result(**over: Any) -> dict[str, Any]:
    base = {
        "id": "r1",
        "type": "result",
        "ok": True,
        "outcome": "allowed",
        "epoch": "e1",
        "pid": 100,
        "duration_ms": 3,
        "data": {},
        "error": None,
    }
    base.update(over)
    return base


def test_client_collects_streamed_events() -> None:
    events = [
        {"data": {"seq": 1, "component": "receiver"}},
        {"data": {"seq": 2, "component": "receiver"}},
    ]
    srv = _StreamingServer(events, _result(data={"captured": 2}))
    with srv:
        client = AgentClient(_FakeAdb(port=srv.port), "dev.catdroid.agent")  # type: ignore[arg-type]
        res = client.request("broadcast.listen", {"actions": ["x"]}, timeout_s=2.0)

    assert srv.requests[0]["op"] == "broadcast.listen"
    assert res["data"] == {"captured": 2}
    assert res["events"] == [{"seq": 1, "component": "receiver"}, {"seq": 2, "component": "receiver"}]


def test_client_without_events_has_no_events_key() -> None:
    srv = _StreamingServer([], _result(data={"pong": True}))
    with srv:
        client = AgentClient(_FakeAdb(port=srv.port), "dev.catdroid.agent")  # type: ignore[arg-type]
        res = client.request("ping", {}, timeout_s=2.0)
    assert res["data"] == {"pong": True}
    assert "events" not in res


def test_client_rejects_stream_without_result() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve() -> None:
        conn, _ = srv.accept()
        with conn:
            conn.recv(65536)
            conn.sendall((json.dumps({"type": "event", "data": {"seq": 1}}) + "\n").encode("utf-8"))

    threading.Thread(target=serve, daemon=True).start()
    client = AgentClient(_FakeAdb(port=port), "dev.catdroid.agent")  # type: ignore[arg-type]
    with pytest.raises(ProtocolError) as exc_info:
        client.request("broadcast.listen", {}, timeout_s=0.3)
    srv.close()
    assert exc_info.value.code == "ERR_AGENT_UNREACHABLE"
    assert exc_info.value.details["socket"] == "catdroid_dev.catdroid.agent"


def test_session_trampoline_two_phase(monkeypatch: pytest.MonkeyPatch) -> None:
    adb = _FakeAdb()
    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent", timeout_s=2.0)
    session.adb = adb  # type: ignore[assignment]

    calls: list[tuple[str, dict[str, Any]]] = []

    def fake_request(op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
        calls.append((op, dict(params or {})))
        if op == "activity.prepare":
            return _result(data={"launch_id": "abc123", "mode": "trampoline", "component": "com.t/.Bait"})
        if op == "activity.await":
            return _result(data={"launch_id": "abc123", "result_code": -1, "extras": {"k": 1}})
        raise AssertionError(f"unexpected op {op}")

    monkeypatch.setattr(session.agent, "request", fake_request)

    res = session.activity_start(
        {"action": "android.intent.action.VIEW", "data_uri": "content://x/1"},
        mode="trampoline",
        for_result=True,
        auto_read_uri=True,
        max_uri_bytes=1024,
    )

    assert [op for op, _ in calls] == ["activity.prepare", "activity.await"]
    prep_params = calls[0][1]
    assert prep_params["for_result"] is True
    assert prep_params["auto_read_uri"] is True
    assert prep_params["max_uri_bytes"] == 1024
    assert calls[1][1]["launch_id"] == "abc123"
    assert adb.trampolines == [("dev.catdroid.agent", "abc123")]
    assert res["trampoline"]["started"] is True
    assert res["data"]["result_code"] == -1


def test_session_trampoline_without_result_awaits_outcome(monkeypatch: pytest.MonkeyPatch) -> None:
    adb = _FakeAdb()
    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent", timeout_s=2.0)
    session.adb = adb  # type: ignore[assignment]
    ops: list[tuple[str, dict[str, Any]]] = []

    def fake_request(op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
        ops.append((op, dict(params or {})))
        if op == "activity.prepare":
            return _result(data={"launch_id": "L1", "mode": "trampoline", "for_result": False})
        if op == "activity.await":
            return _result(outcome="allowed", data={"launch_id": "L1"})
        raise AssertionError(op)

    monkeypatch.setattr(session.agent, "request", fake_request)
    res = session.activity_start({"component": "com.t/.Bait"}, for_result=False)
    assert [op for op, _ in ops] == ["activity.prepare", "activity.await"]
    assert ops[0][1]["for_result"] is False
    assert adb.trampolines == [("dev.catdroid.agent", "L1")]
    assert res["trampoline"]["started"] is True
    assert res["data"]["launch_id"] == "L1"
    assert res["outcome"] == "allowed"


@pytest.mark.parametrize(
    ("raw", "expected_outcome"),
    [
        ("java.lang.SecurityException: Permission Denial: starting Intent", "denied"),
        ("Error: Activity not started, unable to find explicit activity class", "not_found"),
        ("Error: something exploded", "target_exception"),
    ],
)
def test_session_trampoline_start_failure_maps_outcome(
    monkeypatch: pytest.MonkeyPatch, raw: str, expected_outcome: str
) -> None:
    adb = _FakeAdb(started=False, raw=raw)
    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent", timeout_s=2.0)
    session.adb = adb  # type: ignore[assignment]
    ops: list[tuple[str, dict[str, Any]]] = []

    def fake_request(op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
        ops.append((op, dict(params or {})))
        if op == "activity.prepare":
            return _result(data={"launch_id": "L9"})
        if op == "activity.await":
            return _result(ok=False, outcome="timeout", data=None, error={"code": "ERR_TIMEOUT"})
        raise AssertionError(op)

    monkeypatch.setattr(session.agent, "request", fake_request)
    res = session.activity_start({"component": "com.t/.Bait"}, for_result=True)

    assert res["outcome"] == expected_outcome
    assert res["error"]["code"] == "ERR_TRAMPOLINE_START_FAILED"
    # Pending launch is consumed with a 1 ms await so it cannot be abused later.
    assert ops[-1] == ("activity.await", {"launch_id": "L9", "timeout_ms": 1})


def test_session_direct_mode_does_not_use_trampoline(monkeypatch: pytest.MonkeyPatch) -> None:
    adb = _FakeAdb()
    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent", timeout_s=2.0)
    session.adb = adb  # type: ignore[assignment]

    def fake_request(op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
        assert op == "activity.start"
        return _result(outcome="denied")

    monkeypatch.setattr(session.agent, "request", fake_request)
    res = session.activity_start({"component": "com.t/.Bait"}, mode="direct")
    assert res["outcome"] == "denied"
    assert adb.trampolines == []


def test_start_trampoline_command_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.adb.client import AdbClient

    client = AdbClient(serial="S", adb_path="/usr/bin/adb")
    seen: list[list[str]] = []

    class Proc:
        returncode = 0
        stdout = "Starting: Intent { cmp=dev.catdroid.agent/.TrampolineActivity }"
        stderr = ""

    def fake_run(args: list[str], *, timeout: float = 20.0) -> Any:
        seen.append(args)
        return Proc()

    monkeypatch.setattr(client.transport, "run", fake_run)
    res = client.start_trampoline("dev.catdroid.agent", "deadbeef")

    assert seen[0][:5] == ["shell", "am", "start", "--activity-multiple-task", "-n"]
    assert "-W" not in seen[0]
    assert seen[0][5] == "dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity"
    assert seen[0][6:] == ["--es", "catdroid_launch_id", "deadbeef"]
    assert res["started"] is True

    res_wait = client.start_trampoline("dev.catdroid.agent", "deadbeef", wait=True)
    assert seen[1][:6] == ["shell", "am", "start", "-W", "--activity-multiple-task", "-n"]
    assert seen[1][6] == "dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity"
    assert seen[1][7:] == ["--es", "catdroid_launch_id", "deadbeef"]
    assert res_wait["started"] is True


def test_start_trampoline_detects_permission_denial(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.adb.client import AdbClient

    client = AdbClient(serial="S", adb_path="/usr/bin/adb")

    class Proc:
        returncode = 0
        stdout = "java.lang.SecurityException: Permission Denial: not exported"
        stderr = ""

    monkeypatch.setattr(client.transport, "run", lambda args, *, timeout=20.0: Proc())
    res = client.start_trampoline("dev.catdroid.agent", "x")
    assert res["started"] is False


def test_session_provider_and_service_param_shapes(monkeypatch: pytest.MonkeyPatch) -> None:
    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent", timeout_s=2.0)
    session.adb = _FakeAdb()  # type: ignore[assignment]
    seen: list[tuple[str, dict[str, Any]]] = []

    def fake_request(op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
        seen.append((op, dict(params or {})))
        return _result()

    monkeypatch.setattr(session.agent, "request", fake_request)

    session.provider_query("content://x/y", projection=["a"], limit=5, selection="a=?")
    session.provider_insert("content://x/y", {"a": {"t": "i", "v": 1}})
    session.provider_read("content://x/y", max_bytes=16)
    session.provider_write("content://x/y", text="hi")
    session.broadcast_send({"action": "x"}, ordered=True, receiver_permission="p", timeout_ms=100)
    session.broadcast_listen(actions=["x"], duration_ms=100, max_events=2)
    session.service_bind({"component": "com.x/.S"}, flags=["BIND_AUTO_CREATE"], timeout_ms=100)
    session.service_msg(handle_id="sc_001", what=1, expect_reply=True, timeout_ms=100)
    session.handle_list()
    session.handle_release("sc_001")
    session.sink_events(limit=1, since_seq=4, component="provider")
    session.bait_set_provider(
        path="/p",
        columns=["c"],
        rows=[{"c": 1}],
        text="payload",
        mime_type="text/plain",
        delay_ms=10,
        call_reply={"ok": True},
    )
    session.bait_set_activity(result_code=-1)
    session.bait_get()
    session.bait_clear(target="provider")

    ops = [op for op, _ in seen]
    assert ops == [
        "provider.query",
        "provider.insert",
        "provider.read",
        "provider.write",
        "broadcast.send",
        "broadcast.listen",
        "service.bind",
        "service.msg",
        "handle.list",
        "handle.release",
        "sink.events",
        "bait.set_provider",
        "bait.set_activity",
        "bait.get",
        "bait.clear",
    ]
    query = seen[0][1]
    assert query["projection"] == ["a"] and query["limit"] == 5 and query["selection"] == "a=?"
    assert seen[1][1]["values"] == {"a": {"t": "i", "v": 1}}
    assert seen[2][1]["max_bytes"] == 16
    assert seen[3][1]["text"] == "hi"
    assert seen[4][1]["ordered"] is True and seen[4][1]["receiver_permission"] == "p"
    assert seen[5][1]["duration_ms"] == 100 and seen[5][1]["exported"] is True
    assert seen[6][1]["flags"] == ["BIND_AUTO_CREATE"]
    assert seen[7][1]["handle_id"] == "sc_001" and seen[7][1]["expect_reply"] is True
    assert seen[10][1] == {"limit": 1, "since_seq": 4, "component": "provider"}
    bait_provider = seen[11][1]
    assert bait_provider["path"] == "/p"
    assert bait_provider["columns"] == ["c"]
    assert bait_provider["rows"] == [{"c": 1}]
    assert bait_provider["text"] == "payload"
    assert bait_provider["mime_type"] == "text/plain"
    assert bait_provider["delay_ms"] == 10
    assert bait_provider["call_reply"] == {"ok": True}
    assert seen[12][1]["result_code"] == -1
    assert seen[14][1] == {"target": "provider"}


def test_service_msg_requires_target() -> None:
    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent", timeout_s=2.0)
    session.adb = _FakeAdb()  # type: ignore[assignment]
    with pytest.raises(ValueError):
        session.service_msg(what=1)


def test_adb_error_still_present_in_sdk() -> None:
    # Guard against accidental removal of the error import used by the SDK layer.
    assert AdbError("ERR_X", "x").code == "ERR_X"


# ---------------------------------------------------------------------------
# CLI wiring: global options must work before and after the subcommand
# ---------------------------------------------------------------------------


class _CaptureSession:
    """Session double that records constructor kwargs and op calls."""

    last: _CaptureSession | None = None

    def __init__(self, *, serial: str | None = None, pkg: str | None = None,
                 alias: str | None = None, timeout_s: float = 10.0) -> None:
        self.init = {"serial": serial, "pkg": pkg, "alias": alias, "timeout_s": timeout_s}
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
        _CaptureSession.last = self

    def _record(self, name: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        self.calls.append((name, args, kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"op": name}}

    def provider_query(self, *a: Any, **kw: Any) -> dict[str, Any]:
        return self._record("provider_query", *a, **kw)

    def provider_read(self, *a: Any, **kw: Any) -> dict[str, Any]:
        return self._record("provider_read", *a, **kw)

    def activity_start(self, *a: Any, **kw: Any) -> dict[str, Any]:
        return self._record("activity_start", *a, **kw)

    def broadcast_listen(self, *a: Any, **kw: Any) -> dict[str, Any]:
        return self._record("broadcast_listen", *a, **kw)

    def service_msg(self, *a: Any, **kw: Any) -> dict[str, Any]:
        return self._record("service_msg", *a, **kw)

    def bait_set_provider(self, *a: Any, **kw: Any) -> dict[str, Any]:
        return self._record("bait_set_provider", *a, **kw)

    def handle_release(self, *a: Any, **kw: Any) -> dict[str, Any]:
        return self._record("handle_release", *a, **kw)


@pytest.fixture(autouse=True)
def _reset_capture() -> None:
    _CaptureSession.last = None


def _cli_runner() -> Any:
    from typer.testing import CliRunner

    return CliRunner()


def test_cli_global_options_after_subcommand(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _CaptureSession)
    res = _cli_runner().invoke(
        cli_app,
        [
            "provider",
            "query",
            "content://x/y",
            "-p",
            "dev.catdroid.agent",
            "-s",
            "SER1",
            "--timeout",
            "3",
            "--limit",
            "7",
            "--projection",
            "a",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    session = _CaptureSession.last
    assert session is not None
    assert session.init == {
        "serial": "SER1",
        "pkg": "dev.catdroid.agent",
        "alias": None,
        "timeout_s": 3.0,
    }
    name, args, kwargs = session.calls[0]
    assert name == "provider_query"
    assert args == ("content://x/y",)
    assert kwargs["projection"] == ["a"] and kwargs["limit"] == 7
    assert json.loads(res.stdout)["data"]["op"] == "provider_query"


def test_cli_global_options_before_subcommand(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _CaptureSession)
    res = _cli_runner().invoke(
        cli_app,
        ["-s", "SER2", "--pkg", "dev.catdroid.agent", "--json", "handle", "release", "sc_001"],
    )
    assert res.exit_code == 0, res.output
    session = _CaptureSession.last
    assert session is not None
    assert session.init["serial"] == "SER2"
    assert session.calls[0][1] == ("sc_001",)


def test_cli_activity_start_builds_typed_intent(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _CaptureSession)
    res = _cli_runner().invoke(
        cli_app,
        [
            "activity",
            "start",
            "-p",
            "dev.catdroid.agent",
            "--action",
            "android.intent.action.VIEW",
            "--data-uri",
            "content://dev.catdroid.agent.catdroid.sink/p",
            "--component",
            "dev.catdroid.agent/.sink.ProbeActivity",
            "--flag",
            "GRANT_READ_URI_PERMISSION",
            "--extra",
            "count=i:3",
            "--extra",
            "payload=b64:AAEC",
            "--for-result",
            "--auto-read-uri",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    session = _CaptureSession.last
    assert session is not None
    name, args, kwargs = session.calls[0]
    assert name == "activity_start"
    spec = args[0]
    assert spec["action"] == "android.intent.action.VIEW"
    assert spec["component"] == "dev.catdroid.agent/.sink.ProbeActivity"
    assert spec["flags"] == ["GRANT_READ_URI_PERMISSION"]
    assert spec["extras"] == {
        "count": {"t": "i", "v": 3},
        "payload": {"t": "b64", "v": "AAEC"},
    }
    assert kwargs["mode"] == "trampoline"
    assert kwargs["for_result"] is True
    assert kwargs["auto_read_uri"] is True


def test_cli_broadcast_listen_requires_action(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _CaptureSession)
    res = _cli_runner().invoke(cli_app, ["broadcast", "listen", "-p", "dev.catdroid.agent"])
    assert res.exit_code != 0
    assert _CaptureSession.last is None


def test_cli_service_msg_plumbs_handle_and_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _CaptureSession)
    res = _cli_runner().invoke(
        cli_app,
        [
            "service",
            "msg",
            "-p",
            "dev.catdroid.agent",
            "--handle-id",
            "sc_001",
            "--what",
            "7",
            "--arg1",
            "3",
            "--data",
            "k=s:v",
            "--expect-reply",
            "--timeout-ms",
            "250",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    session = _CaptureSession.last
    assert session is not None
    name, _, kwargs = session.calls[0]
    assert name == "service_msg"
    assert kwargs["handle_id"] == "sc_001"
    assert kwargs["what"] == 7 and kwargs["arg1"] == 3
    assert kwargs["data"] == {"k": {"t": "s", "v": "v"}}
    assert kwargs["expect_reply"] is True and kwargs["timeout_ms"] == 250


def test_cli_bait_provider_rejects_non_object_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _CaptureSession)
    res = _cli_runner().invoke(
        cli_app,
        ["bait", "provider", "-p", "dev.catdroid.agent", "--rows-json", "[1,2]", "--json"],
    )
    assert res.exit_code == 1
    assert json.loads(res.stdout)["ok"] is False


def test_cli_provider_read_flag_plumbing(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _CaptureSession)
    res = _cli_runner().invoke(
        cli_app,
        [
            "provider",
            "read",
            "content://x/y",
            "-p",
            "dev.catdroid.agent",
            "--mode",
            "r",
            "--max-bytes",
            "128",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    session = _CaptureSession.last
    assert session is not None
    name, args, kwargs = session.calls[0]
    assert name == "provider_read"
    assert kwargs["max_bytes"] == 128 and kwargs["mode"] == "r"
