"""Regression tests for CatDroid sub-agent feedback fixes (M5/reliability usability round)."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.adb.client import AdbClient
from catdroid.adb.observer import ObservationSession
from catdroid.adb.ui_actions import (
    find_ui_nodes,
    parse_ui_nodes,
    ui_dump,
    ui_key,
    ui_swipe,
    ui_tap,
    ui_text,
    ui_wait,
)
from catdroid.mcp import server as mcp_server_module
from catdroid.mcp.server import mcp_server
from catdroid.protocol.client import IDEMPOTENT_OPS
from catdroid.sdk._ipc import _annotate_activity_observation, _extract_started_components
from catdroid.sdk.session import CatDroidSession


def _cli_runner() -> CliRunner:
    return CliRunner()


def _result(
    *,
    ok: bool = True,
    outcome: str = "allowed",
    data: dict[str, Any] | None = None,
    error: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "id": "req_01",
        "type": "result",
        "ok": ok,
        "outcome": outcome,
        "epoch": "ep1",
        "pid": 1001,
        "duration_ms": 5,
        "data": data if data is not None else {},
        "error": error,
    }


# ---------------------------------------------------------------------------
# 1 & 6. activity_start --observe timing, settling & component_mismatch
# ---------------------------------------------------------------------------


def test_activity_start_trampoline_observe_runs_single_session_after_trampoline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[str, Any]] = []
    monkeypatch.setattr("catdroid.adb.observer.time.sleep", lambda s: events.append(("sleep", s)))

    class _OrderedAdb:
        serial = "SER1"

        def device_logcat_marker(self) -> tuple[str, set[str]]:
            events.append(("marker", None))
            return "12-02 10:00:00.000", set()

        def top_activity(self) -> str:
            # 1st call: before (__enter__); 2nd call: right after delay_ms;
            # 3rd call (during settle): target has launched.
            top_calls = sum(1 for k, _ in events if k == "top_activity")
            if top_calls == 0:
                val = "com.launcher/.Home"
            elif top_calls == 1:
                val = "dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity"
            else:
                val = "com.target/.DestinationActivity"
            events.append(("top_activity", val))
            return val

        def pidof(self, pkg: str) -> int | None:
            return None

        def logcat_since(self, marker: str, prev: set[str]) -> list[str]:
            events.append(("logcat_since", marker))
            return ["12-02 10:00:01.000  I/ActivityTaskManager: START com.target/.DestinationActivity"]

        def start_trampoline(self, pkg: str, launch_id: str) -> dict[str, Any]:
            events.append(("start_trampoline", (pkg, launch_id)))
            return {"component": f"{pkg}/dev.catdroid.agent.TrampolineActivity", "launch_id": launch_id, "started": True}

    session = CatDroidSession(serial="SER1", pkg="dev.catdroid.agent", observe_delay_ms=1200)
    session.adb = _OrderedAdb()  # type: ignore[assignment]

    def fake_request(op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
        events.append(("request", op))
        if op == "activity.prepare":
            return _result(
                data={
                    "launch_id": "lid_1",
                    "mode": "trampoline",
                    "for_result": False,
                    "resolved_component": "com.target/com.target.DestinationActivity",
                }
            )
        if op == "activity.await":
            return _result(outcome="allowed", data={"launch_id": "lid_1"})
        raise AssertionError(op)

    monkeypatch.setattr(session.agent, "request", fake_request)

    res = session.activity_start({"action": "com.target.OPEN"}, observe=True)
    obs = res["observation"]

    assert obs["top_activity_before"] == "com.launcher/.Home"
    assert obs["top_activity_after"] == "com.target/.DestinationActivity"
    assert obs["top_activity_changed"] is True
    assert obs["observe_delay_ms"] == 1200
    assert obs["component_mismatch"] is False
    assert res["data"]["resolved_component"] == "com.target/com.target.DestinationActivity"

    # Exactly ONE observation window wrapping prepare -> start_trampoline -> await -> delay -> collect
    event_names = [k for k, _ in events]
    assert event_names.count("marker") == 1
    assert events.index(("marker", None)) < events.index(("request", "activity.prepare"))
    assert events.index(("request", "activity.prepare")) < events.index(("start_trampoline", ("dev.catdroid.agent", "lid_1")))
    assert events.index(("start_trampoline", ("dev.catdroid.agent", "lid_1"))) < events.index(("request", "activity.await"))
    assert events.index(("request", "activity.await")) < events.index(("sleep", 1.2))
    assert events.index(("sleep", 1.2)) < events.index(("logcat_since", "12-02 10:00:00.000"))


def test_component_mismatch_flags_hyperos_redirection_and_normalizes_short_names() -> None:
    # Mismatch: PackageManager resolved DocumentsUI, OEM runtime launched Mi FileExplorer.
    hyperos_res: dict[str, Any] = {
        "outcome": "allowed",
        "data": {"resolved_component": "com.google.android.documentsui/com.android.documentsui.picker.PickActivity"},
        "observation": {
            "top_activity_before": "dev.catdroid.agent/.TrampolineActivity",
            "top_activity_after": "com.android.fileexplorer/.activity.FileExplorerTabActivity",
            "top_activity_changed": True,
        },
    }
    _annotate_activity_observation(hyperos_res, {"action": "android.intent.action.OPEN_DOCUMENT"}, "dev.catdroid.agent")
    obs = hyperos_res["observation"]
    assert obs["component_mismatch"] is True
    assert obs["package_mismatch"] is True
    assert "com.android.fileexplorer/.activity.FileExplorerTabActivity" in obs["component_mismatch_note"]

    # Normalized match: short vs full class name in same package is NOT a mismatch.
    same_res: dict[str, Any] = {
        "outcome": "allowed",
        "data": {"resolved_component": "com.pkg/com.pkg.MainActivity"},
        "observation": {"top_activity_after": "com.pkg/.MainActivity"},
    }
    _annotate_activity_observation(same_res, {}, "dev.catdroid.agent")
    assert same_res["observation"]["component_mismatch"] is False

    # Still on TrampolineActivity -> marked landed_on_trampoline instead of false mismatch.
    tramp_res: dict[str, Any] = {
        "outcome": "allowed",
        "data": {"resolved_component": "com.pkg/.MainActivity"},
        "observation": {"top_activity_after": "dev.catdroid.agent/.TrampolineActivity"},
    }
    _annotate_activity_observation(tramp_res, {}, "dev.catdroid.agent")
    assert tramp_res["observation"]["landed_on_trampoline"] is True
    assert tramp_res["observation"]["component_mismatch"] is False


def test_observation_session_settle_ignores_transient_activities(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("catdroid.adb.observer.time.sleep", lambda _s: None)
    seq = iter(
        [
            "com.home/.Home",  # __enter__
            "dev.catdroid.agent/.TrampolineActivity",  # first sample after launch
            "dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity",  # still trampoline
            "com.android.fileexplorer/.PickerActivity",  # settled!
        ]
    )

    class _Adb:
        def device_logcat_marker(self) -> tuple[str, set[str]]:
            return "12-02 10:00:00.000", set()

        def top_activity(self) -> str | None:
            return next(seq, "com.android.fileexplorer/.PickerActivity")

        def pidof(self, pkg: str) -> int | None:
            return None

        def logcat_since(self, marker: str, prev: set[str]) -> list[str]:
            return []

    with ObservationSession(_Adb()) as obs:  # type: ignore[arg-type]
        out = obs.collect(
            settle_from_before=True,
            ignore_activities=("dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity",),
            settle_timeout_ms=1000,
        )
    assert out["top_activity_after"] == "com.android.fileexplorer/.PickerActivity"


# ---------------------------------------------------------------------------
# 2 & 3. --persist-grant and provider call auto extras["uri"] + SAF tree
# ---------------------------------------------------------------------------


def test_persist_grant_sdk_cli_and_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    class _Adb:
        serial = "S"

        def start_trampoline(self, pkg: str, launch_id: str) -> dict[str, Any]:
            return {"started": True, "launch_id": launch_id}

    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent", timeout_s=2.0)
    session.adb = _Adb()  # type: ignore[assignment]
    calls: list[tuple[str, dict[str, Any]]] = []

    def fake_request(op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
        calls.append((op, dict(params or {})))
        if op == "activity.prepare":
            return _result(data={"launch_id": "p1", "for_result": True, "persist_grant": True})
        return _result(
            data={
                "launch_id": "p1",
                "persisted_grants": [{"uri": "content://auth/tree/1", "persisted": True, "method": "persistable"}],
            }
        )

    monkeypatch.setattr(session.agent, "request", fake_request)

    with pytest.raises(ValueError, match="trampoline"):
        session.activity_start({"action": "X"}, mode="direct", persist_grant=True)

    # persist_grant implies for_result=True automatically.
    res = session.activity_start({"action": "android.intent.action.OPEN_DOCUMENT_TREE"}, persist_grant=True)
    assert calls[0][1]["for_result"] is True
    assert calls[0][1]["persist_grant"] is True
    assert res["data"]["persisted_grants"][0]["persisted"] is True

    # CLI & MCP wiring
    captured: list[tuple[Any, dict[str, Any]]] = []

    class _FakeCliSession:
        def __init__(self, **_: Any) -> None:
            pass

        def activity_start(self, spec: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            captured.append((spec, kwargs))
            return _result()

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeCliSession)
    cli_res = _cli_runner().invoke(
        cli_app,
        ["activity", "start", "-p", "dev.catdroid.agent", "--action", "android.intent.action.OPEN_DOCUMENT", "--persist-grant", "--json"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    assert captured[-1][1]["persist_grant"] is True

    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _FakeCliSession())
    mcp_out = mcp_server_module.catdroid_activity(
        action="android.intent.action.OPEN_DOCUMENT_TREE",
        persist_grant=True,
    )
    assert mcp_out["ok"] is True
    assert captured[-1][1]["persist_grant"] is True


def test_provider_call_uri_extra_plumbing_and_java_contracts(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent")
    seen_req: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(
        session.agent,
        "request",
        lambda op, params=None, **kw: (seen_req.append((op, dict(params or {}))) or _result()),
    )

    session.provider_call("content://com.x.docs/document/42", "android:renameDocument", extras={"_display_name": "new.txt"})
    assert seen_req[-1][0] == "provider.call"
    assert "arg" not in seen_req[-1][1]
    assert "uri_extra" not in seen_req[-1][1]

    captured_cli: list[dict[str, Any]] = []

    class _FakeCliSession:
        def __init__(self, **_: Any) -> None:
            pass

        def provider_call(self, uri: str, method: str, **kwargs: Any) -> dict[str, Any]:
            captured_cli.append({"uri": uri, "method": method, **kwargs})
            return _result()

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeCliSession)
    res1 = _cli_runner().invoke(
        cli_app,
        ["provider", "call", "content://com.x.docs/doc/1", "-m", "android:renameDocument", "--no-uri-extra", "--json"],
    )
    assert res1.exit_code == 0, res1.output
    assert captured_cli[-1]["uri_extra"] is False
    assert captured_cli[-1]["arg"] is None

    res2 = _cli_runner().invoke(
        cli_app,
        ["provider", "call", "content://com.x.docs", "-m", "custom", "--uri-extra", "--arg", "hello", "--json"],
    )
    assert res2.exit_code == 0, res2.output
    assert captured_cli[-1]["uri_extra"] is True
    assert captured_cli[-1]["arg"] == "hello"

    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _FakeCliSession())
    mcp_server_module.catdroid_provider(
        "call", uri="content://com.x.docs/doc/1", method="android:renameDocument", uri_extra=True
    )
    assert captured_cli[-1]["uri_extra"] is True
    assert captured_cli[-1]["arg"] is None

    # Verify Java agent contracts for tree URIs and positional URI extra injection.
    root = Path(__file__).resolve().parents[2]
    tvc_src = (root / "agent/src/dev/catdroid/agent/util/TypedValueCodec.java").read_text(encoding="utf-8")
    assert "DocumentsContract.isTreeUri" in tvc_src
    assert "buildChildDocumentsUriUsingTree" in tvc_src
    assert 'entry.put("uri_kind", "tree")' in tvc_src

    ph_src = (root / "agent/src/dev/catdroid/agent/handlers/ProviderHandler.java").read_text(encoding="utf-8")
    assert "hasNonTrivialPath" in ph_src
    assert 'extras.putParcelable("uri", uri)' in ph_src


# ---------------------------------------------------------------------------
# 4. General UI automation primitives, CLI, and MCP
# ---------------------------------------------------------------------------


_SAMPLE_UI_XML = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.android.documentsui" clickable="false" enabled="true" bounds="[0,0][1080,2400]">
    <node index="0" text="" resource-id="com.android.documentsui:id/item_root" class="android.widget.LinearLayout" package="com.android.documentsui" clickable="true" enabled="true" bounds="[40,300][1040,460]">
      <node index="0" text="secret.txt" resource-id="android:id/title" class="android.widget.TextView" package="com.android.documentsui" clickable="false" enabled="true" bounds="[80,330][500,420]" />
    </node>
    <node index="1" text="使用此文件夹" resource-id="com.android.documentsui:id/button_use" class="android.widget.Button" package="com.android.documentsui" clickable="true" enabled="true" bounds="[600,2100][1020,2220]" />
    <node index="2" text="Disabled" resource-id="" class="android.widget.Button" package="com.android.documentsui" clickable="true" enabled="false" bounds="[40,2100][300,2220]" />
  </node>
</hierarchy>"""


def test_ui_actions_parse_find_tap_scroll_wait_and_input(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("catdroid.adb.ui_actions.time.sleep", lambda _s: None)

    nodes = parse_ui_nodes(_SAMPLE_UI_XML)
    # TextView "secret.txt" inside clickable LinearLayout inherits parent's clickable center (540, 380).
    matches = find_ui_nodes(nodes, text="SECRET.TXT")
    assert len(matches) == 1
    assert matches[0]["center"] == [540, 380]
    assert matches[0]["tap_bounds"] == [40, 300, 1040, 460]
    # Disabled nodes skipped when enabled_only=True
    assert find_ui_nodes(nodes, text="Disabled") == []

    class _FakeUiAdb:
        def __init__(self) -> None:
            self.taps: list[tuple[int, int]] = []
            self.swipes: list[tuple[int, int, int, int, int]] = []
            self.keys: list[str] = []
            self.texts: list[str] = []
            self.dump_calls = 0

        def ensure_screen_awake(self) -> dict[str, bool]:
            return {"woke": False, "still_locked": False}

        def top_activity(self) -> str:
            return "com.android.documentsui/.files.FilesActivity"

        def dump_ui_hierarchy(self) -> str:
            self.dump_calls += 1
            if self.dump_calls <= 2:
                # Initially "允许" isn't shown yet (triggers scroll in scroll test)
                return _SAMPLE_UI_XML
            return """<hierarchy><node index="0" text="允许" resource-id="android:id/button1" class="android.widget.Button" package="com.android.documentsui" clickable="true" enabled="true" bounds="[500,1400][900,1520]" /></hierarchy>"""

        def tap(self, x: int, y: int) -> None:
            self.taps.append((x, y))

        def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
            self.swipes.append((x1, y1, x2, y2, duration_ms))

        def keyevent(self, key: str | int) -> None:
            self.keys.append(str(key))

        def input_text(self, text: str) -> None:
            self.texts.append(text)

    adb = _FakeUiAdb()
    dumped = ui_dump(adb, clickable_only=True)
    assert dumped["outcome"] == "allowed"
    assert dumped["count"] == 3  # clickable LinearLayout + 2 Buttons

    # Exact resource-id / text tap
    tap1 = ui_tap(adb, text="secret.txt")
    assert tap1["outcome"] == "allowed"
    assert adb.taps[-1] == (540, 380)

    # Scroll-to-find tap
    adb.dump_calls = 1
    tap2 = ui_tap(adb, text="允许", scroll_if_needed=True, max_scrolls=2)
    assert tap2["outcome"] == "allowed"
    assert tap2["scrolled"] == 1
    assert adb.taps[-1] == (700, 1460)
    assert len(adb.swipes) == 1

    # Not-found returns visible labels cleanly
    adb.dump_calls = 0
    miss = ui_tap(adb, text="NonExistentButton")
    assert miss["outcome"] == "not_found"
    assert "secret.txt" in miss["visible_labels"]

    # Wait succeeds once activity & node match
    waited = ui_wait(adb, activity="FilesActivity", text_contains="文件夹", timeout_s=1.0)
    assert waited["outcome"] == "allowed"

    # Swipe direction computes coordinates from screen size
    swiped = ui_swipe(adb, direction="down")
    assert swiped["outcome"] == "allowed"
    assert swiped["y1"] < swiped["y2"]

    keyed = ui_key(adb, "BACK")
    assert keyed["outcome"] == "allowed"
    typed = ui_text(adb, "hello world")
    assert typed["outcome"] == "allowed"
    assert adb.texts[-1] == "hello world"

    # Real AdbClient quoting for shell input text & keyevent normalization
    real_adb = AdbClient(serial="SER", adb_path="/usr/bin/adb")
    cmds: list[list[str]] = []

    class _Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(real_adb.transport, "run", lambda args, **kw: (cmds.append(args) or _Proc()))
    real_adb.keyevent("back")
    real_adb.input_text("a b;rm")
    assert cmds[0] == ["shell", "input", "keyevent", "KEYCODE_BACK"]
    assert cmds[1] == ["shell", "input", "text", "'a%sb;rm'"]


def test_cli_ui_and_mcp_13_tools_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    tools = asyncio.run(mcp_server.list_tools())
    assert len(tools) == 13

    seen: list[tuple[str, dict[str, Any]]] = []

    class _FakeSession:
        def __init__(self, **_: Any) -> None:
            pass

        def ui_dump(self, **kw: Any) -> dict[str, Any]:
            seen.append(("ui_dump", kw))
            return _result(data={"nodes": []})

        def ui_tap(self, **kw: Any) -> dict[str, Any]:
            seen.append(("ui_tap", kw))
            return _result(data={"x": 10, "y": 20})

        def ui_key(self, key: str | int) -> dict[str, Any]:
            seen.append(("ui_key", {"key": key}))
            return _result(data={"key": key})

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeSession)
    r1 = _cli_runner().invoke(cli_app, ["ui", "dump", "-s", "S", "--clickable-only", "--json"])
    r2 = _cli_runner().invoke(cli_app, ["ui", "tap", "-s", "S", "--text", "允许", "--scroll", "--json"])
    r3 = _cli_runner().invoke(cli_app, ["ui", "key", "BACK", "-s", "S", "--json"])
    assert r1.exit_code == 0 and r2.exit_code == 0 and r3.exit_code == 0
    assert seen[0][0] == "ui_dump" and seen[0][1]["clickable_only"] is True
    assert seen[1][0] == "ui_tap" and seen[1][1]["text"] == "允许" and seen[1][1]["scroll_if_needed"] is True
    assert seen[2] == ("ui_key", {"key": "BACK"})

    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _FakeSession())
    m1 = mcp_server_module.catdroid_spawn(action="ui_tap", text="使用此文件夹", scroll_if_needed=True)
    m2 = mcp_server_module.catdroid_spawn(action="ui_key", key="HOME")
    assert m1["ok"] is True and m2["ok"] is True


# ---------------------------------------------------------------------------
# 5. DEX persistent sessions, ProbeContext shared state, and dex status/reset
# ---------------------------------------------------------------------------


def test_dex_sessions_status_and_reset_sdk_cli_mcp_and_idempotency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from catdroid.cli.main import app as cli_app

    assert "dex.status" in IDEMPOTENT_OPS
    assert "dex.run" not in IDEMPOTENT_OPS
    assert "dex.reset" not in IDEMPOTENT_OPS

    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent")
    req_calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(
        session.agent,
        "request",
        lambda op, params=None, **kw: (req_calls.append((op, dict(params or {}))) or _result()),
    )

    # Reuse a cached session without supplying code/file/dex_file
    cached = session.dex_run_java(session="s1", class_name="demo.Stateful", method_name="poll")
    assert req_calls[-1][0] == "dex.run"
    assert req_calls[-1][1]["session"] == "s1"
    assert "dex_b64" not in req_calls[-1][1]
    assert cached["compile"]["session_cached"] is True

    session.dex_status(session="s1", include_stack=True, all_threads=False)
    assert req_calls[-1] == (
        "dex.status",
        {"all_threads": False, "include_stack": True, "session": "s1"},
    )

    session.dex_reset(session="s1", clear_state=True, interrupt_name="worker")
    assert req_calls[-1] == (
        "dex.reset",
        {"all": False, "clear_state": True, "session": "s1", "interrupt_name": "worker"},
    )

    # CLI & MCP wiring
    cli_seen: list[tuple[str, dict[str, Any]]] = []

    class _FakeDexCliSession:
        def __init__(self, **_: Any) -> None:
            pass

        def dex_run_java(self, **kw: Any) -> dict[str, Any]:
            cli_seen.append(("dex_run_java", kw))
            return _result()

        def dex_status(self, **kw: Any) -> dict[str, Any]:
            cli_seen.append(("dex_status", kw))
            return _result()

        def dex_reset(self, **kw: Any) -> dict[str, Any]:
            cli_seen.append(("dex_reset", kw))
            return _result()

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeDexCliSession)
    c1 = _cli_runner().invoke(
        cli_app,
        ["dex", "run", "-p", "dev.catdroid.agent", "--session", "s1", "--class", "demo.Stateful", "--method", "poll", "--json"],
    )
    c2 = _cli_runner().invoke(
        cli_app,
        ["dex", "status", "-p", "dev.catdroid.agent", "--session", "s1", "--stack", "--json"],
    )
    c3 = _cli_runner().invoke(
        cli_app,
        ["dex", "reset", "-p", "dev.catdroid.agent", "--session", "s1", "--clear-state", "--interrupt-name", "bg", "--json"],
    )
    assert c1.exit_code == 0 and c2.exit_code == 0 and c3.exit_code == 0
    assert cli_seen[0][1]["session"] == "s1" and cli_seen[0][1]["class_name"] == "demo.Stateful"
    assert cli_seen[1] == ("dex_status", {"session": "s1", "all_threads": False, "include_stack": True, "name_filter": ""})
    assert cli_seen[2] == ("dex_reset", {"session": "s1", "reset_all": False, "clear_state": True, "interrupt_all": False, "interrupt_thread_id": None, "interrupt_name": "bg"})

    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _FakeDexCliSession())
    mcp_server_module.catdroid_dex_run(operation="status", session="s1", include_stack=True)
    assert cli_seen[-1][0] == "dex_status" and cli_seen[-1][1]["include_stack"] is True
    mcp_server_module.catdroid_dex_run(operation="reset", session="s1", clear_state=True, interrupt_name="bg")
    assert cli_seen[-1][0] == "dex_reset" and cli_seen[-1][1]["clear_state"] is True


# ===========================================================================
# Hardening round: covers every fix in the second feedback pass.
# ===========================================================================


# ---------------------------------------------------------------------------
# 1 & 6 (hardening). topActivity priority, ObservationSession settling with
# delay_ms > 0, component_mismatch false-positive guards, ATM START extraction
# ---------------------------------------------------------------------------


class _Proc:
    def __init__(self, stdout: str = "", returncode: int = 0, stderr: str = "") -> None:
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr


def test_top_activity_prefers_top_resumed_over_plain_resumed(monkeypatch: pytest.MonkeyPatch) -> None:
    adb = AdbClient(serial="SER", adb_path="/usr/bin/adb")
    seen: list[str] = []

    # Plain ResumedActivity line appears FIRST (e.g. the pausing activity on a secondary display),
    # but topResumedActivity= names the real foreground. The latter must win regardless of order.
    mixed = (
        "  ResumedActivity: ActivityRecord{abc u0 com.secondary/.OtherActivity t9}\n"
        "    topResumedActivity=ActivityRecord{def u0 com.google.android.apps.chrome/.Main t12}\n"
    )
    monkeypatch.setattr(adb.transport, "shell", lambda cmd, **kw: (seen.append(cmd) or _Proc(mixed)))
    assert adb.top_activity() == "com.google.android.apps.chrome/.Main"
    assert "topResumedActivity|ResumedActivity" in seen[0]

    # Fallback: no topResumedActivity= line -> use the first plain ResumedActivity line.
    only_plain = "  ResumedActivity: ActivityRecord{abc u0 com.only/.Plain t1}\n"
    monkeypatch.setattr(adb.transport, "shell", lambda cmd, **kw: _Proc(only_plain))
    assert adb.top_activity() == "com.only/.Plain"

    # Nothing parsable -> None
    monkeypatch.setattr(adb.transport, "shell", lambda cmd, **kw: _Proc(""))
    assert adb.top_activity() is None


def test_top_activity_real_android17_dumpsys_shape() -> None:
    adb = AdbClient(serial="SER", adb_path="/usr/bin/adb")
    real = (
        "    topResumedActivity=ActivityRecord{247016931 u0 com.android.chrome/org.chromium.chrome.browser.ChromeTabbedActivity t78}\n"
        "  ResumedActivity: ActivityRecord{247016931 u0 com.android.chrome/org.chromium.chrome.browser.ChromeTabbedActivity t78}\n"
    )
    adb.transport.shell = lambda cmd, **kw: _Proc(real)  # type: ignore[method-assign]
    assert adb.top_activity() == "com.android.chrome/org.chromium.chrome.browser.ChromeTabbedActivity"


def test_observation_session_settles_with_delay_ms_greater_than_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """With --observe-delay-ms, collect() must still poll off transient/unchanged activities."""
    monkeypatch.setattr("catdroid.adb.observer.time.sleep", lambda _s: None)
    seq = iter(
        [
            "com.launcher/.Home",  # __enter__ -> top_before
            "com.launcher/.Home",  # first sample after delay: unchanged (still launching)
            "dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity",  # ignored transient
            "com.target/.MainActivity",  # settled
        ]
    )

    class _Adb:
        def device_logcat_marker(self) -> tuple[str, set[str]]:
            return "12-02 10:00:00.000", set()

        def top_activity(self) -> str | None:
            return next(seq, "com.target/.MainActivity")

        def pidof(self, pkg: str) -> int | None:
            return None

        def logcat_since(self, marker: str, prev: set[str]) -> list[str]:
            return []

    with ObservationSession(_Adb(), delay_ms=1000) as obs:  # type: ignore[arg-type]
        out = obs.collect(
            settle_from_before=True,
            ignore_activities=("dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity",),
            settle_timeout_ms=1000,
        )
    assert out["top_activity_before"] == "com.launcher/.Home"
    assert out["top_activity_after"] == "com.target/.MainActivity"
    assert out["top_activity_changed"] is True
    assert out["observe_delay_ms"] == 1000


def test_observation_session_delay_sleeps_before_first_sample(monkeypatch: pytest.MonkeyPatch) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr("catdroid.adb.observer.time.sleep", lambda s: sleeps.append(s))

    class _Adb:
        def device_logcat_marker(self) -> tuple[str, set[str]]:
            return "12-02 10:00:00.000", set()

        def top_activity(self) -> str | None:
            return "com.x/.Y"

        def pidof(self, pkg: str) -> int | None:
            return None

        def logcat_since(self, marker: str, prev: set[str]) -> list[str]:
            return []

    with ObservationSession(_Adb(), delay_ms=250) as obs:  # type: ignore[arg-type]
        obs.collect()
    assert sleeps and sleeps[0] == pytest.approx(0.25)


def test_extract_started_components_handles_real_atm_formats_and_excludes_trampoline() -> None:
    lines = [
        # Android 17 real shape: cmp= inside braces BEFORE 'from uid'
        "12-02 21:59:57.665  1457  2063 I ActivityTaskManager: START u0 {act=android.intent.action.VIEW dat=https://example.com/... flg=0x10000000 xflg=0x4 cmp=com.android.chrome/com.google.android.apps.chrome.IntentDispatcher} with LAUNCH_MULTIPLE from uid 2000 (com.android.shell) (BAL_ALLOW_SHELL_UID) result code=0",
        "12-02 21:59:57.714  1457  2301 I ActivityTaskManager: START u0 {act=android.intent.action.VIEW cmp=com.android.chrome/org.chromium.chrome.browser.ChromeTabbedActivity (has extras)} with LAUNCH_SINGLE_INSTANCE_PER_TASK from uid 10210 (com.android.chrome) result code=0",
        # compact form
        "12-02 10:00:01.000  I/ActivityTaskManager: START com.target/.DestinationActivity",
        # trampoline lines must be dropped (both long and short class names)
        "12-02 10:00:00.500  I/ActivityTaskManager: START u0 {cmp=dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity} from uid 2000",
        "12-02 10:00:00.500  I/ActivityTaskManager: START u0 {cmp=dev.catdroid.agent/.TrampolineActivity} from uid 2000",
        # noise
        "12-02 10:00:00.100  I ActivityManager: Start proc 1234:com.x for content provider",
        "12-02 10:00:00.100  D CatDroidAgent: START something that is not an ATM line",
    ]
    out = _extract_started_components(lines, "dev.catdroid.agent")
    assert out == [
        "com.android.chrome/com.google.android.apps.chrome.IntentDispatcher",
        "com.android.chrome/org.chromium.chrome.browser.ChromeTabbedActivity",
        "com.target/.DestinationActivity",
    ]
    # Dedup
    dup = ["I/ActivityTaskManager: START com.a/.B", "I/ActivityTaskManager: START u0 {cmp=com.a/.B} from uid 1"]
    assert _extract_started_components(dup, "dev.catdroid.agent") == ["com.a/.B"]
    # Non-list input is tolerated
    assert _extract_started_components(None, "dev.catdroid.agent") == []
    assert _extract_started_components("notalist", "dev.catdroid.agent") == []


def test_annotate_outcome_not_allowed_never_reports_mismatch_or_oem_redirect() -> None:
    res: dict[str, Any] = {
        "outcome": "denied",
        "error": {"code": "ERR_X", "message": "Permission Denial"},
        "data": {"resolved_component": "com.target/com.target.Main"},
        "observation": {
            "top_activity_before": "com.launcher/.Home",
            "top_activity_after": "com.launcher/.Home",
            "top_activity_changed": False,
            "logcat_lines": [],
        },
    }
    _annotate_activity_observation(res, {"action": "com.target.OPEN"}, "dev.catdroid.agent")
    obs = res["observation"]
    assert obs["component_mismatch"] is False
    assert "component_mismatch_note" not in obs
    assert "package_mismatch" not in obs

    # Same for target_exception / not_found / error
    for outcome in ("target_exception", "not_found", "error", "blocked"):
        r: dict[str, Any] = {
            "outcome": outcome,
            "data": {"resolved_component": "com.target/.Main"},
            "observation": {"top_activity_after": "com.android.fileexplorer/.Picker", "top_activity_changed": True},
        }
        _annotate_activity_observation(r, {}, "dev.catdroid.agent")
        assert r["observation"]["component_mismatch"] is False, outcome
        assert "component_mismatch_note" not in r["observation"], outcome


def test_annotate_for_result_does_not_compare_against_post_return_foreground() -> None:
    """for_result=True: top_activity_after is the screen the user returned to (Launcher), not the target."""
    # (a) No ATM START line -> must NOT flag a mismatch against the Launcher.
    res: dict[str, Any] = {
        "outcome": "allowed",
        "data": {"for_result": True, "resolved_component": "com.google.android.documentsui/com.android.documentsui.picker.PickActivity"},
        "observation": {
            "top_activity_before": "dev.catdroid.agent/.TrampolineActivity",
            "top_activity_after": "com.google.android.apps.nexuslauncher/.NexusLauncherActivity",
            "top_activity_changed": True,
            "logcat_lines": [],
        },
    }
    _annotate_activity_observation(res, {"action": "android.intent.action.OPEN_DOCUMENT"}, "dev.catdroid.agent")
    obs = res["observation"]
    assert obs["component_mismatch"] is False
    assert "component_mismatch_note" not in obs
    assert "package_mismatch" not in obs

    # (b) ATM START line present and matches resolved component -> no mismatch; actual_component taken from ATM.
    res_b: dict[str, Any] = {
        "outcome": "allowed",
        "data": {"for_result": True, "resolved_component": "com.google.android.documentsui/com.android.documentsui.picker.PickActivity"},
        "observation": {
            "top_activity_before": "dev.catdroid.agent/.TrampolineActivity",
            "top_activity_after": "com.google.android.apps.nexuslauncher/.NexusLauncherActivity",
            "top_activity_changed": True,
            "logcat_lines": [
                "12-02 21:59:57.665  1457  2063 I ActivityTaskManager: START u0 {cmp=com.google.android.documentsui/com.android.documentsui.picker.PickActivity} from uid 10210 result code=0",
            ],
        },
    }
    _annotate_activity_observation(res_b, {"action": "android.intent.action.OPEN_DOCUMENT"}, "dev.catdroid.agent")
    obs_b = res_b["observation"]
    assert obs_b["observed_launched_component"] == "com.google.android.documentsui/com.android.documentsui.picker.PickActivity"
    assert obs_b["observed_started_components"] == ["com.google.android.documentsui/com.android.documentsui.picker.PickActivity"]
    assert obs_b["actual_component"] == "com.google.android.documentsui/com.android.documentsui.picker.PickActivity"
    assert obs_b["component_mismatch"] is False

    # (c) ATM START shows an OEM rewrite (HyperOS) -> mismatch + package_mismatch + OEM note.
    res_c: dict[str, Any] = {
        "outcome": "allowed",
        "data": {"for_result": True, "resolved_component": "com.google.android.documentsui/com.android.documentsui.picker.PickActivity"},
        "observation": {
            "top_activity_after": "com.google.android.apps.nexuslauncher/.NexusLauncherActivity",
            "top_activity_changed": True,
            "logcat_lines": [
                "12-02 21:59:57.665  1457  2063 I ActivityTaskManager: START u0 {cmp=com.android.fileexplorer/.activity.FileExplorerTabActivity} from uid 1000 result code=0",
            ],
        },
    }
    _annotate_activity_observation(res_c, {"action": "android.intent.action.OPEN_DOCUMENT"}, "dev.catdroid.agent")
    obs_c = res_c["observation"]
    assert obs_c["component_mismatch"] is True
    assert obs_c["package_mismatch"] is True
    assert obs_c["actual_component"] == "com.android.fileexplorer/.activity.FileExplorerTabActivity"
    assert "com.android.fileexplorer/.activity.FileExplorerTabActivity" in obs_c["component_mismatch_note"]
    assert "OEM" in obs_c["component_mismatch_note"]


def test_annotate_mismatch_with_unchanged_foreground_is_not_an_oem_redirect() -> None:
    """Allowed, not for-result, foreground unchanged -> clarify instead of crying 'OEM redirect'."""
    res: dict[str, Any] = {
        "outcome": "allowed",
        "data": {"resolved_component": "com.heavy.app/com.heavy.app.MainActivity"},
        "observation": {
            "top_activity_before": "com.google.android.apps.nexuslauncher/.NexusLauncherActivity",
            "top_activity_after": "com.google.android.apps.nexuslauncher/.NexusLauncherActivity",
            "top_activity_changed": False,
            "logcat_lines": [],
        },
    }
    _annotate_activity_observation(res, {"action": "com.heavy.OPEN"}, "dev.catdroid.agent")
    obs = res["observation"]
    assert obs["component_mismatch"] is True
    assert obs["package_mismatch"] is True
    note = obs["component_mismatch_note"]
    assert "did not change" in note
    assert "blocked" in note and "still launching" in note
    assert "OEM" not in note


def test_annotate_mismatch_with_changed_foreground_is_oem_redirect() -> None:
    """HyperOS rewriting OPEN_DOCUMENT to com.android.fileexplorer (foreground DID change)."""
    res: dict[str, Any] = {
        "outcome": "allowed",
        "data": {"resolved_component": "com.google.android.documentsui/com.android.documentsui.picker.PickActivity"},
        "observation": {
            "top_activity_before": "dev.catdroid.agent/.TrampolineActivity",
            "top_activity_after": "com.android.fileexplorer/.activity.FileExplorerTabActivity",
            "top_activity_changed": True,
            "logcat_lines": [],
        },
    }
    _annotate_activity_observation(res, {"action": "android.intent.action.OPEN_DOCUMENT"}, "dev.catdroid.agent")
    obs = res["observation"]
    assert obs["component_mismatch"] is True
    assert obs["package_mismatch"] is True
    assert "com.android.fileexplorer/.activity.FileExplorerTabActivity" in obs["component_mismatch_note"]
    assert "OEM" in obs["component_mismatch_note"]
    assert "did not change" not in obs["component_mismatch_note"]


def test_annotate_uses_atm_launched_component_when_foreground_still_trampoline() -> None:
    """Not for-result: if settling timed out on the trampoline, landed_on_trampoline stays false-negative
    only when ATM logcat proves the target actually launched."""
    res: dict[str, Any] = {
        "outcome": "allowed",
        "data": {"resolved_component": "com.target/com.target.Destination"},
        "observation": {
            "top_activity_before": "dev.catdroid.agent/.TrampolineActivity",
            "top_activity_after": "dev.catdroid.agent/dev.catdroid.agent.TrampolineActivity",
            "top_activity_changed": False,
            "logcat_lines": [
                "12-02 10:00:01.000  I/ActivityTaskManager: START u0 {cmp=com.target/com.target.Destination} from uid 10210 result code=0",
            ],
        },
    }
    _annotate_activity_observation(res, {"action": "com.target.OPEN"}, "dev.catdroid.agent")
    obs = res["observation"]
    assert obs["landed_on_trampoline"] is True
    assert obs["component_mismatch"] is False
    # The ATM evidence is still surfaced so callers can see the target really was started.
    assert obs["observed_launched_component"] == "com.target/com.target.Destination"


def test_activity_start_observe_settle_timeout_values(monkeypatch: pytest.MonkeyPatch) -> None:
    """direct/trampoline, delay_ms 0 -> 2000ms; delay_ms>0 -> 500ms; for_result -> 0 settle."""
    collect_calls: list[dict[str, Any]] = []

    class _Obs:
        def __init__(self, adb: Any, **kw: Any) -> None:
            self.kw = kw

        def __enter__(self) -> "_Obs":
            return self

        def __exit__(self, *a: Any) -> None:
            return None

        def collect(self, **kw: Any) -> dict[str, Any]:
            collect_calls.append(kw)
            return {"logcat_lines": [], "top_activity_before": "a/.A", "top_activity_after": "b/.B", "top_activity_changed": True}

    monkeypatch.setattr("catdroid.sdk.session.ObservationSession", _Obs)

    class _Adb:
        serial = "S"

        def start_trampoline(self, pkg: str, launch_id: str) -> dict[str, Any]:
            return {"started": True}

    def _mk(delay: int) -> CatDroidSession:
        s = CatDroidSession(serial="S", pkg="dev.catdroid.agent", observe_delay_ms=delay)
        s.adb = _Adb()  # type: ignore[assignment]
        s.agent.request = lambda op, params=None, **kw: _result(  # type: ignore[method-assign]
            data={"launch_id": "L", "for_result": bool((params or {}).get("for_result"))}
        )
        return s

    # direct, delay 0 -> 2000
    collect_calls.clear()
    _mk(0).activity_start({"action": "X"}, mode="direct", observe=True)
    assert collect_calls[-1]["settle_timeout_ms"] == 2000
    assert collect_calls[-1]["settle_from_before"] is True
    # direct, delay 1000 -> 500 (settle still enabled now, not disabled)
    collect_calls.clear()
    _mk(1000).activity_start({"action": "X"}, mode="direct", observe=True)
    assert collect_calls[-1]["settle_timeout_ms"] == 500
    assert collect_calls[-1]["settle_from_before"] is True
    # trampoline, delay 0 -> 2000
    collect_calls.clear()
    _mk(0).activity_start({"action": "X"}, mode="trampoline", observe=True)
    assert collect_calls[-1]["settle_timeout_ms"] == 2000
    assert collect_calls[-1]["ignore_activities"]
    # trampoline, delay 1000 -> 500
    collect_calls.clear()
    _mk(1000).activity_start({"action": "X"}, mode="trampoline", observe=True)
    assert collect_calls[-1]["settle_timeout_ms"] == 500
    # for_result -> no settling at all (foreground after return is meaningless)
    collect_calls.clear()
    _mk(0).activity_start({"action": "X"}, mode="trampoline", observe=True, for_result=True)
    assert collect_calls[-1]["settle_timeout_ms"] == 0
    assert collect_calls[-1]["settle_from_before"] is False
    # direct, denied -> no settling
    collect_calls.clear()
    s = _mk(0)
    s.agent.request = lambda op, params=None, **kw: _result(ok=False, outcome="denied")  # type: ignore[method-assign]
    s.activity_start({"action": "X"}, mode="direct", observe=True)
    assert collect_calls[-1]["settle_timeout_ms"] == 0
    assert collect_calls[-1]["settle_from_before"] is False


# ---------------------------------------------------------------------------
# 2 (hardening). TrampolineActivity.persistGrantedUris zero-flag candidate modes
# ---------------------------------------------------------------------------


def test_trampoline_persist_grant_zero_flag_candidates_include_write() -> None:
    root = Path(__file__).resolve().parents[2]
    src = (root / "agent/src/dev/catdroid/agent/TrampolineActivity.java").read_text(encoding="utf-8")
    start = src.index("private JSONArray persistGrantedUris(Intent data)")
    end = src.index("private static boolean safeIsTreeUri")
    body = src[start:end]

    # The old draft collapsed a zero flag set to READ-only; that must be gone.
    assert "requestedFlags = Intent.FLAG_GRANT_READ_URI_PERMISSION;" not in body
    # One shared candidate list used by BOTH takePersistableUriPermission and grantUriPermission.
    assert "(requestedFlags == rwMask || requestedFlags == 0)" in body
    assert "new int[]{rwMask, Intent.FLAG_GRANT_READ_URI_PERMISSION, Intent.FLAG_GRANT_WRITE_URI_PERMISSION}" in body
    assert body.count("for (int mode : candidates)") == 2
    assert "selfCandidates" not in body
    # The raw flag set is preserved for reporting (not rewritten to READ).
    assert "int requestedFlags = rawFlags & rwMask;" in body
    # isTreeUri is guarded.
    assert "safeIsTreeUri(uri)" in body
    assert "DocumentsContract.isTreeUri(uri))" not in body
    # Ordering: persistGrantedUris runs before serializeIntent and before finish() in onActivityResult.
    on_result = src[src.index("protected void onActivityResult") : src.index("private JSONArray persistGrantedUris")]
    assert on_result.index("persistGrantedUris(data)") < on_result.index("serializeIntent(")
    assert on_result.index("persistGrantedUris(data)") < on_result.index("finish()")


# ---------------------------------------------------------------------------
# 3 (hardening). ProviderHandler bare authority + TypedValueCodec safe tree helpers
# ---------------------------------------------------------------------------


def test_provider_handler_bare_authority_gets_content_scheme() -> None:
    root = Path(__file__).resolve().parents[2]
    src = (root / "agent/src/dev/catdroid/agent/handlers/ProviderHandler.java").read_text(encoding="utf-8")
    fn = src[src.index("private static Uri requireUriOrAuthority") : src.index("private static String[] readStringArray")]
    assert 'if (!raw.contains("://"))' in fn
    assert 'raw = "content://" + raw;' in fn
    # The scheme check must happen before Uri.parse so hasNonTrivialPath() sees an authority, not a path.
    assert fn.index('!raw.contains("://")') < fn.index("return Uri.parse(raw);")
    # Auto-injection contract unchanged: non-trivial path injects, explicit flag overrides, arg stays null when omitted.
    call = src[src.index("public static Outcome call(") : src.index("public static Outcome read(")]
    assert "hasNonTrivialPath(uri)" in call
    assert 'extras.putParcelable("uri", uri)' in call
    assert 'params.has("uri_extra") && !params.isNull("uri_extra")' in call
    assert '(params.has("arg") && !params.isNull("arg")) ? params.optString("arg", "") : null' in call


def test_typed_value_codec_tree_checks_are_exception_safe() -> None:
    root = Path(__file__).resolve().parents[2]
    src = (root / "agent/src/dev/catdroid/agent/util/TypedValueCodec.java").read_text(encoding="utf-8")
    assert "public static boolean safeIsTreeUri(Uri uri)" in src
    assert "public static boolean safeIsDocumentUri(Context ctx, Uri uri)" in src
    # readOneUri must use the safe helpers, never the raw throwing calls.
    read_one = src[src.index("private static JSONObject readOneUri") :]
    assert "safeIsTreeUri(uri)" in read_one
    assert "safeIsDocumentUri(ctx, uri)" in read_one
    assert "DocumentsContract.isTreeUri(uri)" not in read_one
    assert "DocumentsContract.isDocumentUri(ctx, uri)" not in read_one
    # Both helpers swallow Throwable and return false.
    tree_fn = src[src.index("public static boolean safeIsTreeUri") : src.index("public static boolean safeIsDocumentUri")]
    assert "catch (Throwable t)" in tree_fn and "return false;" in tree_fn
    doc_fn = src[src.index("public static boolean safeIsDocumentUri") : src.index("private static JSONObject readOneUri")]
    assert "catch (Throwable t)" in doc_fn and "return false;" in doc_fn
    # Tree URIs still list without openInputStream, directory documents keep MIME_TYPE_DIR handling.
    assert 'entry.put("uri_kind", "tree")' in read_one
    assert "DocumentsContract.Document.MIME_TYPE_DIR.equals(docMime)" in read_one
    assert "buildChildDocumentsUriUsingTree" in read_one
    tree_branch = read_one[: read_one.index('entry.put("uri_kind", isDoc ? "document" : "content")')]
    assert "openInputStream" not in tree_branch
    # ProviderHandler's catch-block tree hint must also be exception safe.
    ph = (root / "agent/src/dev/catdroid/agent/handlers/ProviderHandler.java").read_text(encoding="utf-8")
    assert "TypedValueCodec.safeIsTreeUri(uri)" in ph
    assert "DocumentsContract.isTreeUri(uri)" not in ph


# ---------------------------------------------------------------------------
# 4 (hardening). dump_ui_hierarchy Android-17 resilience + ui_actions ancestor guard
# ---------------------------------------------------------------------------


def test_dump_ui_hierarchy_uses_semicolons_per_call_path_and_compressed_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    adb = AdbClient(serial="SER", adb_path="/usr/bin/adb")
    cmds: list[str] = []
    responses = [
        _Proc(""),  # attempt 1 yields nothing
        _Proc("<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation=\"0\"><node index=\"0\" text=\"\" /></hierarchy>"),
    ]
    sleeps: list[float] = []
    monkeypatch.setattr("catdroid.adb.transport.time.sleep", lambda s: sleeps.append(s))

    def fake_shell(cmd: str, **kw: Any) -> _Proc:
        cmds.append(cmd)
        return responses[len(cmds) - 1]

    monkeypatch.setattr(adb.transport, "shell", fake_shell)
    out = adb.dump_ui_hierarchy()
    assert out.startswith("<?xml")
    assert len(cmds) == 2
    assert sleeps == [pytest.approx(0.3)]

    c1, c2 = cmds
    # Per-call unique path via $$, removed BEFORE the dump, and the whole chain is ';'-separated
    # so a SIGKILLed uiautomator (exit 137) cannot skip the cat.
    for c in (c1, c2):
        assert 'f=/data/local/tmp/catdroid_ui_$$.xml' in c
        assert 'rm -f "$f"' in c
        assert c.index('rm -f "$f"') < c.index("uiautomator dump")
        assert "[ -s \"$f\" ] && cat \"$f\"" in c
        assert "&&" not in c.replace('[ -s "$f" ] && cat "$f"', "")
        assert c.rstrip().endswith('rm -f "$f"')
        assert "/data/local/tmp/catdroid_ui.xml" not in c  # old shared fixed path is gone
    # attempt 1: plain dump; attempt 2: --compressed retry (works around 'could not get idle state').
    assert "uiautomator dump \"$f\"" in c1
    assert "uiautomator dump --compressed \"$f\"" in c2


def test_dump_ui_hierarchy_succeeds_despite_uiautomator_sigkill(monkeypatch: pytest.MonkeyPatch) -> None:
    """Android 17: uiautomator writes the XML then is Killed; the XML must still be returned."""
    adb = AdbClient(serial="SER", adb_path="/usr/bin/adb")
    xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes" ?><hierarchy rotation="0"><node text="ok" /></hierarchy>'
    monkeypatch.setattr(adb.transport, "shell", lambda cmd, **kw: _Proc(xml + "\nKilled\n", returncode=137))
    assert adb.dump_ui_hierarchy() == xml


def test_parse_ui_nodes_does_not_inherit_from_scrollable_or_container_ancestor() -> None:
    screen = 1080 * 2400
    # 1) TextView inside a clickable RecyclerView row: the RecyclerView itself is clickable and
    #    scrollable; the old code would aim the tap at the RecyclerView's screen center.
    xml = """<?xml version='1.0' encoding='UTF-8' ?>
<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" />
  <node index="1" text="" resource-id="p:id/list" class="android.widget.RecyclerView" package="p" clickable="true" scrollable="true" bounds="[0,200][1080,2200]">
    <node index="0" text="Row One" class="android.widget.TextView" package="p" clickable="false" bounds="[40,300][1040,460]" />
    <node index="1" text="Row Two" class="android.widget.TextView" package="p" clickable="false" bounds="[40,500][1040,660]" />
  </node>
  <node index="2" text="" class="android.widget.LinearLayout" package="p" clickable="true" bounds="[0,2200][1080,2400]">
    <node index="0" text="Footer" class="android.widget.TextView" package="p" clickable="false" bounds="[0,2200][1080,2400]" />
  </node>
</hierarchy>"""
    nodes = parse_ui_nodes(xml)
    assert int(nodes[0]["bounds"][2]) * int(nodes[0]["bounds"][3]) == screen
    row_one = next(n for n in nodes if n["text"] == "Row One")
    row_two = next(n for n in nodes if n["text"] == "Row Two")
    # Keep the node's own bounds, NOT the scrollable ancestor's center (540, 1200).
    assert row_one["center"] == [540, 380] and row_one["tap_bounds"] == [40, 300, 1040, 460]
    assert row_two["center"] == [540, 580] and row_two["tap_bounds"] == [40, 500, 1040, 660]
    assert (540, 1200) not in {(row_one["center"][0], row_one["center"][1]), (row_two["center"][0], row_two["center"][1])}

    # 2) Container-class ancestor (ListView) that is NOT scrollable still must not be inherited.
    xml_lv = """<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" />
  <node index="1" text="" class="android.widget.ListView" package="p" clickable="true" bounds="[0,0][1080,1600]">
    <node index="0" text="Item" class="android.widget.TextView" package="p" bounds="[40,100][1000,200]" />
  </node>
</hierarchy>"""
    n = next(x for x in parse_ui_nodes(xml_lv) if x["text"] == "Item")
    assert n["center"] == [520, 150]

    # 3) Clickable ancestor covering >60% of the screen (a full-screen WebView-like pane).
    xml_big = """<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" />
  <node index="1" text="" class="android.widget.LinearLayout" package="p" clickable="true" bounds="[0,0][1080,1800]">
    <node index="0" text="Deep Button" class="android.widget.Button" package="p" bounds="[100,900][400,1000]" />
  </node>
</hierarchy>"""
    n = next(x for x in parse_ui_nodes(xml_big) if x["text"] == "Deep Button")
    assert n["center"] == [250, 950]

    # 4) Ordinary item row: TextView inside a clickable LinearLayout row still inherits the row center.
    xml_row = """<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" />
  <node index="1" text="" resource-id="p:id/item_root" class="android.widget.LinearLayout" package="p" clickable="true" bounds="[40,300][1040,460]">
    <node index="0" text="secret.txt" class="android.widget.TextView" package="p" clickable="false" bounds="[80,330][500,420]" />
  </node>
</hierarchy>"""
    n = next(x for x in parse_ui_nodes(xml_row) if x["text"] == "secret.txt")
    assert n["center"] == [540, 380] and n["tap_bounds"] == [40, 300, 1040, 460]

    # 5) Matched node with NO usable bounds of its own still inherits the container's bounds.
    xml_nobounds = """<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" />
  <node index="1" text="" class="android.widget.ScrollView" package="p" clickable="true" scrollable="true" bounds="[0,0][1080,2000]">
    <node index="0" text="NoBounds" class="android.widget.TextView" package="p" bounds="[0,0][0,0]" />
  </node>
</hierarchy>"""
    n = next(x for x in parse_ui_nodes(xml_nobounds) if x["text"] == "NoBounds")
    assert n["center"] == [540, 1000] and n["tap_bounds"] == [0, 0, 1080, 2000]

    # 6) Disabled ancestor still suppresses the target entirely.
    xml_disabled = """<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.LinearLayout" package="p" clickable="true" enabled="false" bounds="[0,0][1080,400]">
    <node index="0" text="Disabled" class="android.widget.TextView" package="p" bounds="[0,100][1080,200]" />
  </node>
</hierarchy>"""
    n = next(x for x in parse_ui_nodes(xml_disabled) if x["text"] == "Disabled")
    assert n["center"] is None and n["tap_bounds"] is None

    # 7) A node that is itself clickable keeps its own bounds instead of jumping to a clickable parent row.
    xml_clickable_child = """<hierarchy rotation="0">
  <node index="0" text="" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" />
  <node index="1" text="" class="android.widget.LinearLayout" package="p" clickable="true" bounds="[40,300][1040,500]">
    <node index="0" text="Delete" class="android.widget.Button" package="p" clickable="true" bounds="[820,340][1000,460]" />
  </node>
</hierarchy>"""
    btn = next(x for x in parse_ui_nodes(xml_clickable_child) if x["text"] == "Delete")
    assert btn["center"] == [910, 400] and btn["tap_bounds"] == [820, 340, 1000, 460]


class _Tick:
    """Deterministic monotonic clock for ui_tap timing tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.now += s


def _ui_adb(dumps: list[str], tick: _Tick) -> Any:
    class _A:
        serial = "S"
        taps: list[tuple[int, int]] = []
        swipes: list[tuple[int, int, int, int, int]] = []
        _i = 0

        def ensure_screen_awake(self) -> dict[str, bool]:
            return {"woke": False, "still_locked": False}

        def top_activity(self) -> str:
            return "com.x/.Y"

        def dump_ui_hierarchy(self) -> str:
            v = dumps[min(_A._i, len(dumps) - 1)]
            _A._i += 1
            return v

        def tap(self, x: int, y: int) -> None:
            _A.taps.append((x, y))

        def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
            _A.swipes.append((x1, y1, x2, y2, duration_ms))

    return _A()


_EMPTY = '<hierarchy rotation="0"><node index="0" text="" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" /></hierarchy>'
_FOUND = '<hierarchy rotation="0"><node index="0" text="允许" class="android.widget.Button" package="p" clickable="true" bounds="[500,1400][900,1520]" /><node index="1" text="" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" /></hierarchy>'


def test_ui_tap_waits_before_swiping_when_wait_timeout_given(monkeypatch: pytest.MonkeyPatch) -> None:
    tick = _Tick()
    monkeypatch.setattr("catdroid.adb.ui_actions.time", tick)
    # Screen is loading: first 3 dumps are empty, then the button appears WITHOUT any swipe.
    adb = _ui_adb([_EMPTY, _EMPTY, _EMPTY, _FOUND], tick)
    res = ui_tap(adb, text="允许", wait_timeout_s=5.0, scroll_if_needed=True, max_scrolls=3)
    assert res["outcome"] == "allowed"
    assert res["scrolled"] == 0
    assert adb.swipes == []
    # It must have polled past 1.0s within the 1.5s pre-swipe grace period before finding the button.
    assert tick.now >= 1001.0
    assert adb.taps == [(700, 1460)]


def test_ui_tap_grace_period_is_bounded_by_wait_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    tick = _Tick()
    monkeypatch.setattr("catdroid.adb.ui_actions.time", tick)
    adb = _ui_adb([_EMPTY, _EMPTY, _EMPTY, _FOUND], tick)
    res = ui_tap(adb, text="允许", wait_timeout_s=0.5, scroll_if_needed=True, max_scrolls=1)
    assert res["outcome"] == "allowed"
    assert res["scrolled"] == 1
    # The first swipe must not happen before min(1.5, 0.5) = 0.5s of loading grace.
    assert len(adb.swipes) == 1
    assert tick.sleeps  # polled during grace
    assert tick.now >= 1000.5


def test_ui_tap_swipes_immediately_without_wait_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Backward compat: scroll_if_needed with no wait still scrolls at once."""
    tick = _Tick()
    monkeypatch.setattr("catdroid.adb.ui_actions.time", tick)
    adb = _ui_adb([_EMPTY, _FOUND], tick)
    res = ui_tap(adb, text="允许", scroll_if_needed=True, max_scrolls=2)
    assert res["outcome"] == "allowed"
    assert res["scrolled"] == 1
    assert len(adb.swipes) == 1


def test_ui_tap_stops_scrolling_when_swipe_leaves_ui_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    tick = _Tick()
    monkeypatch.setattr("catdroid.adb.ui_actions.time", tick)
    # Every dump is byte-identical: the list is at its end. Must stop after the FIRST swipe.
    adb = _ui_adb([_EMPTY], tick)
    res = ui_tap(adb, text="Never", wait_timeout_s=10.0, scroll_if_needed=True, max_scrolls=5)
    assert res["outcome"] == "not_found"
    assert res["scrolled"] == 1
    assert len(adb.swipes) == 1
    # Did not burn the full wait budget after giving up.
    assert tick.now < 1005.0


def test_ui_tap_keeps_scrolling_while_ui_changes(monkeypatch: pytest.MonkeyPatch) -> None:
    tick = _Tick()
    monkeypatch.setattr("catdroid.adb.ui_actions.time", tick)
    v0 = '<hierarchy><node index="0" text="0" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" /></hierarchy>'
    v1 = '<hierarchy><node index="0" text="a" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" /></hierarchy>'
    v2 = '<hierarchy><node index="0" text="b" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" /></hierarchy>'
    v3 = '<hierarchy><node index="0" text="c" class="android.widget.FrameLayout" package="p" bounds="[0,0][1080,2400]" /></hierarchy>'
    adb = _ui_adb([v0, v1, v2, v3], tick)
    res = ui_tap(adb, text="Never", wait_timeout_s=0.0, scroll_if_needed=True, max_scrolls=3)
    assert res["outcome"] == "not_found"
    assert res["scrolled"] == 3
    assert len(adb.swipes) == 3


# ---------------------------------------------------------------------------
# 5 (hardening). dex reset --interrupt-all wiring (SDK / CLI / MCP) + Java contract
# ---------------------------------------------------------------------------


def test_dex_reset_interrupt_all_sdk_cli_mcp_and_java(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    # SDK: default off -> not sent; True -> sent.
    session = CatDroidSession(serial="S", pkg="dev.catdroid.agent")
    seen: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(
        session.agent, "request", lambda op, params=None, **kw: (seen.append((op, dict(params or {}))) or _result())
    )
    session.dex_reset(session="s1")
    assert "interrupt_all" not in seen[-1][1]
    session.dex_reset(session="s1", interrupt_all=True)
    assert seen[-1] == ("dex.reset", {"all": False, "clear_state": False, "session": "s1", "interrupt_all": True})
    session.dex_reset(reset_all=True, interrupt_all=True, interrupt_name="x", interrupt_thread_id=7)
    assert seen[-1][1] == {"all": True, "clear_state": False, "interrupt_all": True, "interrupt_thread_id": 7, "interrupt_name": "x"}

    # CLI flag
    cli_seen: list[dict[str, Any]] = []

    class _FakeCli:
        def __init__(self, **_: Any) -> None:
            pass

        def dex_reset(self, **kw: Any) -> dict[str, Any]:
            cli_seen.append(kw)
            return _result()

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeCli)
    r = _cli_runner().invoke(cli_app, ["dex", "reset", "-p", "dev.catdroid.agent", "--session", "s1", "--interrupt-all", "--json"])
    assert r.exit_code == 0, r.output
    assert cli_seen[-1]["interrupt_all"] is True and cli_seen[-1]["session"] == "s1"
    r2 = _cli_runner().invoke(cli_app, ["dex", "reset", "-p", "dev.catdroid.agent", "--session", "s1", "--json"])
    assert r2.exit_code == 0, r2.output
    assert cli_seen[-1]["interrupt_all"] is False
    # Help text advertises the flag
    h = _cli_runner().invoke(cli_app, ["dex", "reset", "--help"])
    plain_help = re.sub(r"\x1b\[[0-9;]*m", "", h.output)
    assert "--interrupt-all" in plain_help

    # MCP tool
    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _FakeCli())
    mcp_server_module.catdroid_dex_run(operation="reset", session="s1", interrupt_all=True)
    assert cli_seen[-1]["interrupt_all"] is True and cli_seen[-1]["reset_all"] is False
    mcp_server_module.catdroid_dex_run(operation="reset", clear_all=True, interrupt_all=True)
    assert cli_seen[-1]["interrupt_all"] is True and cli_seen[-1]["reset_all"] is True
    mcp_out = mcp_server_module.catdroid_dex_run(operation="reset", session="s1")
    assert mcp_out["ok"] is True and cli_seen[-1]["interrupt_all"] is False

    # Java: interrupt_all param, dead wrapper removed, session scoping + dex-spawned filter retained.
    root = Path(__file__).resolve().parents[2]
    src = (root / "agent/src/dev/catdroid/agent/handlers/DexHandler.java").read_text(encoding="utf-8")
    reset = src[src.index("public static Outcome reset(") : src.index("private static boolean isDexSpawnedThread")]
    assert 'params.optBoolean("interrupt_all", false)' in reset
    assert "if (interruptAll || targetThreadId > 0 || !targetThreadName.isEmpty())" in reset
    assert "interruptMatches" not in reset
    assert "resetAll || !sessionFilter.isEmpty()) {" not in reset.split("int removedSessions")[0]
    assert "boolean match = interruptAll" in reset
    # Still scoped to the session when provided, and still restricted to DEX-spawned threads.
    assert "if (!sessionFilter.isEmpty() && !sessionFilter.equals(tSession))" in reset
    assert "if (!dexSpawned)" in reset
    assert "t.interrupt();" in reset
    assert "interrupted_thread_ids" in reset

    # Docs mention the flag.
    assert "--interrupt-all" in (root / "README.md").read_text(encoding="utf-8")
    assert "--interrupt-all" in (root / "skills/catdroid/SKILL.md").read_text(encoding="utf-8")
    assert "--interrupt-all" in (root / "docs/SPEC.md").read_text(encoding="utf-8")
