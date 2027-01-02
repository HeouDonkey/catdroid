"""Wave 3 / Task B4: MCP campaign tool, batch execution, and read-only resources."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from catdroid.mcp import server as mcp_server_module
from catdroid.mcp.server import mcp_server

TARGET = "com.target.app"
PROBE = "dev.catdroid.agent"


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class _FakeSession:
    """Minimal CatDroidSession double recording every campaign call."""

    def __init__(self, **kwargs: Any) -> None:
        self.init_kwargs = kwargs
        self.serial = kwargs.get("serial") or "SERIAL"
        self.alias = kwargs.get("alias")
        self.pkg = kwargs.get("pkg")
        self.user_id = kwargs.get("user_id")
        self.calls: list[tuple[Any, ...]] = []

    def sweep(self, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("sweep", target_pkg, kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"target": target_pkg, "kwargs": kwargs}}

    def diff_with(self, other: Any, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("diff_with", other, target_pkg, kwargs))
        return {
            "ok": True,
            "outcome": "allowed",
            "data": {"target": target_pkg, "other": getattr(other, "alias", None), "kwargs": kwargs},
        }

    def deeplink_probe(self, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("deeplink_probe", target_pkg, kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"target": target_pkg, "kwargs": kwargs}}

    def provider_audit(self, authority_or_uri: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("provider_audit", authority_or_uri, kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"uri": authority_or_uri, "kwargs": kwargs}}

    def _call(self, op: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("_call", op, params, kwargs))
        if op == "boom":
            raise RuntimeError("op exploded")
        return {"ok": True, "outcome": "allowed", "data": {"op": op, "params": params}}

    def env(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("env", kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"uid": 10123}}

    def surface(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("surface", args, kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"package_name": args[0]}}

    def sink_events(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("sink_events", kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"events": []}}

    def export_report(
        self, payload: dict[str, Any], out_dir: str | Path, *, title: str | None = None
    ) -> dict[str, Any]:
        from catdroid.campaign import export_evidence_report

        self.calls.append(("export_report", payload, out_dir, title))
        return export_evidence_report(payload, out_dir, title=title)


@pytest.fixture()
def sessions(monkeypatch: pytest.MonkeyPatch) -> list[_FakeSession]:
    created: list[_FakeSession] = []

    def _factory(**kwargs: Any) -> _FakeSession:
        session = _FakeSession(**kwargs)
        created.append(session)
        return session

    monkeypatch.setattr(mcp_server_module, "CatDroidSession", _factory)
    return created


# ---------------------------------------------------------------------------
# Campaign actions
# ---------------------------------------------------------------------------


def test_campaign_sweep_requires_pkg_and_forwards_options(sessions: list[_FakeSession]) -> None:
    payload = mcp_server_module.catdroid_campaign("sweep")
    assert payload["ok"] is False
    assert payload["error"]["type"] == "ValueError"
    assert sessions == []

    payload = mcp_server_module.catdroid_campaign(
        "sweep",
        target_pkg=TARGET,
        serial="S",
        alias="hunt1",
        user_id=10,
        kinds=["activities", "providers"],
        limit=7,
        active=True,
        launch_activities=True,
        include_protected=True,
        observe=True,
    )
    assert payload["ok"] is True
    assert payload["data"]["kwargs"] == {
        "kinds": ["activities", "providers"],
        "limit": 7,
        "active": True,
        "launch_activities": True,
        "include_protected": True,
        "observe": True,
    }
    assert sessions[0].init_kwargs["user_id"] == 10


def test_campaign_sweep_omits_user_id_when_unset(sessions: list[_FakeSession]) -> None:
    mcp_server_module.catdroid_campaign("sweep", target_pkg=TARGET, alias="hunt1")
    assert "user_id" not in sessions[0].init_kwargs


def test_campaign_diff_builds_separate_left_and_right_sessions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[_FakeSession] = []

    def _fake_session(
        serial: str | None,
        alias: str | None,
        pkg: str | None = None,
        *,
        timeout_s: float = 10.0,
        user_id: int | None = None,
    ) -> _FakeSession:
        session = _FakeSession(
            serial=serial, alias=alias, pkg=pkg, timeout_s=timeout_s, user_id=user_id
        )
        created.append(session)
        return session

    monkeypatch.setattr(mcp_server_module, "_session", _fake_session)
    payload = mcp_server_module.catdroid_campaign(
        "diff",
        target_pkg=TARGET,
        left_alias="left",
        right_alias="right",
        left_serial="L",
        right_serial="R",
        left_pkg="dev.catdroid.left",
        right_pkg="dev.catdroid.right",
        left_user=10,
        right_user=11,
        diff_mode="op",
        diff_op="env",
        diff_params={"x": 1},
        kinds=["services"],
        limit=3,
        active=True,
        launch_activities=True,
        include_protected=True,
    )
    assert payload["ok"] is True
    assert len(created) == 2
    left, right = created
    assert (left.serial, left.alias, left.pkg, left.user_id) == ("L", "left", "dev.catdroid.left", 10)
    assert (right.serial, right.alias, right.pkg, right.user_id) == (
        "R",
        "right",
        "dev.catdroid.right",
        11,
    )
    name, other, target, kwargs = left.calls[-1]
    assert name == "diff_with"
    assert other is right
    assert target == TARGET
    assert kwargs == {
        "mode": "op",
        "op": "env",
        "params": {"x": 1},
        "kinds": ["services"],
        "limit": 3,
        "active": True,
        "launch_activities": True,
        "include_protected": True,
    }


def test_campaign_diff_falls_back_to_shared_session_args(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[_FakeSession] = []

    def _fake_session(
        serial: str | None,
        alias: str | None,
        pkg: str | None = None,
        *,
        timeout_s: float = 10.0,
        user_id: int | None = None,
    ) -> _FakeSession:
        session = _FakeSession(
            serial=serial, alias=alias, pkg=pkg, timeout_s=timeout_s, user_id=user_id
        )
        created.append(session)
        return session

    monkeypatch.setattr(mcp_server_module, "_session", _fake_session)
    payload = mcp_server_module.catdroid_campaign(
        "diff",
        target_pkg=TARGET,
        serial="S",
        alias="hunt1",
        pkg=PROBE,
        user_id=10,
    )
    assert payload["ok"] is True
    for session in created:
        assert (session.serial, session.alias, session.pkg, session.user_id) == (
            "S",
            "hunt1",
            PROBE,
            10,
        )
    _, _, _, kwargs = created[0].calls[-1]
    assert kwargs["mode"] == "surface"
    assert kwargs["op"] is None
    assert created[0].calls[-1][2] == TARGET


def test_campaign_deeplinks(sessions: list[_FakeSession]) -> None:
    assert mcp_server_module.catdroid_campaign("deeplinks")["ok"] is False

    payload = mcp_server_module.catdroid_campaign(
        "deeplinks",
        target_pkg=TARGET,
        launch_activities=True,
        limit=4,
        observe=True,
    )
    assert payload["ok"] is True
    assert sessions[0].calls[-1] == (
        "deeplink_probe",
        TARGET,
        {"launch": True, "limit": 4, "observe": True},
    )


def test_campaign_provider_audit(sessions: list[_FakeSession]) -> None:
    assert mcp_server_module.catdroid_campaign("provider_audit")["ok"] is False

    payload = mcp_server_module.catdroid_campaign(
        "provider_audit",
        authority_or_uri="content://com.target.provider",
        paths=["/users", "/files"],
        check_write=True,
        observe=True,
    )
    assert payload["ok"] is True
    assert sessions[0].calls[-1] == (
        "provider_audit",
        "content://com.target.provider",
        {"paths": ["/users", "/files"], "check_write": True, "observe": True},
    )


def test_campaign_batch_runs_sequentially_on_one_session(sessions: list[_FakeSession]) -> None:
    payload = mcp_server_module.catdroid_campaign(
        "batch",
        ops=[
            {"op": "env", "params": {"k": 1}},
            {"op": "ping"},
            {"op": "sink.events", "params": None},
        ],
    )
    assert payload["ok"] is True
    assert payload["outcome"] == "allowed"
    assert payload["count"] == 3
    assert payload["requested"] == 3
    assert payload["stopped_early"] is False
    assert [r["data"]["op"] for r in payload["results"]] == ["env.info", "ping", "sink.events"]
    assert len(sessions) == 1
    assert [call[1] for call in sessions[0].calls] == ["env.info", "ping", "sink.events"]
    assert sessions[0].calls[0][2] == {"k": 1}
    assert sessions[0].calls[1][2] == {}


def test_campaign_batch_rejects_bad_lengths(sessions: list[_FakeSession]) -> None:
    for value in ([], [{"op": "env"}] * 26, None):
        payload = mcp_server_module.catdroid_campaign("batch", ops=value)
        assert payload["ok"] is False
        assert payload["error"]["type"] == "ValueError"
        assert "1..25" in payload["error"]["message"]
    assert sessions == []


def test_campaign_batch_stop_on_error_true_stops_after_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FailingSession(_FakeSession):
        def _call(self, op: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
            if op == "deny-me":
                self.calls.append(("_call", op, params, kwargs))
                return {"ok": False, "outcome": "error", "data": {}}
            return super()._call(op, params, **kwargs)

    monkeypatch.setattr(mcp_server_module, "CatDroidSession", lambda **kw: _FailingSession(**kw))
    payload = mcp_server_module.catdroid_campaign(
        "batch",
        ops=[{"op": "deny-me"}, {"op": "env"}],
        stop_on_error=True,
    )
    assert payload["ok"] is False
    assert payload["error"]["code"] == "ERR_BATCH_FAILED"
    assert payload["count"] == 1
    assert payload["stopped_early"] is True
    assert payload["results"][0]["ok"] is False


def test_campaign_batch_stop_on_error_false_continues(sessions: list[_FakeSession]) -> None:
    payload = mcp_server_module.catdroid_campaign(
        "batch",
        ops=[{"op": "boom"}, {"op": "env"}],
        stop_on_error=False,
    )
    assert payload["ok"] is True
    assert payload["count"] == 2
    assert payload["stopped_early"] is False
    assert payload["results"][0]["ok"] is False
    assert payload["results"][1]["ok"] is True


def test_campaign_batch_rejects_malformed_items(sessions: list[_FakeSession]) -> None:
    payload = mcp_server_module.catdroid_campaign(
        "batch",
        ops=[{"op": ""}, {"params": {}}, {"op": "env", "params": "nope"}, "env"],
        stop_on_error=False,
    )
    assert payload["ok"] is False
    assert payload["failed_count"] == 4
    assert payload["count"] == 4
    assert all(result["ok"] is False for result in payload["results"])
    # Only the structurally valid call would have reached the session; here none did.
    assert sessions[0].calls == []


def test_campaign_report_writes_evidence_and_report(
    sessions: list[_FakeSession], tmp_path: Path
) -> None:
    assert mcp_server_module.catdroid_campaign("report", out_dir="")["ok"] is False

    out_dir = tmp_path / "evidence"
    payload = mcp_server_module.catdroid_campaign(
        "report",
        target_pkg=TARGET,
        pkg=PROBE,
        out_dir=str(out_dir),
        include_sweep=True,
        title="Custom Audit",
        observe=True,
    )
    assert payload["ok"] is True
    assert (out_dir / "evidence.json").is_file()
    report = (out_dir / "report.md").read_text(encoding="utf-8")
    assert "Custom Audit" in report
    assert TARGET in report

    evidence = json.loads((out_dir / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["target"] == TARGET
    assert evidence["probe"]["pkg"] == PROBE
    assert evidence["env"]["ok"] is True
    assert evidence["surface"]["data"]["package_name"] == TARGET
    assert evidence["sink"]["ok"] is True
    assert evidence["sweep"]["ok"] is True
    assert "generated_at" in evidence

    names = [call[0] for call in sessions[0].calls]
    assert names == ["env", "surface", "sink_events", "sweep", "export_report"]


def test_campaign_report_without_target_defaults_to_session_pkg(
    sessions: list[_FakeSession], tmp_path: Path
) -> None:
    payload = mcp_server_module.catdroid_campaign("report", out_dir=str(tmp_path), pkg=PROBE)
    assert payload["ok"] is True
    evidence = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["target"] == PROBE
    assert evidence["surface"]["data"]["package_name"] == PROBE
    assert "sweep" not in evidence


def test_campaign_unknown_action(sessions: list[_FakeSession]) -> None:
    payload = mcp_server_module.catdroid_campaign("exploit-the-planet")
    assert payload["ok"] is False
    assert payload["error"]["type"] == "ValueError"
    assert "unknown catdroid_campaign action" in payload["error"]["message"]
    assert sessions == []


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------


def _read(uri: str) -> Any:
    return asyncio.run(mcp_server.read_resource(uri))


def _content(uri: str) -> dict[str, Any]:
    contents = _read(uri)
    assert len(contents) == 1
    return json.loads(contents[0].content)


def test_resource_listing_includes_all_three() -> None:
    resources = asyncio.run(mcp_server.list_resources())
    uris = {str(resource.uri) for resource in resources}
    assert {"catdroid://devices", "catdroid://presets", "catdroid://probes"} <= uris


def test_resource_devices(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Device:
        def __init__(self, serial: str) -> None:
            self.serial = serial

        def to_dict(self) -> dict[str, Any]:
            return {"serial": self.serial, "model": "Fake"}

    monkeypatch.setattr(
        mcp_server_module, "list_devices", lambda: [_Device("EMU1"), _Device("EMU2")]
    )
    payload = _content("catdroid://devices")
    assert payload["ok"] is True
    assert [d["serial"] for d in payload["devices"]] == ["EMU1", "EMU2"]


def test_resource_devices_wraps_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom() -> Any:
        raise RuntimeError("adb missing")

    monkeypatch.setattr(mcp_server_module, "list_devices", _boom)
    payload = _content("catdroid://devices")
    assert payload["ok"] is False
    assert "adb missing" in json.dumps(payload)


def test_resource_presets() -> None:
    payload = _content("catdroid://presets")
    assert payload["ok"] is True
    assert "contacts" in payload["data"]["presets"]
    assert isinstance(payload["data"]["special_appops"], dict)


def test_resource_probes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    state_path = tmp_path / "catdroid" / "state.json"
    state_path.parent.mkdir(parents=True)
    state_path.write_text(
        json.dumps({"devices": {"EMU1": {"hunt1": {"package_name": PROBE}}}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))

    payload = _content("catdroid://probes")
    assert payload["ok"] is True
    assert payload["state_file"] == str(state_path)
    assert payload["devices"]["EMU1"]["hunt1"]["package_name"] == PROBE


def test_resource_probes_empty_state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    payload = _content("catdroid://probes")
    assert payload["ok"] is True
    assert payload["devices"] == {}


# ---------------------------------------------------------------------------
# Import silence
# ---------------------------------------------------------------------------


def test_campaign_module_import_is_stdout_silent() -> None:
    code = (
        "import catdroid.mcp.server as s; "
        "assert hasattr(s, 'catdroid_campaign'); "
        "assert s.resource_devices and s.resource_presets and s.resource_probes"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""
