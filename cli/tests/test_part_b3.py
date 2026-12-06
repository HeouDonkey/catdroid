"""Wave 2 / Task B3: binder clip_data / pending_intent / pfd shorthands and multi-user (--user) support."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid import state
from catdroid.adb import AdbClient, DeviceRecord
from catdroid.adb.client import parse_pm_list_users_output
from catdroid.cli import _common
from catdroid.cli import main as main_mod
from catdroid.protocol.typed import parse_parcel_arg
from catdroid.sdk import CatDroidSession

PKG = "dev.catdroid.agent"


# ---------------------------------------------------------------------------
# Typed parcel shorthands
# ---------------------------------------------------------------------------


def test_parse_parcel_arg_clip_data_pending_intent_pfd() -> None:
    clip_spec = {"label": "creds", "uris": ["content://x/1"], "texts": ["t"], "html_texts": ["<b>t</b>"]}
    assert parse_parcel_arg("parcelable:clip_data:" + json.dumps(clip_spec)) == {
        "t": "parcelable:clip_data",
        "v": clip_spec,
    }
    assert parse_parcel_arg("parcelable:clip_data:content://x/y") == {
        "t": "parcelable:clip_data",
        "v": "content://x/y",
    }

    assert parse_parcel_arg("parcelable:pending_intent:pi_001") == {
        "t": "parcelable:pending_intent",
        "v": "pi_001",
    }
    pi_spec = {"self": "broadcast", "immutable": False, "request_code": 7, "intent": {"action": "x"}}
    assert parse_parcel_arg("parcelable:pending_intent:" + json.dumps(pi_spec)) == {
        "t": "parcelable:pending_intent",
        "v": pi_spec,
    }

    pfd_spec = {"mode": "pipe_read", "text": "hello"}
    assert parse_parcel_arg("parcelable:pfd:" + json.dumps(pfd_spec)) == {
        "t": "parcelable:pfd",
        "v": pfd_spec,
    }
    assert parse_parcel_arg('parcelable:pfd:{"data_b64":"AAEC"}') == {
        "t": "parcelable:pfd",
        "v": {"data_b64": "AAEC"},
    }

    for bad in ("parcelable:pfd:not-json", "parcelable:pending_intent:", "parcelable:clip_data:"):
        with pytest.raises(ValueError):
            parse_parcel_arg(bad)


# ---------------------------------------------------------------------------
# pm list users parsing
# ---------------------------------------------------------------------------

PM_USERS = """Users:
\tUserInfo{0:Owner:4c13} running
\tUserInfo{10:Work profile:1030} running
\tUserInfo{11:Guest:0}
"""


def test_parse_pm_list_users_output() -> None:
    assert parse_pm_list_users_output(PM_USERS) == [
        {"id": 0, "name": "Owner", "flags": "4c13", "running": True},
        {"id": 10, "name": "Work profile", "flags": "1030", "running": True},
        {"id": 11, "name": "Guest", "flags": "0", "running": False},
    ]
    assert parse_pm_list_users_output("Error: Unknown command") == []


def test_list_users_runs_pm_list_users(monkeypatch: pytest.MonkeyPatch) -> None:
    client = AdbClient(serial="S", adb_path="/usr/bin/adb")
    seen: list[list[str]] = []

    def fake_run(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        seen.append(args)
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=PM_USERS, stderr="")

    monkeypatch.setattr(client.transport, "run", fake_run)
    users = client.list_users()
    assert seen == [["shell", "pm", "list", "users"]]
    assert [u["id"] for u in users] == [0, 10, 11]


# ---------------------------------------------------------------------------
# AdbClient --user threading
# ---------------------------------------------------------------------------


def _recording_client(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, **kwargs: Any
) -> tuple[AdbClient, list[list[str]]]:
    monkeypatch.setattr("catdroid.adb.inventory.state.state_file_path", lambda: tmp_path / "state.json")
    client = AdbClient(serial="S", adb_path="/usr/bin/adb", **kwargs)
    seen: list[list[str]] = []

    def fake_run(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        seen.append(args)
        out = "package:/data/app/x/base.apk\n" if args[:3] == ["shell", "pm", "path"] else "Success\n"
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=out, stderr="")

    monkeypatch.setattr(client.transport, "run", fake_run)
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 35)
    return client, seen


def test_adb_client_user_id_threads_into_commands(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client, seen = _recording_client(monkeypatch, tmp_path, user_id=10)
    pkg = PKG

    client.install_apk(b"apk", package_name=pkg, target_sdk=35, auto_confirm=False)
    client.uninstall(pkg)
    assert client.is_package_installed(pkg)
    client.detect_installed_probes()
    client.pull_package_manifest_axml(pkg)
    client.wakeup_provider(pkg)
    client.start_trampoline(pkg, "deadbeef")
    client.pm_grant(pkg, "android.permission.CAMERA")
    client.pm_revoke(pkg, "android.permission.CAMERA")
    client.appops_set(pkg, "CAMERA", "allow")
    client.appops_get(pkg)

    assert len(seen[0]) == 5 and seen[0][:4] == ["install", "--user", "10", "-r"]
    assert ["uninstall", "--user", "10", pkg] in seen
    assert ["shell", "pm", "path", "--user", "10", pkg] in seen
    assert ["shell", "pm", "list", "packages", "--user", "10", "catdroid"] in seen
    assert [
        "shell",
        "content",
        "call",
        "--user",
        "10",
        "--uri",
        f"content://{pkg}.catdroid.bootstrap",
        "--method",
        "wakeup",
    ] in seen
    assert [
        "shell",
        "am",
        "start",
        "--user",
        "10",
        "-W",
        "--activity-multiple-task",
        "-n",
        f"{pkg}/dev.catdroid.agent.TrampolineActivity",
        "--es",
        "catdroid_launch_id",
        "deadbeef",
    ] in seen
    assert ["shell", "pm", "grant", "--user", "10", pkg, "android.permission.CAMERA"] in seen
    assert ["shell", "pm", "revoke", "--user", "10", pkg, "android.permission.CAMERA"] in seen
    assert ["shell", "appops", "set", "--user", "10", pkg, "CAMERA", "allow"] in seen
    assert ["shell", "appops", "get", "--user", "10", pkg] in seen
    # pm path is used by is_package_installed and the manifest pull (state is empty)
    assert seen.count(["shell", "pm", "path", "--user", "10", pkg]) == 2


def test_adb_client_without_user_keeps_legacy_argv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client, seen = _recording_client(monkeypatch, tmp_path)
    pkg = PKG

    client.uninstall(pkg)
    client.is_package_installed(pkg)
    client.wakeup_provider(pkg)
    client.start_trampoline(pkg, "x")
    client.appops_get(pkg)
    client.install_apk(b"apk", target_sdk=35, auto_confirm=False)

    assert seen[:5] == [
        ["uninstall", pkg],
        ["shell", "pm", "path", pkg],
        ["shell", "content", "call", "--uri", f"content://{pkg}.catdroid.bootstrap", "--method", "wakeup"],
        [
            "shell",
            "am",
            "start",
            "-W",
            "--activity-multiple-task",
            "-n",
            f"{pkg}/dev.catdroid.agent.TrampolineActivity",
            "--es",
            "catdroid_launch_id",
            "x",
        ],
        ["shell", "appops", "get", pkg],
    ]
    assert seen[5][:2] == ["install", "-r"]


def test_detect_installed_probes_scopes_state_by_user(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    st = tmp_path / "state.json"
    state.record_spawn("S", "default", {"package_name": "dev.catdroid.owner"}, path=st)
    state.record_spawn("S", "default", {"package_name": "dev.catdroid.work"}, path=st, user_id=10)

    client, seen = _recording_client(monkeypatch, tmp_path, user_id=10)
    probes = client.detect_installed_probes()
    assert [p["package_name"] for p in probes] == ["dev.catdroid.work"]
    assert ["shell", "pm", "path", "--user", "10", "dev.catdroid.work"] in seen
    assert ["shell", "pm", "list", "packages", "--user", "10", "catdroid"] in seen


# ---------------------------------------------------------------------------
# state.py user scoping
# ---------------------------------------------------------------------------


def test_state_user_scope_isolation(tmp_path: Path) -> None:
    st = tmp_path / "state.json"
    state.record_spawn("S", "default", {"package_name": "dev.catdroid.owner"}, path=st)
    state.record_spawn("S", "default", {"package_name": "dev.catdroid.work"}, path=st, user_id=10)

    assert state.resolve_package("S", path=st) == "dev.catdroid.owner"
    assert state.resolve_package("S", path=st, user_id=10) == "dev.catdroid.work"
    assert state.resolve_package("S", path=st, user_id=11) == "dev.catdroid.agent"

    owner = state.list_probes("S", path=st)
    work = state.list_probes("S", path=st, user_id=10)
    assert [(p["alias"], p["package_name"]) for p in owner] == [("default", "dev.catdroid.owner")]
    assert [(p["alias"], p["package_name"], p["user_id"]) for p in work] == [
        ("default", "dev.catdroid.work", 10)
    ]

    assert state.get_probe_record("S", alias="default", path=st)["package_name"] == "dev.catdroid.owner"
    assert state.get_probe_record("S", alias="default", path=st, user_id=10)["package_name"] == "dev.catdroid.work"
    assert state.get_probe_record("S", pkg="dev.catdroid.work", path=st) is None
    assert state.get_probe_record("S", pkg="dev.catdroid.owner", path=st, user_id=10) is None
    assert state.get_probe_record("S", pkg="dev.catdroid.work", path=st, user_id=10) is not None

    removed = state.remove_probe("S", alias="default", path=st)
    assert removed["package_name"] == "dev.catdroid.owner"
    assert [p["package_name"] for p in state.list_probes("S", path=st)] == []
    assert [p["package_name"] for p in state.list_probes("S", path=st, user_id=10)] == ["dev.catdroid.work"]

    assert state.remove_probe("S", pkg="dev.catdroid.work", path=st) is None
    assert state.remove_probe("S", pkg="dev.catdroid.work", path=st, user_id=10)["user_id"] == 10


def test_record_spawn_replaces_stale_alias_only_within_user(tmp_path: Path) -> None:
    st = tmp_path / "state.json"
    state.record_spawn("S", "old", {"package_name": "dev.catdroid.p"}, path=st, user_id=10)
    state.record_spawn("S", "new", {"package_name": "dev.catdroid.p"}, path=st, user_id=10)
    assert [p["alias"] for p in state.list_probes("S", path=st, user_id=10)] == ["new"]

    state.record_spawn("S", "owner", {"package_name": "dev.catdroid.p"}, path=st)
    assert [p["alias"] for p in state.list_probes("S", path=st, user_id=10)] == ["new"]
    assert [p["alias"] for p in state.list_probes("S", path=st)] == ["owner"]


# ---------------------------------------------------------------------------
# Session / CLI plumbing
# ---------------------------------------------------------------------------


def test_session_threads_user_id_into_adb_and_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("catdroid.sdk.session.state.state_file_path", lambda: tmp_path / "state.json")
    state.record_spawn("S", "default", {"package_name": "dev.catdroid.owner"}, path=tmp_path / "state.json")
    state.record_spawn("S", "default", {"package_name": "dev.catdroid.work"}, path=tmp_path / "state.json", user_id=10)

    owner = CatDroidSession(serial="S", timeout_s=1.0)
    work = CatDroidSession(serial="S", user_id=10, timeout_s=1.0)

    assert owner.user_id is None and owner.adb.user_id is None and owner.pkg == "dev.catdroid.owner"
    assert work.user_id == 10 and work.adb.user_id == 10 and work.pkg == "dev.catdroid.work"


class _LegacySession:
    """Session double predating ``user_id``; it must never receive the kwarg when --user is absent."""

    last: _LegacySession | None = None

    def __init__(self, *, serial: str | None, pkg: str | None, alias: str | None, timeout_s: float) -> None:
        self.init: dict[str, Any] = {"serial": serial, "pkg": pkg, "alias": alias, "timeout_s": timeout_s}
        _LegacySession.last = self

    def despawn(self, **kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "outcome": "allowed", "data": {"despawn": kwargs}}


class _UserSession(_LegacySession):
    def __init__(self, *, user_id: int | None = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.init["user_id"] = user_id


def test_session_from_omits_user_id_for_legacy_sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _LegacySession)
    _LegacySession.last = None
    _common._session_from({"serial": "S", "pkg": "p", "alias": None, "timeout": 10.0, "user": None})
    assert _LegacySession.last is not None
    assert _LegacySession.last.init == {"serial": "S", "pkg": "p", "alias": None, "timeout_s": 10.0}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _UserSession)
    _common._session_from({"serial": "S", "pkg": "p", "alias": None, "timeout": 10.0, "user": 10})
    assert _LegacySession.last is not None
    assert _LegacySession.last.init["user_id"] == 10


def test_cli_despawn_passes_user_only_when_given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _LegacySession)
    runner = CliRunner()

    _LegacySession.last = None
    res = runner.invoke(main_mod.app, ["despawn", "--json"])
    assert res.exit_code == 0, res.output
    assert _LegacySession.last is not None
    assert "user_id" not in _LegacySession.last.init

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _UserSession)
    res = runner.invoke(main_mod.app, ["despawn", "--user", "10", "--json"])
    assert res.exit_code == 0, res.output
    assert _LegacySession.last is not None
    assert _LegacySession.last.init["user_id"] == 10

    res = runner.invoke(main_mod.app, ["--user", "10", "despawn", "--json"])
    assert res.exit_code == 0, res.output
    assert _LegacySession.last is not None
    assert _LegacySession.last.init["user_id"] == 10


def test_cli_spawn_passes_user_to_session(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class _SpawnSession:
        def __init__(self, **kwargs: Any) -> None:
            captured["init"] = kwargs

        def spawn(self, spec: Any, **kwargs: Any) -> dict[str, Any]:
            captured["spawn"] = kwargs
            return {"ok": True, "outcome": "allowed", "data": {"spawned": spec.package_name}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _SpawnSession)
    res = CliRunner().invoke(main_mod.app, ["spawn", "--user", "10", "--json"])
    assert res.exit_code == 0, res.output
    assert captured["init"]["user_id"] == 10
    assert captured["init"]["serial"] is None


def test_cli_devices_users_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []
    users = [{"id": 0, "name": "Owner", "flags": "4c13", "running": True}]

    def fake_list_devices(**kwargs: Any) -> list[DeviceRecord]:
        calls.append(kwargs)
        return [DeviceRecord(serial="S", state="device", users=users if kwargs.get("include_users") else None)]

    monkeypatch.setattr(main_mod, "list_devices", fake_list_devices)
    runner = CliRunner()

    res = runner.invoke(main_mod.app, ["devices", "--users", "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert calls == [{"include_users": True}]
    assert payload["data"]["devices"][0]["users"] == users

    res = runner.invoke(main_mod.app, ["devices", "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert calls[-1] == {"include_users": False}
    assert "users" not in payload["data"]["devices"][0]
