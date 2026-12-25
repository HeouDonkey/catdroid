"""Unit tests for filter DSL parsing, state store, protocol client wakeup/retry, and error envelopes."""

from __future__ import annotations

import json
import socket
import threading
from pathlib import Path
from typing import Any

import pytest

from catdroid import state
from catdroid.adb import AdbClient, AdbError, parse_adb_devices_output
from catdroid.protocol import AgentClient, format_tool_error
from catdroid.spawn import parse_custom_permission_spec, parse_intent_filter_spec, parse_meta_data_spec


def test_filter_and_manifest_dsl_parsers() -> None:
    flt = parse_intent_filter_spec(
        "action=com.a.ACT1,action=com.a.ACT2,scheme=catdroid,host=open,pathPrefix=/x,priority=50,autoVerify=true",
        default_category=True,
    )
    assert flt.actions == ["com.a.ACT1", "com.a.ACT2"]
    assert flt.categories == ["android.intent.category.DEFAULT"]
    assert flt.priority == 50
    assert flt.auto_verify is True
    assert flt.data[0].scheme == "catdroid"
    assert flt.data[0].host == "open"
    assert flt.data[0].path_prefix == "/x"

    cperm = parse_custom_permission_spec("com.foo.PERM:signature|privileged")
    assert cperm.name == "com.foo.PERM"
    assert cperm.protection_level == "signature|privileged"

    md = parse_meta_data_spec("foo.bar=hello=world")
    assert md.name == "foo.bar"
    assert md.value == "hello=world"


def test_parse_adb_devices_output() -> None:
    sample = (
        "List of devices attached\n"
        "FAKEPIXEL00001         device usb:1-2 product:cheetah model:Pixel_7_Pro device:cheetah transport_id:5\n"
        "FAKEOPLUS00002       unauthorized usb:1-8\n"
    )
    parsed = parse_adb_devices_output(sample)
    assert len(parsed) == 2
    assert parsed[0]["serial"] == "FAKEPIXEL00001"
    assert parsed[0]["state"] == "device"
    assert parsed[0]["model"] == "Pixel_7_Pro"
    assert parsed[1]["state"] == "unauthorized"


def test_state_store_roundtrip(tmp_path: Path) -> None:
    st_path = tmp_path / "state.json"
    state.record_spawn(
        "SER1",
        "legacy",
        {
            "package_name": "dev.catdroid.legacy",
            "target_sdk": 27,
            "min_sdk": 26,
            "permissions": ["android.permission.INTERNET"],
            "manifest_spec": {
                "package_name": "dev.catdroid.legacy",
                "target_sdk": 27,
                "min_sdk": 26,
                "permissions": ["INTERNET"],
            },
        },
        path=st_path,
    )
    assert state.resolve_package("SER1", alias="legacy", path=st_path) == "dev.catdroid.legacy"
    # Single registered probe without "default" auto-selects that probe.
    assert state.resolve_package("SER1", path=st_path) == "dev.catdroid.legacy"
    rec = state.get_probe_record("SER1", alias="legacy", path=st_path)
    assert rec is not None
    assert rec["manifest_spec"]["permissions"] == ["INTERNET"]
    assert state.get_probe_record("SER1", pkg="dev.catdroid.legacy", path=st_path) is not None
    with pytest.raises(KeyError):
        state.resolve_package("SER1", alias="missing", path=st_path)

    probes = state.list_probes("SER1", path=st_path)
    assert len(probes) == 1
    assert probes[0]["alias"] == "legacy"

    removed = state.remove_probe("SER1", alias="legacy", path=st_path)
    assert removed is not None
    assert state.list_probes("SER1", path=st_path) == []
    # Zero registered probes falls back to default package name.
    assert state.resolve_package("SER1", path=st_path) == "dev.catdroid.agent"


def test_agent_client_wakeup_and_retry() -> None:
    received: list[dict[str, Any]] = []
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    awake = {"ready": False}

    def serve() -> None:
        for _ in range(2):
            conn, _ = srv.accept()
            with conn:
                if not awake["ready"]:
                    # Simulate closed forward / frozen app before wakeup
                    continue
                line = b""
                while not line.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    line += chunk
                req = json.loads(line.decode("utf-8"))
                received.append(req)
                resp = {
                    "id": req["id"],
                    "type": "result",
                    "ok": True,
                    "outcome": "allowed",
                    "epoch": "deadbeef",
                    "pid": 1234,
                    "duration_ms": 2,
                    "data": {"pong": True},
                    "error": None,
                }
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))

    t = threading.Thread(target=serve, daemon=True)
    t.start()

    class FakeAdb:
        woke = False

        def ensure_forward(self, socket_name: str) -> int:
            return port

        def wakeup_provider(self, pkg: str) -> dict[str, Any]:
            self.woke = True
            awake["ready"] = True
            return {"uri": f"content://{pkg}.catdroid.bootstrap"}

    fake_adb = FakeAdb()
    client = AgentClient(fake_adb, "dev.catdroid.agent")  # type: ignore[arg-type]
    res = client.request("ping", {"x": 1}, timeout_s=2.0)

    srv.close()
    assert fake_adb.woke is True
    assert res["ok"] is True
    assert res["outcome"] == "allowed"
    assert res["data"] == {"pong": True}
    assert received[0]["op"] == "ping"


def test_format_tool_error() -> None:
    err = format_tool_error(AdbError("ERR_NO_DEVICE", "No device"))
    assert err["ok"] is False
    assert err["outcome"] == "error"
    assert err["error"]["code"] == "ERR_NO_DEVICE"


def test_install_apk_detects_interactive_installer_ui(monkeypatch: pytest.MonkeyPatch) -> None:
    client = AdbClient(serial="FAKE123", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)
    monkeypatch.setattr(
        client.transport,
        "top_activity",
        lambda: "com.oplus.appdetail/.modelv2.parsing.PackageParsingV2Activity",
    )

    def fake_run(args: list[str], *, timeout: float = 20.0) -> Any:
        raise AdbError("ERR_ADB_TIMEOUT", f"timed out: {args}")

    monkeypatch.setattr(client.transport, "run", fake_run)

    with pytest.raises(AdbError) as exc_info:
        client.install_apk(b"fake-apk", target_sdk=35, auto_confirm=False)
    assert exc_info.value.code == "ERR_INSTALL_BLOCKED_BY_UI"
    assert exc_info.value.details["blocking_activity"] == (
        "com.oplus.appdetail/.modelv2.parsing.PackageParsingV2Activity"
    )


def test_agent_client_cleans_forward_on_wakeup_failure() -> None:
    removed: list[str] = []

    class BrokenAdb:
        def ensure_forward(self, socket_name: str) -> int:
            # Unused port that immediately refuses connection
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
            return port

        def wakeup_provider(self, pkg: str) -> dict[str, Any]:
            raise AdbError("ERR_WAKEUP_FAILED", f"missing {pkg}")

        def remove_forward_for_socket(self, socket_name: str) -> int:
            removed.append(socket_name)
            return 1

    client = AgentClient(BrokenAdb(), "dev.catdroid.missing")  # type: ignore[arg-type]
    with pytest.raises(AdbError) as exc_info:
        client.request("ping", {}, timeout_s=1.0)
    assert exc_info.value.code == "ERR_WAKEUP_FAILED"
    assert removed == ["catdroid_dev.catdroid.missing"]

