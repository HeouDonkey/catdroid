"""M4 tests: SDK exports, token budget, MCP stdio server, and release-polish plumbing."""

from __future__ import annotations

import asyncio
import json
import select
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import catdroid
from catdroid.adb import AdbClient, AdbError
from catdroid.dex import DexCompileError, DexResult
from catdroid.mcp import server as mcp_server_module
from catdroid.mcp.budget import truncate_for_llm
from catdroid.mcp.server import mcp_server
from catdroid.mcp.tools_core import _compact_spawn_response
from catdroid.protocol import ProtocolError
from catdroid.protocol.client import format_tool_error

EXPECTED_TOOLS = {
    "catdroid_devices",
    "catdroid_device",
    "catdroid_spawn",
    "catdroid_perm",
    "catdroid_recon",
    "catdroid_ui",
    "catdroid_activity",
    "catdroid_broadcast",
    "catdroid_provider",
    "catdroid_service",
    "catdroid_binder",
    "catdroid_socket",
    "catdroid_sink_bait",
    "catdroid_dex_run",
    "catdroid_campaign",
    "catdroid_demo",
}


# ---------------------------------------------------------------------------
# Package exports
# ---------------------------------------------------------------------------


def test_top_level_exports() -> None:
    assert catdroid.__version__ == "0.1.0"
    for name in (
        "CatDroidSession",
        "ManifestSpec",
        "AdbError",
        "ProtocolError",
        "DexCompileError",
        "__version__",
    ):
        assert hasattr(catdroid, name), name
        assert name in catdroid.__all__
        assert getattr(catdroid, name) is not None


def test_stdlib_server_module_imports_clean() -> None:
    # Importing the server must not print anything to stdout.
    code = "import catdroid.mcp.server as s; assert len(s.__doc__ or '') > 0"
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""


# ---------------------------------------------------------------------------
# Budget
# ---------------------------------------------------------------------------


def test_truncate_small_payload_untouched() -> None:
    payload = {"ok": True, "data": {"a": 1}, "rows": ["x", "y"]}
    assert truncate_for_llm(payload) == payload
    assert "_truncated" not in truncate_for_llm(payload)


def test_truncate_bounds_large_strings_and_lists() -> None:
    payload = {
        "ok": True,
        "data_b64": "A" * 500_000,
        "rows": [{"n": i, "blob": "B" * 5_000} for i in range(5_000)],
    }
    out = truncate_for_llm(payload, max_chars=24_000)
    encoded = json.dumps(out)
    assert len(encoded) <= 24_000
    assert out["_truncated"] is True
    assert out["_original_chars"] > 24_000
    assert "A" * 500_000 not in encoded
    # Still valid JSON with the original top-level keys present.
    assert "data_b64" in out and "rows" in out


def test_truncate_marks_non_dict_payloads() -> None:
    out = truncate_for_llm(["C" * 100_000], max_chars=2_000)
    assert isinstance(out, list)
    assert out[-1]["_truncated"] is True
    assert len(json.dumps(out)) <= 2_000


def test_truncate_rejects_bad_budget() -> None:
    with pytest.raises(ValueError):
        truncate_for_llm({"a": 1}, max_chars=0)


# ---------------------------------------------------------------------------
# MCP registration / schemas
# ---------------------------------------------------------------------------


def _schema(tool: Any) -> dict[str, Any]:
    return getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None) or {}


@pytest.fixture(scope="module")
def registered_tools() -> dict[str, Any]:
    tools = asyncio.run(mcp_server.list_tools())
    return {tool.name: tool for tool in tools}


def test_registers_exactly_sixteen_tools(registered_tools: dict[str, Any]) -> None:
    assert set(registered_tools) == EXPECTED_TOOLS
    assert len(registered_tools) == 16


def test_tool_descriptions_and_schemas_are_clean(registered_tools: dict[str, Any]) -> None:
    for name, tool in registered_tools.items():
        assert (tool.description or "").strip(), name
        schema = _schema(tool)
        assert schema.get("type") == "object", name
        props = schema.get("properties", {})
        assert isinstance(props, dict) and props, name
        for prop, spec in props.items():
            # Optional params use anyOf[..., {type: null}] under pydantic; both spellings are fine.
            typed = spec.get("type") in {
                "string",
                "integer",
                "number",
                "boolean",
                "array",
                "object",
                "null",
            }
            assert typed or "anyOf" in spec or "oneOf" in spec or "$ref" in spec, (
                f"{name}.{prop}: {spec}"
            )

    def props_of(name: str) -> dict[str, Any]:
        return _schema(registered_tools[name])["properties"]

    assert "include_doctor" in props_of("catdroid_devices")
    assert {"action", "apk_path", "pkg", "unlock_pin_file"} <= set(props_of("catdroid_device"))
    assert {"action", "alias", "target_sdk", "install_timeout"} <= set(props_of("catdroid_spawn"))
    assert {"action", "text", "direction", "key", "output_path"} <= set(props_of("catdroid_ui"))
    assert {"mode", "target_pkg", "paths", "with_agent"} <= set(props_of("catdroid_recon"))
    assert {"operation", "uri", "values", "projection", "max_bytes"} <= set(
        props_of("catdroid_provider")
    )
    assert {"operation", "service", "code", "reply_spec"} <= set(props_of("catdroid_binder"))
    assert {"address", "namespace", "send_b64"} <= set(props_of("catdroid_socket"))
    assert {"operation", "rows", "payload_b64", "target"} <= set(props_of("catdroid_sink_bait"))
    assert {"code", "file", "dex_file", "class_name", "args"} <= set(
        props_of("catdroid_dex_run")
    )
    assert {"action", "target_pkg", "ops", "out_dir"} <= set(props_of("catdroid_campaign"))
    assert {"action", "scenario", "strict", "unlock_pin_file"} <= set(props_of("catdroid_demo"))
    required = set(_schema(registered_tools["catdroid_recon"]).get("required", []))
    assert "mode" in required


# ---------------------------------------------------------------------------
# MCP tool behavior with a fake session (no device)
# ---------------------------------------------------------------------------


class _FakeSession:
    def __init__(self, record: dict[str, Any] | None = None, **_: Any) -> None:
        self.calls = record if record is not None else {}
        self.init_kwargs = _

    def _record(self, name: str, kwargs: dict[str, Any]) -> dict[str, Any]:
        self.calls.setdefault("calls", []).append((name, kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"method": name}}

    # recon
    def env(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("env", kwargs)

    def vis_packages(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("vis_packages", kwargs)

    def vis_package(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return self._record("vis_package", {"args": args, **kwargs})

    def vis_resolve(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("vis_resolve", kwargs)

    def fs_check(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return self._record("fs_check", {"args": args, **kwargs})

    def surface(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return self._record("surface", {"args": args, **kwargs})

    # binder
    def binder_list(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("binder_list", kwargs)

    def binder_ping(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("binder_ping", kwargs)

    def binder_transact(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("binder_transact", kwargs)

    # dex
    def dex_run_java(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("dex_run_java", kwargs)

    # misc tool surfaces used by smoke tests
    def socket_probe(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return self._record("socket_probe", {"args": args, **kwargs})

    def despawn(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("despawn", kwargs)


def test_mcp_devices_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Dev:
        def to_dict(self) -> dict[str, Any]:
            return {"serial": "EMU1", "model": "Fake", "sdk": 35}

    monkeypatch.setattr(mcp_server_module, "list_devices", lambda: [_Dev()])
    payload = mcp_server_module.catdroid_devices()
    assert payload["ok"] is True
    assert payload["count"] == 1
    assert payload["devices"][0]["serial"] == "EMU1"


def test_mcp_devices_doctor(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Toolchain:
        adb = "/opt/adb"

        def to_dict(self) -> dict[str, Any]:
            return {"adb": "/opt/adb", "javac": "/usr/bin/javac"}

    monkeypatch.setattr(mcp_server_module, "list_devices", lambda: [])
    monkeypatch.setattr(mcp_server_module, "inspect_toolchain", lambda: _Toolchain())
    monkeypatch.setattr(mcp_server_module, "load_agent_dex", lambda: b"dex\n035\x00")
    payload = mcp_server_module.catdroid_devices(include_doctor=True)
    assert payload["toolchain"]["adb"] == "/opt/adb"
    assert payload["agent_dex_bytes"] == 8
    assert payload["ok"] is True


def test_mcp_recon_routes_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeSession()
    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: fake)

    mcp_server_module.catdroid_recon("env", serial="S", alias="a")
    mcp_server_module.catdroid_recon("vis_packages", filter_str="cat", limit=5)
    mcp_server_module.catdroid_recon("vis_package", target_pkg="com.x")
    mcp_server_module.catdroid_recon("fs", paths=["/data/local/tmp/x"], read_bytes=16)
    mcp_server_module.catdroid_recon("surface", target_pkg="com.x", with_agent=False)

    names = [name for name, _ in fake.calls["calls"]]
    assert names == ["env", "vis_packages", "vis_package", "fs_check", "surface"]
    fs_kwargs = fake.calls["calls"][3][1]
    assert fs_kwargs["args"] == (["/data/local/tmp/x"],)
    assert fs_kwargs["read_bytes"] == 16


def test_mcp_binder_typed_args(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeSession()
    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: fake)

    payload = mcp_server_module.catdroid_binder(
        "transact",
        service="activity",
        code="PING",
        args=["i32:1", {"t": "str", "v": "hi"}, "token:android.app.IActivityManager"],
        reply_spec=["s", "i32"],
    )
    assert payload["ok"] is True
    name, kwargs = fake.calls["calls"][-1]
    assert name == "binder_transact"
    assert kwargs["args"] == [
        {"t": "i32", "v": 1},
        {"t": "str", "v": "hi"},
        {"t": "token", "v": "android.app.IActivityManager"},
    ]
    assert kwargs["reply_spec"] == ["s", "i32"]


def test_mcp_dex_run_forwards_everything(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeSession()
    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: fake)
    payload = mcp_server_module.catdroid_dex_run(
        code="class X { static void run() {} }",
        class_name="X",
        method_name="run",
        args={"a": 1},
        use_cache=False,
        exempt_hidden_api=True,
    )
    assert payload["ok"] is True
    name, kwargs = fake.calls["calls"][-1]
    assert name == "dex_run_java"
    assert kwargs["class_name"] == "X"
    assert kwargs["args"] == {"a": 1}
    assert kwargs["use_cache"] is False
    assert kwargs["exempt_hidden_api"] is True


def test_mcp_spawn_despawn(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: dict[str, Any] = {}

    class _FakeSpawnSession:
        def __init__(self, **kwargs: Any) -> None:
            recorded["init"] = kwargs

        def spawn(self, spec: Any, **kwargs: Any) -> dict[str, Any]:
            recorded["spec"] = spec
            recorded["spawn"] = kwargs
            return {"ok": True, "outcome": "allowed", "data": {"pkg": spec.package_name}}

        def install_apk(self, apk_path: str, **kwargs: Any) -> dict[str, Any]:
            recorded["install_apk"] = {"apk_path": apk_path, **kwargs}
            return {"ok": True, "outcome": "allowed", "data": {}}

        def despawn(self, **kwargs: Any) -> dict[str, Any]:
            recorded["despawn"] = kwargs
            return {"ok": True, "outcome": "allowed", "data": {}}

    monkeypatch.setattr(mcp_server_module, "CatDroidSession", _FakeSpawnSession)
    payload = mcp_server_module.catdroid_spawn(
        "spawn",
        pkg="dev.catdroid.x",
        alias="x",
        target_sdk=35,
        perm_presets=["network"],
        permissions=["CAMERA"],
        grant_permissions=True,
        receiver_filters=["action=com.x.action.TEST"],
        install_timeout=41.0,
    )
    assert payload["ok"] is True
    assert recorded["spec"].package_name == "dev.catdroid.x"
    assert "android.permission.INTERNET" in recorded["spec"].permissions
    assert "android.permission.CAMERA" in recorded["spec"].permissions
    assert recorded["spec"].receiver_filters[0].actions == ["com.x.action.TEST"]
    assert recorded["spawn"]["grant_permissions"] is True
    assert recorded["spawn"]["install_timeout"] == 41.0

    mcp_server_module.catdroid_device(
        "install_apk",
        apk_path="/tmp/app.apk",
        grant_permissions=True,
        reinstall_on_conflict=True,
    )
    assert recorded["install_apk"]["apk_path"] == "/tmp/app.apk"
    assert recorded["install_apk"]["grant_permissions"] is True
    assert recorded["install_apk"]["reinstall_on_conflict"] is True

    mcp_server_module.catdroid_spawn("despawn", pkg="dev.catdroid.y", alias="y")
    assert recorded["despawn"]["pkg"] == "dev.catdroid.y"
    assert recorded["despawn"]["alias"] == "y"


def test_mcp_perm_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    presets_payload = mcp_server_module.catdroid_perm("presets")
    assert presets_payload["ok"] is True
    assert "contacts" in presets_payload["data"]["presets"]

    fake = _FakeSession()
    monkeypatch.setattr(fake, "perm_status", lambda **kw: fake._record("perm_status", kw), raising=False)
    monkeypatch.setattr(fake, "perm_grant", lambda *a, **kw: fake._record("perm_grant", {"perms": a, **kw}), raising=False)
    monkeypatch.setattr(fake, "perm_revoke", lambda *a, **kw: fake._record("perm_revoke", {"perms": a, **kw}), raising=False)
    monkeypatch.setattr(fake, "perm_set", lambda *a, **kw: fake._record("perm_set", {"perms": a, **kw}), raising=False)
    monkeypatch.setattr(fake, "perm_request", lambda *a, **kw: fake._record("perm_request", {"perms": a, **kw}), raising=False)
    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: fake)

    assert mcp_server_module.catdroid_perm("status")["ok"] is True
    assert mcp_server_module.catdroid_perm("grant", permissions=["CAMERA"], presets=["network"])["ok"] is True
    assert mcp_server_module.catdroid_perm("revoke", revoke_all=True)["ok"] is True
    assert mcp_server_module.catdroid_perm("set", presets=["zero"], grant=True)["ok"] is True
    assert mcp_server_module.catdroid_perm("request", permissions=["READ_CONTACTS"])["ok"] is True
    assert [name for name, _ in fake.calls["calls"]] == [
        "perm_status",
        "perm_grant",
        "perm_revoke",
        "perm_set",
        "perm_request",
    ]


def test_mcp_sink_bait_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeSession()
    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: fake)
    monkeypatch.setattr(
        fake,
        "bait_set_provider",
        lambda **kwargs: fake._record("bait_set_provider", kwargs),
        raising=False,
    )
    payload = mcp_server_module.catdroid_sink_bait(
        "bait_provider",
        columns=["_id", "name"],
        rows=[["1", "alice"]],
        text="hello",
    )
    assert payload["ok"] is True
    name, kwargs = fake.calls["calls"][-1]
    assert name == "bait_set_provider"
    assert kwargs["rows"] == [{"_id": "1", "name": "alice"}]

    with pytest.raises(ValueError):
        # MCP layer surfaces this as error JSON, but the inner helper stays strict.
        mcp_server_module._bait_rows([["1"]], ["_id", "name"])


# ---------------------------------------------------------------------------
# MCP error wrapping
# ---------------------------------------------------------------------------


def test_mcp_wraps_adb_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_: Any, **__: Any) -> Any:
        raise AdbError("ERR_NO_DEVICES", "no devices attached", {"mode": "env"})

    monkeypatch.setattr(mcp_server_module, "_session", _boom)
    payload = mcp_server_module.catdroid_recon("env")
    assert payload["ok"] is False
    assert payload["outcome"] == "error"
    assert payload["error"]["code"] == "ERR_NO_DEVICES"
    assert payload["error"]["details"]["mode"] == "env"


def test_mcp_wraps_protocol_dex_and_value_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _FakeSession())
    payload = mcp_server_module.catdroid_recon("not-a-mode")
    assert payload["ok"] is False
    assert payload["error"]["type"] == "ValueError"

    payload = mcp_server_module.catdroid_recon("vis_package")
    assert payload["ok"] is False
    assert payload["error"]["type"] == "ValueError"

    def _protocol_boom(*_: Any, **__: Any) -> Any:
        raise ProtocolError("ERR_BAD_RESPONSE", "garbled reply", {"op": "env"})

    monkeypatch.setattr(mcp_server_module, "_session", _protocol_boom)
    payload = mcp_server_module.catdroid_recon("env")
    assert payload["ok"] is False
    assert payload["error"]["code"] == "ERR_BAD_RESPONSE"

    def _dex_boom(*_: Any, **__: Any) -> Any:
        raise DexCompileError("javac failed", stage="javac", diagnostics="bad source")

    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _FakeSession())
    monkeypatch.setattr(_FakeSession, "dex_run_java", lambda self, **k: _dex_boom())
    payload = mcp_server_module.catdroid_dex_run(code="class X {}", class_name="X")
    assert payload["ok"] is False
    assert payload["error"]["type"] == "DexCompileError"


def test_mcp_wraps_unexpected_exceptions(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_: Any, **__: Any) -> Any:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(mcp_server_module, "_session", _boom)
    payload = mcp_server_module.catdroid_recon("env")
    assert payload["ok"] is False
    assert payload["outcome"] == "error"
    assert "unexpected" in json.dumps(payload)


def test_mcp_truncates_huge_tool_results(monkeypatch: pytest.MonkeyPatch) -> None:
    class _HugeSession(_FakeSession):
        def env(self, **kwargs: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {"blob": "Z" * 400_000, "rows": ["r" * 1000 for _ in range(400)]},
            }

    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _HugeSession())
    payload = mcp_server_module.catdroid_recon("env")
    assert payload["_truncated"] is True
    assert len(json.dumps(payload)) <= 24_000


def test_format_tool_error_shape() -> None:
    payload = format_tool_error(AdbError("ERR_X", "boom", {"k": "v"}))
    assert payload["id"] is None
    assert payload["type"] == "result"
    assert payload["ok"] is False
    assert payload["outcome"] == "error"
    assert payload["error"]["code"] == "ERR_X"


# ---------------------------------------------------------------------------
# Real stdio JSON-RPC round trip
# ---------------------------------------------------------------------------


def _launch_command() -> list[str]:
    uv = shutil.which("uv")
    if uv:
        return [uv, "run", "catdroid", "mcp"]
    return [sys.executable, "-m", "catdroid.cli.main", "mcp"]


def test_stdio_server_round_trip() -> None:
    frames = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "catdroid_devices", "arguments": {}},
        },
    ]
    proc = subprocess.Popen(
        _launch_command(),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(Path(__file__).resolve().parents[1]),
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    try:
        proc.stdin.write("".join(json.dumps(frame) + "\n" for frame in frames))
        proc.stdin.flush()

        responses: list[dict[str, Any]] = []
        for _ in range(len(frames) - 1):  # notifications get no response
            ready, _, _ = select.select([proc.stdout], [], [], 120)
            assert ready, f"timed out waiting for JSON-RPC response; stderr:\n{proc.stderr.read()}"
            line = proc.stdout.readline()
            assert line.strip(), "server closed stdout early"
            responses.append(json.loads(line))
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=120)
        except subprocess.TimeoutExpired:  # pragma: no cover - defensive
            proc.kill()
            proc.wait(timeout=30)
        stderr = proc.stderr.read()

    assert proc.returncode == 0, stderr[-2000:]
    assert [r.get("id") for r in responses] == [1, 2, 3]
    assert responses[0]["result"]["serverInfo"]["name"] == "catdroid"
    assert responses[0]["result"]["protocolVersion"]

    tools = responses[1]["result"]["tools"]
    assert {tool["name"] for tool in tools} == EXPECTED_TOOLS
    assert all(tool.get("description") for tool in tools)

    call = responses[2]["result"]
    assert call.get("isError") is not True
    assert "structuredContent" not in call
    text = call["content"][0]["text"]
    payload = json.loads(text)
    assert payload["ok"] is True
    assert "devices" in payload


# ---------------------------------------------------------------------------
# install_timeout plumbing
# ---------------------------------------------------------------------------


def test_install_apk_uses_install_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.adb import AdbTransport, DeviceInventory

    client = AdbClient(serial="SERIAL", adb_path="adb")
    seen: list[float] = []

    def _run(self: AdbTransport, args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        seen.append(timeout)
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="Success\n", stderr="")

    monkeypatch.setattr(DeviceInventory, "sdk_int", lambda self: 35)
    monkeypatch.setattr(AdbTransport, "run", _run)
    result = client.install_apk(b"apk-bytes", target_sdk=35, install_timeout=42.5, auto_confirm=False)
    assert seen == [42.5]
    assert result["install_timeout"] == 42.5


def test_cli_spawn_install_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    import catdroid.cli.main as main

    captured: dict[str, Any] = {}

    class _FakeSpawnSession:
        def __init__(self, **kwargs: Any) -> None:
            captured["init"] = kwargs

        def spawn(self, spec: Any, **kwargs: Any) -> dict[str, Any]:
            captured["spawn"] = kwargs
            return {"ok": True, "outcome": "allowed", "data": {"pkg": spec.package_name}}

    monkeypatch.setattr(main, "CatDroidSession", _FakeSpawnSession)
    result = CliRunner().invoke(
        main.app,
        ["spawn", "--pkg", "dev.catdroid.t", "--alias", "t", "--install-timeout", "40", "--json"],
    )
    assert result.exit_code == 0, result.output
    assert captured["spawn"]["install_timeout"] == 40.0


def test_cli_spawn_default_install_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    import catdroid.cli.main as main

    captured: dict[str, Any] = {}

    class _FakeSpawnSession:
        def __init__(self, **kwargs: Any) -> None:
            captured["init"] = kwargs

        def spawn(self, spec: Any, **kwargs: Any) -> dict[str, Any]:
            captured["spawn"] = kwargs
            return {"ok": True, "outcome": "allowed", "data": {}}

    monkeypatch.setattr(main, "CatDroidSession", _FakeSpawnSession)
    result = CliRunner().invoke(main.app, ["spawn", "--json"])
    assert result.exit_code == 0, result.output
    assert captured["spawn"]["install_timeout"] == 35.0


def test_session_spawn_forwards_install_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.sdk.session import CatDroidSession

    class _FakeAdb:
        def __init__(self) -> None:
            self.install_kwargs: dict[str, Any] = {}
            self.removed: list[str] = []

        def install_apk(self, apk: bytes, **kwargs: Any) -> dict[str, Any]:
            self.install_kwargs = kwargs
            return {"installed": True}

        def remove_forward_for_socket(self, name: str) -> None:
            self.removed.append(name)

    class _FakeAgent:
        def __init__(self, adb: Any, pkg: str) -> None:
            self.pkg = pkg

        def request(self, op: str, params: dict[str, Any], timeout_s: float | None = None) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"pong": True}}

    class _Spec:
        target_sdk = 35
        package_name = "dev.catdroid.agent"

        def to_dict(self) -> dict[str, Any]:
            return {"package_name": self.package_name}

    session = object.__new__(CatDroidSession)
    session.adb = _FakeAdb()
    session.pkg = "dev.catdroid.agent"
    session.serial = "S"
    session.alias = "default"
    session.timeout_s = 10.0

    monkeypatch.setattr(
        "catdroid.sdk.session.build_probe_apk",
        lambda spec, fresh_key=False: (b"apk", {"sha256": "x"}),
    )
    monkeypatch.setattr("catdroid.sdk.session.AgentClient", _FakeAgent)
    monkeypatch.setattr(
        "catdroid.sdk.session.state.record_spawn",
        lambda *a, **k: {"alias": a[1]},
        raising=False,
    )

    payload = session.spawn(_Spec(), alias="default", install_timeout=33.0)  # type: ignore[arg-type]
    assert payload["ok"] is True
    assert session.adb.install_kwargs["install_timeout"] == 33.0
    assert session.adb.removed == ["catdroid_dev.catdroid.agent"]


# ---------------------------------------------------------------------------
# SDK dex_run_java
# ---------------------------------------------------------------------------


class _Agent:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def request(self, op: str, params: dict[str, Any], timeout_s: float | None = None) -> dict[str, Any]:
        self.calls.append((op, params))
        return {
            "ok": True,
            "outcome": "allowed",
            "data": {
                "result": {"echo": params.get("args")},
                "stdout": "hi\n",
                "stderr": "",
                "return_type": "object",
            },
        }

    def __getattr__(self, item: str) -> Any:  # pragma: no cover - defensive
        raise AttributeError(item)


def _sdk_session() -> tuple[Any, _Agent]:
    from catdroid.sdk.session import CatDroidSession

    session = object.__new__(CatDroidSession)
    agent = _Agent()
    session.agent = agent
    session.adb = None
    session.pkg = "dev.catdroid.agent"
    session.serial = "S"
    session.alias = "default"
    session.timeout_s = 10.0
    return session, agent


def test_sdk_dex_run_java_compiles_and_attaches_metadata(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    session, agent = _sdk_session()
    compiled = DexResult(
        class_name="dev.catdroid.test.M4",
        dex_bytes=b"dex\n035\x00m4",
        cached=True,
        sha256="aa" * 32,
        source_sha256="bb" * 32,
        cache_path=str(tmp_path / "x.dex"),
        javac="/usr/bin/javac",
        d8="/usr/bin/d8",
        android_jar="/sdk/android.jar",
    )
    seen: dict[str, Any] = {}

    def _compile(source: str, class_name: str | None, use_cache: bool = True) -> DexResult:
        seen.update(source=source, class_name=class_name, use_cache=use_cache)
        return compiled

    monkeypatch.setattr("catdroid.sdk.session.compile_java", _compile)
    payload = session.dex_run_java(
        code="public class M4 {}",
        class_name="dev.catdroid.test.M4",
        args={"k": 1},
        use_cache=False,
    )

    assert seen == {
        "source": "public class M4 {}",
        "class_name": "dev.catdroid.test.M4",
        "use_cache": False,
    }
    assert payload["ok"] is True
    assert payload["compile"]["class_name"] == "dev.catdroid.test.M4"
    assert payload["compile"]["sha256"] == "aa" * 32
    assert payload["compile"]["precompiled"] is False
    assert agent.calls[-1][0] == "dex.run"
    assert agent.calls[-1][1]["class_name"] == "dev.catdroid.test.M4"
    assert agent.calls[-1][1]["dex_b64"] == "ZGV4CjAzNQBtNA=="


def test_sdk_dex_run_java_precompiled(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    session, agent = _sdk_session()
    dex_file = tmp_path / "classes.dex"
    dex_file.write_bytes(b"dex\n035\x00pre")
    compiled = DexResult(
        class_name="dev.catdroid.test.Pre",
        dex_bytes=b"dex\n035\x00pre",
        cached=False,
        sha256="cc" * 32,
        source_sha256="dd" * 32,
        cache_path=None,
        javac="",
        d8="",
        android_jar="",
    )
    monkeypatch.setattr(
        "catdroid.sdk.session.load_precompiled_dex", lambda path, name: compiled
    )
    payload = session.dex_run_java(dex_file=dex_file, class_name="dev.catdroid.test.Pre")
    assert payload["compile"]["precompiled"] is True
    assert agent.calls[-1][0] == "dex.run"


def test_sdk_dex_run_java_rejects_ambiguous_inputs() -> None:
    session, _ = _sdk_session()
    with pytest.raises(ValueError):
        session.dex_run_java()
    with pytest.raises(ValueError):
        session.dex_run_java(code="class X {}", file="X.java")
    with pytest.raises(ValueError):
        session.dex_run_java(dex_file="/tmp/classes.dex")


def test_mcp_omits_duplicate_structured_content_and_compacts_spawn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Dev:
        serial = "DEV1"

        def to_dict(self) -> dict[str, Any]:
            return {"serial": "DEV1", "state": "device"}

    monkeypatch.setattr(mcp_server_module, "list_devices", lambda: [_Dev()])
    result = asyncio.run(mcp_server.call_tool("catdroid_devices", {}))
    if isinstance(result, list):
        content = result
    else:
        assert getattr(result, "structured_content", None) is None
        assert getattr(result, "structuredContent", None) is None
        content = result.content
    assert len(content) == 1
    assert json.loads(content[0].text)["devices"][0]["serial"] == "DEV1"

    class _FakeVerboseSpawnSession:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def spawn(self, spec: Any, **_kwargs: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "alias": "atk",
                "apk": {
                    "package_name": spec.package_name,
                    "manifest_spec": {
                        "package_name": spec.package_name,
                        "target_sdk": spec.target_sdk,
                        "permissions": list(spec.permissions),
                        "queries_packages": list(spec.queries_packages),
                        "queries_actions": [],
                        "sink_authority": None,
                        "probe_activity_task_affinity": spec.probe_activity_task_affinity,
                        "extra_empty": {},
                        "empty_str": "",
                    },
                },
            }

    monkeypatch.setattr(mcp_server_module, "CatDroidSession", _FakeVerboseSpawnSession)
    payload = mcp_server_module.catdroid_spawn(
        "spawn",
        alias="atk",
        target_sdk=35,
        permissions=["INTERNET"],
        queries_packages=["com.target"],
        probe_task_affinity="",
    )
    compact_spec = payload["apk"]["manifest_spec"]
    assert compact_spec["package_name"] == "dev.catdroid.agent.atk"
    assert compact_spec["queries_packages"] == ["com.target"]
    assert compact_spec["permissions"] == ["android.permission.INTERNET"]
    assert compact_spec["probe_activity_task_affinity"] == ""
    assert "queries_actions" not in compact_spec
    assert "sink_authority" not in compact_spec
    assert "extra_empty" not in compact_spec
    assert "empty_str" not in compact_spec


@pytest.mark.parametrize("key", ["task_affinity", "probe_activity_task_affinity", "label", "version_name"])
def test_compact_spawn_response_preserves_manifest_empty_strings(key: str) -> None:
    for value, expected in [("", {key: ""}), (None, {})]:
        payload = {"apk": {"manifest_spec": {key: value, "empty_str": ""}}}
        assert _compact_spawn_response(payload)["apk"]["manifest_spec"] == expected
