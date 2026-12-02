"""Tests for hidden-service optimizations: AIDL inspect/invoke, transact --method, and dex cp/aidl."""

from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.dex import DexCompileError, DexResult, compile_java
from catdroid.mcp import server as mcp_server_module
from catdroid.protocol import parse_invoke_arg
from catdroid.sdk.session import CatDroidSession
from catdroid.toolchain import ToolchainInfo, inspect_toolchain


@pytest.fixture()
def dex_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.delenv("CATDROID_DEX_CACHE_DIR", raising=False)
    return tmp_path / "cache"


class _FakeAgent:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any], float]] = []

    def request(self, op: str, params: dict[str, Any] | None, *, timeout_s: float) -> dict[str, Any]:
        self.calls.append((op, dict(params or {}), timeout_s))
        return {"ok": True, "outcome": "allowed", "data": {}}


def _sdk_session() -> tuple[CatDroidSession, _FakeAgent]:
    session = object.__new__(CatDroidSession)
    agent = _FakeAgent()
    session.agent = agent  # type: ignore[assignment]
    session.timeout_s = 5.0
    session.serial = "S"
    session.alias = "default"
    return session, agent


# ---------------------------------------------------------------------------
# parse_invoke_arg & SDK binder inspect / invoke / transact --method
# ---------------------------------------------------------------------------


def test_parse_invoke_arg_handles_shorthands_json_and_plain_strings() -> None:
    assert parse_invoke_arg(42) == 42
    assert parse_invoke_arg(True) is True
    assert parse_invoke_arg("hello") == "hello"
    assert parse_invoke_arg("content://settings/system") == "content://settings/system"
    assert parse_invoke_arg("com.target/.MainActivity") == "com.target/.MainActivity"
    assert parse_invoke_arg("1000") == 1000
    assert parse_invoke_arg("true") is True
    assert parse_invoke_arg("null") is None
    assert parse_invoke_arg('[1, "two"]') == [1, "two"]
    assert parse_invoke_arg('{"action":"x.VIEW"}') == {"action": "x.VIEW"}
    assert parse_invoke_arg("i32:7") == {"t": "i32", "v": 7}
    assert parse_invoke_arg("binder:b_001") == {"t": "binder", "v": "b_001"}
    assert parse_invoke_arg("binder_null") == {"t": "binder_null"}
    assert parse_invoke_arg('parcelable:intent:{"action":"a.B"}') == {
        "t": "parcelable:intent",
        "v": {"action": "a.B"},
    }


def test_sdk_binder_inspect_invoke_and_transact_method() -> None:
    session, agent = _sdk_session()

    session.binder_inspect(service="activity", filter_str="Monkey", limit=25)
    assert agent.calls[-1][:2] == (
        "binder.inspect",
        {"filter": "Monkey", "limit": 25, "service": "activity"},
    )

    session.binder_inspect(interface_name="android.app.IActivityManager")
    assert agent.calls[-1][:2] == (
        "binder.inspect",
        {"filter": "", "limit": 200, "interface_name": "android.app.IActivityManager"},
    )

    session.binder_invoke(
        "checkPermission",
        service="activity",
        args=["android.permission.CAMERA", 1234, 10001],
        param_types=["String", "int", "int"],
    )
    assert agent.calls[-1][:2] == (
        "binder.invoke",
        {
            "method": "checkPermission",
            "service": "activity",
            "args": ["android.permission.CAMERA", 1234, 10001],
            "param_types": ["String", "int", "int"],
        },
    )

    session.binder_transact(service="activity", method="isUserAMonkey", reply_spec=["bool"])
    assert agent.calls[-1][0] == "binder.transact"
    assert agent.calls[-1][1]["method"] == "isUserAMonkey"
    assert agent.calls[-1][1]["reply_spec"] == ["bool"]

    # Without method, 'method' stays omitted from the wire payload.
    session.binder_transact(service="activity", code="PING")
    assert "method" not in agent.calls[-1][1]

    with pytest.raises(ValueError):
        session.binder_inspect()
    with pytest.raises(ValueError):
        session.binder_invoke("foo")
    with pytest.raises(ValueError):
        session.binder_invoke("", service="activity")


def test_sdk_dex_defaults_exempt_hidden_api_true() -> None:
    session, agent = _sdk_session()
    session.dex_run(class_name="demo.Hidden", dex_bytes=b"dex\n035\x00x")
    assert agent.calls[-1][0] == "dex.run"
    assert agent.calls[-1][1]["exempt_hidden_api"] is True


# ---------------------------------------------------------------------------
# CLI commands & MCP tools
# ---------------------------------------------------------------------------


class _FakeCliSession:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _rec(self, name: str, kwargs: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((name, kwargs))
        return {"ok": True, "outcome": "allowed", "data": {}}

    def binder_inspect(self, **kwargs: Any) -> dict[str, Any]:
        return self._rec("binder_inspect", kwargs)

    def binder_invoke(self, method: str, **kwargs: Any) -> dict[str, Any]:
        return self._rec("binder_invoke", {"method": method, **kwargs})

    def binder_transact(self, **kwargs: Any) -> dict[str, Any]:
        return self._rec("binder_transact", kwargs)

    def dex_run(self, **kwargs: Any) -> dict[str, Any]:
        return self._rec("dex_run", kwargs)

    dex_run_java = CatDroidSession.dex_run_java


def test_cli_binder_inspect_invoke_transact_and_dex_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    import catdroid.cli.main as main
    import catdroid.sdk.session as sdk_session

    fake = _FakeCliSession()
    monkeypatch.setattr(main, "_session_from", lambda opts: fake)
    runner = CliRunner()

    r1 = runner.invoke(
        main.app,
        ["binder", "inspect", "--service", "activity", "--filter", "Monkey", "--limit", "10", "--json"],
    )
    assert r1.exit_code == 0, r1.output
    assert fake.calls[-1] == (
        "binder_inspect",
        {
            "service": "activity",
            "handle_id": "",
            "interface_name": "",
            "filter_str": "Monkey",
            "limit": 10,
        },
    )

    r2 = runner.invoke(
        main.app,
        [
            "binder",
            "invoke",
            "--service",
            "activity",
            "--method",
            "checkPermission",
            "--arg",
            "android.permission.CAMERA",
            "--arg",
            "i32:99",
            "--param-type",
            "String",
            "--param-type",
            "int",
            "--json",
        ],
    )
    assert r2.exit_code == 0, r2.output
    name, kwargs = fake.calls[-1]
    assert name == "binder_invoke"
    assert kwargs["method"] == "checkPermission"
    assert kwargs["args"] == ["android.permission.CAMERA", {"t": "i32", "v": 99}]
    assert kwargs["param_types"] == ["String", "int"]

    r3 = runner.invoke(
        main.app,
        ["binder", "invoke", "--service", "activity", "--method", "foo", "--args-json", "[1, true]", "--json"],
    )
    assert r3.exit_code == 0, r3.output
    assert fake.calls[-1][1]["args"] == [1, True]

    # Reject combining --args-json and --arg
    r_bad = runner.invoke(
        main.app,
        ["binder", "invoke", "--service", "activity", "--method", "foo", "--args-json", "[1]", "--arg", "2", "--json"],
    )
    assert r_bad.exit_code != 0

    r4 = runner.invoke(
        main.app,
        ["binder", "transact", "--service", "activity", "--method", "isUserAMonkey", "--reply", "bool", "--json"],
    )
    assert r4.exit_code == 0, r4.output
    assert fake.calls[-1][1]["method"] == "isUserAMonkey"

    # dex run defaults exempt_hidden_api=True and supports --no-exempt-hidden-api + --cp/--aidl
    compiled = DexResult(
        class_name="demo.X",
        dex_bytes=b"dex\n035\x00ok",
        cached=False,
        sha256="aa" * 32,
        source_sha256="bb" * 32,
        cache_path=None,
        javac="javac",
        d8="d8",
        android_jar="android.jar",
    )
    seen_compile: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def _compile(*a: Any, **k: Any) -> DexResult:
        seen_compile.append((a, k))
        return compiled

    monkeypatch.setattr(sdk_session, "compile_java", _compile)

    r5 = runner.invoke(main.app, ["dex", "run", "--code", "class X {}", "--class", "demo.X", "--json"])
    assert r5.exit_code == 0, r5.output
    assert fake.calls[-1][1]["exempt_hidden_api"] is True
    assert "extra_classpath" not in seen_compile[-1][1]

    r6 = runner.invoke(
        main.app,
        ["dex", "run", "--code", "class X {}", "--class", "demo.X", "--no-exempt-hidden-api", "--json"],
    )
    assert r6.exit_code == 0, r6.output
    assert fake.calls[-1][1]["exempt_hidden_api"] is False


def test_mcp_binder_inspect_invoke_transact_and_dex_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeCliSession()
    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: fake)

    p1 = mcp_server_module.catdroid_binder("inspect", service="activity", filter_str="User", limit=5)
    assert p1["ok"] is True
    assert fake.calls[-1][0] == "binder_inspect"
    assert fake.calls[-1][1]["filter_str"] == "User"

    p2 = mcp_server_module.catdroid_binder(
        "invoke",
        service="activity",
        method="checkPermission",
        args=["android.permission.INTERNET", 123, "i32:1000"],
        param_types=["String", "int", "int"],
    )
    assert p2["ok"] is True
    assert fake.calls[-1][0] == "binder_invoke"
    assert fake.calls[-1][1]["args"] == ["android.permission.INTERNET", 123, {"t": "i32", "v": 1000}]
    assert fake.calls[-1][1]["param_types"] == ["String", "int", "int"]

    p3 = mcp_server_module.catdroid_binder("transact", service="activity", method="isUserAMonkey")
    assert p3["ok"] is True
    assert fake.calls[-1][1]["method"] == "isUserAMonkey"

    p4 = mcp_server_module.catdroid_dex_run(
        dex_file=__file__,  # avoid real compile by patching below
        class_name="demo.M",
    )
    # _FakeCliSession.dex_run_java validates file is dex bytes; expect formatted error ok=False
    assert p4["ok"] is False

    # Verify default exempt_hidden_api=True and extra_classpath/aidl forwarding via fake session
    calls: list[dict[str, Any]] = []

    class _RecordingSession:
        def dex_run_java(self, **kwargs: Any) -> dict[str, Any]:
            calls.append(kwargs)
            return {"ok": True, "outcome": "allowed", "data": {}}

    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _RecordingSession())
    p5 = mcp_server_module.catdroid_dex_run(
        code="class M {}",
        class_name="demo.M",
        extra_classpath=["/tmp/stub.jar"],
        aidl_files=["/tmp/IFoo.aidl"],
        aidl_include_dirs=["/tmp"],
    )
    assert p5["ok"] is True
    assert calls[-1]["exempt_hidden_api"] is True
    assert calls[-1]["extra_classpath"] == ["/tmp/stub.jar"]
    assert calls[-1]["aidl_files"] == ["/tmp/IFoo.aidl"]
    assert calls[-1]["aidl_include_dirs"] == ["/tmp"]


# ---------------------------------------------------------------------------
# Toolchain AIDL discovery + real compile_java with extra_classpath & aidl_files
# ---------------------------------------------------------------------------


def test_toolchain_reports_aidl_and_keeps_compat_dataclass() -> None:
    legacy = ToolchainInfo([], None, None, None, None, None, None, [])
    assert legacy.aidl is None
    info = inspect_toolchain()
    assert "aidl" in info.to_dict()
    assert info.aidl is not None and Path(info.aidl).is_file()


def _build_stub_jar(tmp_path: Path, body: str, filename: str = "stub.jar") -> Path:
    info = inspect_toolchain()
    assert info.javac is not None
    src_dir = tmp_path / "stub_src" / "hidden" / "api"
    cls_dir = tmp_path / "stub_cls"
    src_dir.mkdir(parents=True, exist_ok=True)
    cls_dir.mkdir(parents=True, exist_ok=True)
    java_file = src_dir / "HiddenStub.java"
    java_file.write_text(body, encoding="utf-8")
    subprocess.run(
        [info.javac, "--release", "11", "-d", str(cls_dir), str(java_file)],
        check=True,
        capture_output=True,
        text=True,
    )
    jar_path = tmp_path / filename
    with zipfile.ZipFile(jar_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for child in sorted(cls_dir.rglob("*.class")):
            zf.write(child, child.relative_to(cls_dir).as_posix())
    return jar_path


def test_compile_java_with_extra_classpath_compile_only_and_cache_bust(
    dex_cache: Path, tmp_path: Path
) -> None:
    stub_jar = _build_stub_jar(
        tmp_path,
        """
        package hidden.api;
        public class HiddenStub {
            public static String greet() { return "framework-only-marker"; }
        }
        """,
    )
    source = """
    package dev.catdroid.test;
    import hidden.api.HiddenStub;
    import org.json.JSONObject;
    public final class UsesHiddenStub {
        public static JSONObject run() throws Exception {
            JSONObject out = new JSONObject();
            out.put("msg", HiddenStub.greet());
            return out;
        }
    }
    """
    first = compile_java(source, extra_classpath=[stub_jar])
    assert first.class_name == "dev.catdroid.test.UsesHiddenStub"
    assert first.dex_bytes.startswith(b"dex\n")
    assert first.cached is False
    # Compile-only jar should NOT have its implementation string literal bundled into the output DEX.
    assert b"framework-only-marker" not in first.dex_bytes

    cached = compile_java(source, extra_classpath=[stub_jar])
    assert cached.cached is True
    assert cached.sha256 == first.sha256

    # Modifying the stub JAR must invalidate the cache key cleanly.
    _build_stub_jar(
        tmp_path,
        """
        package hidden.api;
        public class HiddenStub {
            public static String greet() { return "changed"; }
            public static int addedMethod() { return 7; }
        }
        """,
    )
    busted = compile_java(source, extra_classpath=[stub_jar])
    assert busted.cached is False


def test_compile_java_with_aidl_and_cache_bust(dex_cache: Path, tmp_path: Path) -> None:
    aidl_dir = tmp_path / "aidl_root" / "demo" / "hidden"
    aidl_dir.mkdir(parents=True)
    aidl_file = aidl_dir / "IMathHidden.aidl"
    aidl_file.write_text(
        "package demo.hidden;\ninterface IMathHidden {\n    int add(int a, int b);\n}\n",
        encoding="utf-8",
    )
    source = """
    package dev.catdroid.test;
    import android.os.IBinder;
    import demo.hidden.IMathHidden;
    import org.json.JSONObject;
    public final class UsesAidl {
        public static JSONObject run() throws Exception {
            IMathHidden iface = IMathHidden.Stub.asInterface((IBinder) null);
            JSONObject out = new JSONObject();
            out.put("iface_null", iface == null);
            out.put("desc", IMathHidden.DESCRIPTOR);
            return out;
        }
    }
    """
    res1 = compile_java(source, aidl_files=[aidl_file])
    assert res1.dex_bytes.startswith(b"dex\n")
    assert res1.cached is False
    assert b"demo.hidden.IMathHidden" in res1.dex_bytes

    res2 = compile_java(source, aidl_files=[aidl_file])
    assert res2.cached is True
    assert res2.sha256 == res1.sha256

    # Modifying the .aidl file must invalidate the DEX cache and recompile.
    aidl_file.write_text(
        "package demo.hidden;\ninterface IMathHidden {\n    int add(int a, int b);\n    int sub(int a, int b);\n}\n",
        encoding="utf-8",
    )
    res3 = compile_java(source, aidl_files=[aidl_file])
    assert res3.cached is False
    assert res3.sha256 != res1.sha256


def test_compile_java_validates_extra_classpath_and_aidl_inputs(dex_cache: Path, tmp_path: Path) -> None:
    with pytest.raises(DexCompileError):
        compile_java("class A {}", extra_classpath=[tmp_path / "missing.jar"])
    with pytest.raises(DexCompileError):
        compile_java("class A {}", aidl_files=[tmp_path / "missing.aidl"])
    not_aidl = tmp_path / "foo.txt"
    not_aidl.write_text("hi", encoding="utf-8")
    with pytest.raises(DexCompileError):
        compile_java("class A {}", aidl_files=[not_aidl])
    with pytest.raises(DexCompileError):
        compile_java("class A {}", aidl_include_dirs=[tmp_path / "missing_dir"])


def test_mcp_import_silent_after_hidden_service_updates() -> None:
    proc = subprocess.run(
        [sys.executable, "-c", "import catdroid.mcp.server as s; assert hasattr(s, 'catdroid_binder')"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""
