"""M3 tests: Parcel DSL, host DEX compilation/cache, and CLI/SDK plumbing."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.dex import DexCompileError, DexResult, compile_java, load_precompiled_dex
from catdroid.protocol.typed import parse_parcel_arg
from catdroid.sdk.session import CatDroidSession

ENTRY_A = """
package dev.catdroid.test;

import android.content.Context;
import org.json.JSONObject;

public final class EntryA {
    public static JSONObject run(Context ctx, JSONObject args) throws Exception {
        JSONObject out = new JSONObject();
        out.put("pkg", ctx.getPackageName());
        out.put("n", args.optInt("n", 0));
        return out;
    }
}
"""

ENTRY_B = """
package dev.catdroid.test;

import dev.catdroid.agent.api.ProbeContext;
import org.json.JSONObject;

public final class EntryB {
    public static JSONObject run(ProbeContext ctx) throws Exception {
        JSONObject out = new JSONObject();
        out.put("pkg", ctx.packageName());
        return out;
    }
}
"""


@pytest.fixture()
def dex_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.delenv("CATDROID_DEX_CACHE_DIR", raising=False)
    return tmp_path / "cache"


# ---------------------------------------------------------------------------
# Parcel DSL
# ---------------------------------------------------------------------------


def test_parse_parcel_arg_scalars() -> None:
    assert parse_parcel_arg("i32:42") == {"t": "i32", "v": 42}
    assert parse_parcel_arg("int:-7") == {"t": "i32", "v": -7}
    assert parse_parcel_arg("i64:9000000000") == {"t": "i64", "v": 9000000000}
    assert parse_parcel_arg("f32:1.5") == {"t": "f32", "v": 1.5}
    assert parse_parcel_arg("f64:2.25") == {"t": "f64", "v": 2.25}
    assert parse_parcel_arg("bool:true") == {"t": "bool", "v": True}
    assert parse_parcel_arg("byte:7") == {"t": "byte", "v": 7}
    assert parse_parcel_arg("str:hello") == {"t": "str", "v": "hello"}
    assert parse_parcel_arg("str8:hello") == {"t": "str8", "v": "hello"}
    assert parse_parcel_arg("b64:AAEC") == {"t": "bytes", "v": "AAEC"}
    assert parse_parcel_arg("token:android.app.IActivityManager") == {
        "t": "token",
        "v": "android.app.IActivityManager",
    }
    assert parse_parcel_arg("binder:b_001") == {"t": "binder", "v": "b_001"}
    assert parse_parcel_arg("null") == {"t": "null"}
    assert parse_parcel_arg("binder_null") == {"t": "binder_null"}
    assert parse_parcel_arg("i32a:1,2,3") == {"t": "i32a", "v": [1, 2, 3]}
    assert parse_parcel_arg("i64a:1,2") == {"t": "i64a", "v": [1, 2]}
    assert parse_parcel_arg("stra:a,b") == {"t": "stra", "v": ["a", "b"]}
    assert parse_parcel_arg("strl:a,b") == {"t": "strl", "v": ["a", "b"]}

    with pytest.raises(ValueError):
        parse_parcel_arg("")
    with pytest.raises(ValueError):
        parse_parcel_arg("mystery:1")
    with pytest.raises(ValueError):
        parse_parcel_arg("i32")


def test_parse_parcel_arg_parcelables() -> None:
    assert parse_parcel_arg('parcelable:intent:{"action":"android.intent.action.VIEW"}') == {
        "t": "parcelable:intent",
        "v": {"action": "android.intent.action.VIEW"},
    }
    assert parse_parcel_arg('parcelable:bundle:{"k":"v"}') == {
        "t": "parcelable:bundle",
        "v": {"k": "v"},
    }
    assert parse_parcel_arg("parcelable:uri:content://x/y") == {
        "t": "parcelable:uri",
        "v": "content://x/y",
    }
    assert parse_parcel_arg("parcelable:component:com.x/.Main") == {
        "t": "parcelable:component",
        "v": "com.x/.Main",
    }
    assert parse_parcel_arg("parcelable:user_handle:10042") == {
        "t": "parcelable:user_handle",
        "v": 10042,
    }
    assert parse_parcel_arg("parcelable:attribution_source:tag") == {
        "t": "parcelable:attribution_source",
        "v": "tag",
    }
    assert parse_parcel_arg("parcelable:attribution_source") == {
        "t": "parcelable:attribution_source",
        "v": None,
    }
    with pytest.raises(ValueError):
        parse_parcel_arg("parcelable:nope:x")


def test_parse_parcel_arg_nested_blob() -> None:
    assert parse_parcel_arg('parcel_blob:[{"t":"i32","v":1},"str:hi"]') == {
        "t": "parcel_blob",
        "v": [{"t": "i32", "v": 1}, {"t": "str", "v": "hi"}],
        "include_header_size": True,
    }
    assert parse_parcel_arg('parcel_blob:{"ops":["i32:2"],"include_header_size":false}') == {
        "t": "parcel_blob",
        "v": [{"t": "i32", "v": 2}],
        "include_header_size": False,
    }


# ---------------------------------------------------------------------------
# Host DEX compiler
# ---------------------------------------------------------------------------


def test_compile_both_entrypoint_signatures(dex_cache: Path) -> None:
    first = compile_java(ENTRY_A)
    assert first.class_name == "dev.catdroid.test.EntryA"
    assert first.dex_bytes.startswith(b"dex\n")
    assert first.size_bytes > 0
    assert first.cached is False

    second = compile_java(ENTRY_B)
    assert second.class_name == "dev.catdroid.test.EntryB"
    assert second.dex_bytes.startswith(b"dex\n")
    assert second.source_sha256 != first.source_sha256


def test_compile_cache_hit_and_bypass(dex_cache: Path) -> None:
    first = compile_java(ENTRY_B)
    assert first.cached is False
    assert first.cache_path is not None
    assert Path(first.cache_path).is_file()

    again = compile_java(ENTRY_B)
    assert again.cached is True
    assert again.sha256 == first.sha256
    assert again.dex_bytes == first.dex_bytes

    bypass = compile_java(ENTRY_B, use_cache=False)
    assert bypass.cached is False
    assert bypass.sha256 == first.sha256


def test_compile_error_preserves_diagnostics(dex_cache: Path) -> None:
    with pytest.raises(DexCompileError) as excinfo:
        compile_java("public final class Broken { void run( { }", "Broken")
    err = excinfo.value
    assert err.code == "ERR_DEX_COMPILE"
    assert err.stage == "javac"
    assert "error:" in err.diagnostics
    assert err.to_dict()["code"] == "ERR_DEX_COMPILE"


def test_detect_and_reject_class_names(dex_cache: Path) -> None:
    with pytest.raises(DexCompileError):
        compile_java("class NoPackage { }", "not a class name")


def test_precompiled_dex_load(dex_cache: Path, tmp_path: Path) -> None:
    built = compile_java(ENTRY_B)
    path = tmp_path / "entry.dex"
    path.write_bytes(built.dex_bytes)

    loaded = load_precompiled_dex(path, built.class_name)
    assert loaded.class_name == built.class_name
    assert loaded.cached is False
    assert loaded.dex_bytes == built.dex_bytes
    assert loaded.sha256 == built.sha256

    with pytest.raises(DexCompileError):
        load_precompiled_dex(path, "")
    bad = tmp_path / "bad.dex"
    bad.write_bytes(b"not-a-dex")
    with pytest.raises(DexCompileError):
        load_precompiled_dex(bad, "A")


# ---------------------------------------------------------------------------
# SDK plumbing
# ---------------------------------------------------------------------------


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
    session.timeout_s = 3.0
    return session, agent


def test_sdk_binder_and_socket_params() -> None:
    session, agent = _sdk_session()
    session.binder_transact(
        service="activity",
        code="INTERFACE",
        args=[parse_parcel_arg("token:android.app.IActivityManager")],
        reply_spec=["str"],
        max_reply_bytes=128,
    )
    assert agent.calls[-1] == (
        "binder.transact",
        {
            "service": "activity",
            "code": "INTERFACE",
            "auto_token": True,
            "oneway": False,
            "read_exception": True,
            "max_reply_bytes": 128,
            "args": [{"t": "token", "v": "android.app.IActivityManager"}],
            "reply_spec": ["str"],
        },
        3.0,
    )

    session.socket_probe("catdroid_demo", send_text="ping", timeout_ms=1500)
    op, params, timeout_s = agent.calls[-1]
    assert op == "socket.probe"
    assert params == {
        "address": "catdroid_demo",
        "sock_type": "stream",
        "shutdown_output": False,
        "read_bytes": 4096,
        "timeout_ms": 1500,
        "send_text": "ping",
    }
    assert timeout_s == pytest.approx(6.5)

    with pytest.raises(ValueError):
        session.binder_transact(args=[])
    with pytest.raises(ValueError):
        session.dex_run(class_name="A")


def test_sdk_dex_and_release_all_params() -> None:
    session, agent = _sdk_session()
    payload = b"dex\n035\x00fake"
    session.dex_run(class_name="dev.catdroid.test.EntryA", dex_bytes=payload, args={"n": 1})
    op, params, timeout_s = agent.calls[-1]
    assert op == "dex.run"
    assert params["dex_b64"] == base64.b64encode(payload).decode("ascii")
    assert params["class_name"] == "dev.catdroid.test.EntryA"
    assert params["args"] == {"n": 1}
    assert params["capture_stdout"] is True
    assert timeout_s == 20.0

    session.handle_release(release_all=True)
    assert agent.calls[-1][0] == "handle.release"
    assert agent.calls[-1][1] == {"all": True}


# ---------------------------------------------------------------------------
# CLI plumbing
# ---------------------------------------------------------------------------


class _FakeSession:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _record(self, name: str, kwargs: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((name, kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"fake": True}}

    def binder_list(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("binder_list", kwargs)

    def binder_ping(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("binder_ping", kwargs)

    def binder_transact(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("binder_transact", kwargs)

    def socket_probe(self, address: str, **kwargs: Any) -> dict[str, Any]:
        return self._record("socket_probe", {"address": address, **kwargs})

    def dex_run(self, **kwargs: Any) -> dict[str, Any]:
        return self._record("dex_run", kwargs)

    # Reuse the real SDK compile-and-attach logic on top of the recorded dex_run.
    dex_run_java = CatDroidSession.dex_run_java

    def handle_release(self, handle_id: str = "", **kwargs: Any) -> dict[str, Any]:
        return self._record("handle_release", {"handle_id": handle_id, **kwargs})


def _patch_session(monkeypatch: pytest.MonkeyPatch, fake: _FakeSession) -> None:
    import catdroid.cli.main as main

    monkeypatch.setattr(main, "_session_from", lambda opts: fake)


def test_cli_binder_and_socket_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    import catdroid.cli.main as main

    fake = _FakeSession()
    _patch_session(monkeypatch, fake)
    runner = CliRunner()

    result = runner.invoke(
        main.app,
        [
            "binder",
            "transact",
            "--service",
            "activity",
            "--code",
            "INTERFACE",
            "--arg",
            "token:android.app.IActivityManager",
            "--arg",
            "i32:42",
            "--reply",
            "str",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    name, kwargs = fake.calls[-1]
    assert name == "binder_transact"
    assert kwargs["code"] == "INTERFACE"
    assert kwargs["args"] == [
        {"t": "token", "v": "android.app.IActivityManager"},
        {"t": "i32", "v": 42},
    ]
    assert kwargs["reply_spec"] == ["str"]

    result = runner.invoke(
        main.app,
        ["socket", "probe", "catdroid_demo", "--text", "ping", "--timeout-ms", "1200", "--json"],
    )
    assert result.exit_code == 0, result.output
    name, kwargs = fake.calls[-1]
    assert name == "socket_probe"
    assert kwargs["address"] == "catdroid_demo"
    assert kwargs["send_text"] == "ping"
    assert kwargs["timeout_ms"] == 1200


def test_cli_dex_run_compiles_and_release_all(monkeypatch: pytest.MonkeyPatch) -> None:
    import catdroid.cli.main as main
    import catdroid.sdk.session as sdk_session

    fake = _FakeSession()
    _patch_session(monkeypatch, fake)
    compiled = DexResult(
        class_name="dev.catdroid.test.EntryA",
        dex_bytes=b"dex\n035\x00fake",
        cached=False,
        sha256="deadbeef",
        source_sha256="cafebabe",
        cache_path=None,
        javac="/usr/bin/javac",
        d8="/usr/bin/d8",
        android_jar="/sdk/android.jar",
    )
    monkeypatch.setattr(sdk_session, "compile_java", lambda *a, **k: compiled)
    runner = CliRunner()

    result = runner.invoke(
        main.app,
        [
            "dex",
            "run",
            "--code",
            "public class Ignored {}",
            "--class",
            "dev.catdroid.test.EntryA",
            "--arg",
            "n=7",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    name, kwargs = fake.calls[-1]
    assert name == "dex_run"
    assert kwargs["class_name"] == "dev.catdroid.test.EntryA"
    assert kwargs["dex_bytes"] == compiled.dex_bytes
    assert kwargs["args"] == {"n": 7}

    result = runner.invoke(main.app, ["handle", "release", "--all", "--json"])
    assert result.exit_code == 0, result.output
    name, kwargs = fake.calls[-1]
    assert name == "handle_release"
    assert kwargs == {"handle_id": "", "release_all": True}

    result = runner.invoke(main.app, ["handle", "release", "--json"])
    assert result.exit_code == 1