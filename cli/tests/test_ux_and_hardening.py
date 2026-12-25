"""Unit tests for Stage 3 core UX, error taxonomy, resilience, per-scope lease locking, and packaging."""

from __future__ import annotations

import inspect
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

import catdroid
from catdroid import (
    AdbError,
    CatDroidError,
    CatDroidSession,
    ManifestSpec,
    PermissionLeaseContext,
    ProtocolError,
    UnknownAliasError,
    list_devices,
)
from catdroid import state
from catdroid.adb.client import AdbClient
from catdroid.core.errors import format_tool_error
from catdroid.protocol.client import AgentClient
from catdroid.sdk import perm_lease


def _make_stub_lease_session(
    *,
    serial: str = "SER_HARDEN",
    user_id: int | None = None,
    alias: str = "universal",
    pkg: str = "dev.catdroid.agent.universal",
    declared: list[str] | None = None,
    granted: list[str] | None = None,
    grant_delay_s: float = 0.0,
    transient_post_revoke_errors: int = 0,
) -> tuple[CatDroidSession, dict[str, Any]]:
    box: dict[str, Any] = {
        "declared": list(
            declared
            if declared is not None
            else [
                "android.permission.INTERNET",
                "android.permission.CAMERA",
                "android.permission.READ_CONTACTS",
            ]
        ),
        "granted": list(["android.permission.INTERNET"] if granted is None else granted),
        "appops": {},
        "env_calls": 0,
        "revokes_done": 0,
        "post_revoke_err_remaining": transient_post_revoke_errors,
        "agent_closed": 0,
    }

    class _FakeAdb:
        def __init__(self) -> None:
            self.serial = serial
            self.user_id = user_id

        def is_package_installed(self, p: str) -> bool:
            return True

        def sdk_int(self) -> int:
            return 37

        def appops_get(self, p: str) -> dict[str, str]:
            return dict(box["appops"])

        def appops_set(self, p: str, op: str, mode: str = "allow") -> dict[str, Any]:
            box["appops"][op] = mode
            return {"op": op, "mode": mode, "ok": True, "raw": ""}

        def pm_grant(self, p: str, perm: str) -> dict[str, Any]:
            if grant_delay_s > 0:
                time.sleep(grant_delay_s)
            if perm not in box["granted"]:
                box["granted"].append(perm)
            return {"permission": perm, "ok": True, "status": "granted", "raw": ""}

        def pm_revoke(self, p: str, perm: str) -> dict[str, Any]:
            box["revokes_done"] += 1
            if perm in box["granted"]:
                box["granted"].remove(perm)
            return {"permission": perm, "ok": True, "status": "revoked", "raw": ""}

    class _FakeAgent:
        def close(self) -> None:
            box["agent_closed"] += 1

        def request(
            self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0
        ) -> dict[str, Any]:
            if op == "env.info":
                box["env_calls"] += 1
                if box["revokes_done"] > 0 and box["post_revoke_err_remaining"] > 0:
                    box["post_revoke_err_remaining"] -= 1
                    raise ProtocolError("ERR_SOCKET_IO", "transient restart after revoke")
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": 3001,
                    "epoch": "ep_harden",
                    "data": {
                        "requested_permissions": list(box["declared"]),
                        "granted_permissions": list(box["granted"]),
                        "device": {"sdk_int": 37},
                        "special_permissions_effective": {},
                    },
                }
            raise AssertionError(f"Unexpected op: {op}")

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = _FakeAdb()  # type: ignore[assignment]
    sess.serial = serial
    sess.alias = alias
    sess.user_id = user_id
    sess.pkg = pkg
    sess.timeout_s = 5.0
    sess.agent = _FakeAgent()  # type: ignore[assignment]
    return sess, box


# ---------------------------------------------------------------------------
# 1. Error taxonomy: UnknownAliasError + format_tool_error
# ---------------------------------------------------------------------------


def test_unknown_alias_error_and_format_tool_error_taxonomy(tmp_path: Path) -> None:
    st = tmp_path / "state.json"
    state.record_spawn("SER_TAX", "beta", {"package_name": "dev.catdroid.agent.beta"}, path=st)
    state.record_spawn("SER_TAX", "alpha", {"package_name": "dev.catdroid.agent.alpha"}, path=st)

    # Backwards-compatible with except KeyError AND structured CatDroidError
    with pytest.raises(KeyError) as exc_info:
        state.resolve_package("SER_TAX", alias="ghost", path=st)
    err = exc_info.value
    assert isinstance(err, UnknownAliasError)
    assert isinstance(err, CatDroidError)
    assert err.code == "ERR_UNKNOWN_ALIAS"
    assert err.details["alias"] == "ghost"
    assert err.details["serial"] == "SER_TAX"
    assert err.details["available_aliases"] == ["alpha", "beta"]
    # Unquoted clean string representation
    assert not str(err).startswith('"')
    assert "alpha, beta" in str(err)

    env_alias = format_tool_error(err)
    assert env_alias["ok"] is False
    assert env_alias["error"]["code"] == "ERR_UNKNOWN_ALIAS"
    assert env_alias["error"]["details"]["available_aliases"] == ["alpha", "beta"]

    env_val = format_tool_error(ValueError("ttl_s must be positive"))
    assert env_val["ok"] is False
    assert env_val["error"]["code"] == "ERR_INVALID_ARGS"
    assert env_val["error"]["type"] == "ValueError"
    assert env_val["error"]["message"] == "ttl_s must be positive"

    env_key = format_tool_error(KeyError("missing key"))
    assert env_key["ok"] is False
    assert env_key["error"]["code"] == "ERR_NOT_FOUND"
    assert env_key["error"]["type"] == "KeyError"
    assert env_key["error"]["message"] == "missing key"


# ---------------------------------------------------------------------------
# 2. wakeup_provider 20s timeout + retry, spawn ping retry, post-commit retry
# ---------------------------------------------------------------------------


def test_wakeup_provider_default_20s_timeout_retry_and_agent_forwarding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("catdroid.adb.transport.time.sleep", lambda _s: None)
    client = AdbClient(serial="SER_WAKE", adb_path="/usr/bin/adb")
    calls: list[tuple[list[str], float]] = []

    def _run_transient_timeout(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        calls.append((list(args), timeout))
        if len(calls) == 1:
            raise AdbError("ERR_ADB_TIMEOUT", "timed out")
        return subprocess.CompletedProcess(args, 0, "Result: Bundle[{ok=true}]\n", "")

    monkeypatch.setattr(client.transport, "run", _run_transient_timeout)
    res = client.wakeup_provider("dev.catdroid.agent.universal")
    assert res["uri"] == "content://dev.catdroid.agent.universal.catdroid.bootstrap"
    assert len(calls) == 2
    assert calls[0][1] == 20.0
    assert calls[1][1] == 20.0

    # Transient error stdout retries once as well
    err_calls = {"n": 0}

    def _run_transient_err(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        err_calls["n"] += 1
        if err_calls["n"] == 1:
            return subprocess.CompletedProcess(args, 1, "Error while accessing provider", "")
        return subprocess.CompletedProcess(args, 0, "Result: Bundle[{ok=true}]\n", "")

    monkeypatch.setattr(client.transport, "run", _run_transient_err)
    assert client.wakeup_provider("dev.catdroid.agent")["uri"].endswith(".catdroid.bootstrap")
    assert err_calls["n"] == 2

    # AgentClient._call_wakeup_provider forwards timeout=max(timeout_s, 20.0) when accepted,
    # and falls back safely for 1-arg test doubles.
    seen_kw: list[tuple[str, float]] = []

    class _KwAdb:
        def wakeup_provider(self, pkg: str, *, timeout: float = 20.0) -> dict[str, Any]:
            seen_kw.append((pkg, timeout))
            return {"ok": True}

    ac_kw = AgentClient(_KwAdb(), "dev.catdroid.kw")  # type: ignore[arg-type]
    ac_kw._call_wakeup_provider(5.0)
    ac_kw._call_wakeup_provider(30.0)
    assert seen_kw == [("dev.catdroid.kw", 20.0), ("dev.catdroid.kw", 30.0)]

    seen_1arg: list[str] = []

    class _OneArgAdb:
        def wakeup_provider(self, pkg: str) -> dict[str, Any]:
            seen_1arg.append(pkg)
            return {"ok": True}

    ac_1 = AgentClient(_OneArgAdb(), "dev.catdroid.onearg")  # type: ignore[arg-type]
    ac_1._call_wakeup_provider(5.0)
    assert seen_1arg == ["dev.catdroid.onearg"]


def test_spawn_post_install_ping_retries_once_and_returns_canonical_envelope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    st_path = tmp_path / "state.json"
    monkeypatch.setattr(state, "state_file_path", lambda: st_path)

    ping_timeouts: list[float] = []

    class _FlakyPostInstallAgent:
        def __init__(self, adb: Any, pkg: str) -> None:
            self.pkg = pkg

        def close(self) -> None:
            return None

        def request(
            self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0
        ) -> dict[str, Any]:
            ping_timeouts.append(timeout_s)
            if len(ping_timeouts) == 1:
                raise AdbError("ERR_ADB_TIMEOUT", "dex2oat startup stall")
            return {"ok": True, "outcome": "allowed", "data": {"pong": True, "pid": 555}}

    class _FakeAdb:
        serial = "SER_SPAWN"
        user_id = None

        def install_apk(self, apk_bytes: bytes | Path, **kwargs: Any) -> dict[str, Any]:
            return {"installed": True, "package_name": kwargs.get("package_name") or "dev.catdroid.agent.s1"}

        def uninstall(self, pkg: str) -> dict[str, Any]:
            return {"package_name": pkg, "uninstalled": True}

        def remove_forward_for_socket(self, sock: str) -> int:
            return 1

    monkeypatch.setattr("catdroid.sdk.session.AgentClient", _FlakyPostInstallAgent)

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = _FakeAdb()  # type: ignore[assignment]
    sess.serial = "SER_SPAWN"
    sess.alias = "default"
    sess.user_id = None
    sess.pkg = "dev.catdroid.agent"
    sess.timeout_s = 8.0
    sess.agent = _FlakyPostInstallAgent(sess.adb, sess.pkg)  # type: ignore[assignment]

    spec = ManifestSpec(package_name="dev.catdroid.agent.s1", target_sdk=29, permissions=["android.permission.INTERNET"])

    # build_only envelope
    built = sess.spawn(spec, alias="s1", build_only=True, output_path=tmp_path / "s1.apk")
    assert built["package_name"] == "dev.catdroid.agent.s1"
    assert built["data"]["built_only"] is True
    assert built["data"]["permissions_count"] == 1
    assert built["error"] is None

    # Fresh spawn retries ping once with timeout=20.0 and returns canonical data + legacy keys
    spawned = sess.spawn(spec, alias="s1", force_reinstall=True)
    assert ping_timeouts == [8.0, 20.0]
    assert spawned["ok"] is True
    assert spawned["package_name"] == "dev.catdroid.agent.s1"
    assert spawned["apk"]["package_name"] == "dev.catdroid.agent.s1"
    assert spawned["data"]["package_name"] == "dev.catdroid.agent.s1"
    assert spawned["data"]["reused"] is False
    assert spawned["data"]["permissions_count"] == 1
    assert spawned["error"] is None

    # install_apk, uninstall_apk, despawn envelopes
    inst = sess.install_apk(tmp_path / "s1.apk", package_name="com.example.app")
    assert inst["data"]["installed"] is True and inst["error"] is None and "install" in inst

    uninst = sess.uninstall_apk("com.example.app")
    assert uninst["data"]["uninstalled"] is True and uninst["error"] is None and "uninstall" in uninst

    desp = sess.despawn(alias="s1")
    assert desp["package_name"] == "dev.catdroid.agent.s1"
    assert desp["data"]["uninstalled"] is True
    assert desp["error"] is None
    assert "uninstall" in desp and "removed_state" in desp


def test_post_commit_read_live_retries_on_release_and_reap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("catdroid.sdk._perm.time.sleep", lambda _s: None)
    clock = {"t": 2000.0}
    monkeypatch.setattr("catdroid.sdk.perm_lease.time.time", lambda: clock["t"])

    # Release survives 1 transient post-commit env.info error
    sess_rel, box_rel = _make_stub_lease_session(
        serial="SER_REL_RETRY", transient_post_revoke_errors=1
    )
    acq = sess_rel.perm_lease_acquire(["CAMERA"], ttl_s=60.0)
    rel = sess_rel.perm_lease_release(acq["data"]["lease_id"])
    assert rel["ok"] is True
    assert rel["outcome"] == "allowed"
    assert rel["data"]["environment_clean"] is True
    assert box_rel["agent_closed"] >= 1

    # Reap survives 1 transient post-commit env.info error
    sess_reap, box_reap = _make_stub_lease_session(
        serial="SER_REAP_RETRY", transient_post_revoke_errors=1
    )
    sess_reap.perm_lease_acquire(["CAMERA"], ttl_s=5.0)
    clock["t"] = 2010.0
    reaped = sess_reap.perm_lease_reap()
    assert reaped["ok"] is True
    assert reaped["outcome"] == "allowed"
    assert reaped["data"]["reaped_count"] == 1
    assert reaped["data"]["environment_clean"] is True
    assert box_reap["agent_closed"] >= 1


# ---------------------------------------------------------------------------
# 3. Per-scope lease lock: slow Device A never blocks Device B + no clobber
# ---------------------------------------------------------------------------


def test_per_scope_lease_lock_two_devices_non_blocking_and_no_json_clobber() -> None:
    sess_a, _ = _make_stub_lease_session(serial="SER_SLOW_A", grant_delay_s=0.35)
    sess_b, _ = _make_stub_lease_session(serial="SER_FAST_B", grant_delay_s=0.0)

    a_started = threading.Event()
    a_result: dict[str, Any] = {}
    b_elapsed: dict[str, float] = {}

    orig_grant = sess_a.adb.pm_grant

    def _signaling_grant(pkg: str, perm: str) -> dict[str, Any]:
        a_started.set()
        return orig_grant(pkg, perm)

    sess_a.adb.pm_grant = _signaling_grant  # type: ignore[method-assign]

    def _run_a() -> None:
        a_result["acq"] = sess_a.perm_lease_acquire(["CAMERA"], ttl_s=60.0, owner="dev-a")

    t_a = threading.Thread(target=_run_a, daemon=True)
    t_a.start()
    assert a_started.wait(timeout=2.0)

    # While Device A is blocked inside slow ADB grant (0.35s), Device B completes full cycle fast!
    t0 = time.monotonic()
    b_acq = sess_b.perm_lease_acquire(["READ_CONTACTS"], ttl_s=60.0, owner="dev-b")
    b_lid = b_acq["data"]["lease_id"]
    b_lst = sess_b.perm_lease_list()
    b_ren = sess_b.perm_lease_renew(b_lid, ttl_s=120.0)
    b_rel = sess_b.perm_lease_release(b_lid)
    b_elapsed["s"] = time.monotonic() - t0

    t_a.join(timeout=5.0)

    assert b_acq["outcome"] == "allowed"
    assert b_lst["data"]["count"] == 1
    assert b_ren["outcome"] == "allowed"
    assert b_rel["outcome"] == "allowed"
    assert b_elapsed["s"] < 0.20, f"Device B was blocked by Device A ({b_elapsed['s']:.3f}s)"

    # Both scope lock files are distinct and neither clobbered the other's JSON entries
    assert a_result["acq"]["outcome"] == "allowed"
    a_lid = a_result["acq"]["data"]["lease_id"]
    store = perm_lease.load_store()
    assert a_lid in store["leases"] and store["leases"][a_lid]["status"] == "active"
    assert b_lid in store["leases"] and store["leases"][b_lid]["status"] == "released"
    assert (
        perm_lease.lease_scope_lock_path("SER_SLOW_A", None, "dev.catdroid.agent.universal")
        != perm_lease.lease_scope_lock_path("SER_FAST_B", None, "dev.catdroid.agent.universal")
    )
    assert sess_a.perm_lease_release(a_lid)["data"]["environment_clean"] is True


# ---------------------------------------------------------------------------
# 4. ERR_PERMISSION_NOT_DECLARED hint
# ---------------------------------------------------------------------------


def test_permission_not_declared_includes_actionable_hint() -> None:
    sess, _ = _make_stub_lease_session(
        declared=["android.permission.INTERNET"],
        granted=["android.permission.INTERNET"],
    )
    with pytest.raises(ProtocolError) as exc_info:
        sess.perm_lease_acquire(["CAMERA"])
    assert exc_info.value.code == "ERR_PERMISSION_NOT_DECLARED"
    assert "auto_morph=True" in exc_info.value.message
    assert "hint" in exc_info.value.details
    assert "--auto-morph" in exc_info.value.details["hint"]


# ---------------------------------------------------------------------------
# 5. SDK exports, typing (Self + py.typed), AgentClient CM, module entrypoints
# ---------------------------------------------------------------------------


def test_sdk_exports_typing_agent_context_manager_and_entrypoints() -> None:
    assert {"CatDroidError", "PermissionLeaseContext", "UnknownAliasError", "list_devices"} <= set(
        catdroid.__all__
    )
    assert CatDroidError is catdroid.CatDroidError
    assert PermissionLeaseContext is catdroid.PermissionLeaseContext
    assert list_devices is catdroid.list_devices
    assert UnknownAliasError is catdroid.UnknownAliasError

    # _SessionBase.__enter__ returns Self
    assert inspect.signature(CatDroidSession.__enter__).return_annotation in ("Self", inspect.Signature.empty) or str(
        inspect.signature(CatDroidSession.__enter__).return_annotation
    ).endswith("Self")

    # PEP 561 py.typed exists
    pkg_dir = Path(catdroid.__file__).resolve().parent
    assert (pkg_dir / "py.typed").is_file()

    # AgentClient supports context manager and closes cached socket
    closed = {"n": 0}

    class _DummyConn:
        def close(self) -> None:
            closed["n"] += 1

    ac = AgentClient(None, "dev.catdroid.cm")  # type: ignore[arg-type]
    ac._conn = _DummyConn()  # type: ignore[assignment]
    with ac as entered:
        assert entered is ac
    assert closed["n"] == 1
    assert ac._conn is None

    # Lazy `from catdroid.cli import app` still works
    from catdroid.cli import app as cli_app

    assert cli_app is not None

    # `python -m catdroid --help` works cleanly
    env = {**os.environ, "PYTHONPATH": str(pkg_dir.parent), "LC_ALL": "C"}
    r_mod = subprocess.run(
        [sys.executable, "-m", "catdroid", "--help"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15.0,
    )
    assert r_mod.returncode == 0, r_mod.stderr
    assert "Usage:" in r_mod.stdout

    # `python -W error::RuntimeWarning -m catdroid.cli.main --help` emits ZERO runpy RuntimeWarning!
    r_main = subprocess.run(
        [sys.executable, "-W", "error::RuntimeWarning", "-m", "catdroid.cli.main", "--help"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15.0,
    )
    assert r_main.returncode == 0, r_main.stderr
    assert "RuntimeWarning" not in r_main.stderr
    assert "Usage:" in r_main.stdout
