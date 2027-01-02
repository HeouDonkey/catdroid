"""Unit tests for Reuse-First probe matching, targetSdk=29 default, install-auth circuit breaker,
perm auto-morph guards, state self-healing (reconcile), permbox, and generic normal-permission scan.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid import state
from catdroid.adb import (
    AdbClient,
    AdbError,
    install_guard,
    is_normal_protection_level,
    parse_dumpsys_permissions,
    parse_pm_list_permissions,
)
from catdroid.cli import main as cli_main
from catdroid.mcp import server as mcp_srv
from catdroid.protocol import ProtocolError
from catdroid.sdk import CatDroidSession
from catdroid.spawn import (
    CustomPermissionSpec,
    IntentFilterSpec,
    ManifestSpec,
    MetaDataSpec,
    evaluate_probe_reuse,
    list_permission_presets,
    parse_manifest_axml,
    resolve_permissions,
    split_dynamic_presets,
)


def _dumpsys_for(
    pkg: str,
    *,
    target_sdk: int = 29,
    min_sdk: int = 29,
    version_code: int = 1,
    version_name: str = "0.1.0",
    last_update_time: str = "2026-12-24 10:00:00",
    permissions: list[str] | None = None,
    debuggable: bool = False,
    with_activity_filter: bool = False,
) -> str:
    perms_block = ""
    if permissions:
        lines = "\n".join(f"      {p}" for p in permissions)
        perms_block = f"    requested permissions:\n{lines}\n"
    flags = "HAS_CODE DEBUGGABLE" if debuggable else "HAS_CODE"
    resolver = ""
    if with_activity_filter:
        resolver = (
            "Activity Resolver Table:\n"
            "  Non-Data Actions:\n"
            "      com.example.ACTION_TEST:\n"
            f"        1234567 {pkg}/dev.catdroid.agent.sink.ProbeActivity filter abcdef\n"
            '          Action: "com.example.ACTION_TEST"\n'
        )
    return (
        f"{resolver}"
        "ContentProvider Authorities:\n"
        f"  [{pkg}.catdroid.bootstrap]:\n"
        f"    Provider{{1111111 {pkg}/dev.catdroid.agent.BootstrapProvider}}\n"
        f"  [{pkg}.catdroid.sink]:\n"
        f"    Provider{{2222222 {pkg}/dev.catdroid.agent.sink.ProbeProvider}}\n"
        "Packages:\n"
        f"  Package [{pkg}] (deadbeef):\n"
        f"    versionCode={version_code} minSdk={min_sdk} targetSdk={target_sdk}\n"
        f"    versionName={version_name}\n"
        f"    flags=[ {flags} ]\n"
        f"    firstInstallTime={last_update_time}\n"
        f"    lastUpdateTime={last_update_time}\n"
        f"{perms_block}"
        "    User 0: ceDataInode=1\n"
    )


def _cand(
    pkg: str = "dev.catdroid.agent",
    *,
    alias: str = "default",
    target_sdk: int = 29,
    min_sdk: int = 29,
    permissions: list[str] | None = None,
    manifest_spec: dict[str, Any] | None = None,
    synced_from_device: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    perms = list(permissions or [])
    spec = manifest_spec if manifest_spec is not None else {
        "package_name": pkg,
        "target_sdk": target_sdk,
        "min_sdk": min_sdk,
        "permissions": perms,
    }
    out: dict[str, Any] = {
        "alias": alias,
        "package_name": pkg,
        "installed": True,
        "target_sdk": target_sdk,
        "min_sdk": min_sdk,
        "permissions": perms,
        "manifest_spec": spec,
        "synced_from_device": synced_from_device,
    }
    out.update(extra)
    return out


# ---------------------------------------------------------------------------
# 1. Default target_sdk=29 & explicit override
# ---------------------------------------------------------------------------


def test_default_target_sdk_is_29_across_spec_cli_and_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    assert ManifestSpec().target_sdk == 29
    assert ManifestSpec(target_sdk=35).target_sdk == 35
    assert ManifestSpec(target_sdk=37).target_sdk == 37

    seen: list[tuple[ManifestSpec, dict[str, Any]]] = []

    class _FakeSess:
        def __init__(self, **_: Any) -> None:
            pass

        def spawn(self, spec: ManifestSpec, **kwargs: Any) -> dict[str, Any]:
            seen.append((spec, kwargs))
            return {"ok": True, "outcome": "allowed", "reused": False, "apk": {"manifest_spec": spec.model_dump()}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeSess)
    runner = CliRunner()
    r_def = runner.invoke(cli_main.app, ["spawn", "--json"])
    assert r_def.exit_code == 0, r_def.output
    assert seen[-1][0].target_sdk == 29

    r_37 = runner.invoke(cli_main.app, ["spawn", "--target-sdk", "37", "--force-reinstall", "--json"])
    assert r_37.exit_code == 0, r_37.output
    assert seen[-1][0].target_sdk == 37
    assert seen[-1][1]["force_reinstall"] is True

    monkeypatch.setattr(mcp_srv, "CatDroidSession", _FakeSess)
    mcp_res = mcp_srv.catdroid_spawn(action="spawn")
    assert mcp_res["ok"] is True
    assert seen[-1][0].target_sdk == 29

    mcp_res_35 = mcp_srv.catdroid_spawn(action="spawn", target_sdk=35, force_reinstall=True)
    assert mcp_res_35["ok"] is True
    assert seen[-1][0].target_sdk == 35
    assert seen[-1][1]["force_reinstall"] is True


# ---------------------------------------------------------------------------
# 2. Reuse-First matcher & session.spawn integration
# ---------------------------------------------------------------------------


def test_evaluate_probe_reuse_covers_queries_perms_and_safety_boundaries() -> None:
    zero_29 = _cand("dev.catdroid.agent", alias="default", target_sdk=29, permissions=[])
    permbox_29 = _cand(
        "dev.catdroid.agent.permbox",
        alias="permbox",
        target_sdk=29,
        permissions=resolve_permissions(presets=["permbox"]),
    )
    normal_29 = _cand(
        "dev.catdroid.agent.normal_all",
        alias="normal-all",
        target_sdk=29,
        permissions=["android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE", "android.permission.VIBRATE"],
    )

    # <queries> skipped when candidate target_sdk <= 29
    q_req = ManifestSpec(
        package_name="dev.catdroid.agent.q1",
        target_sdk=29,
        queries_packages=["com.target.app"],
        queries_actions=["android.intent.action.VIEW"],
        queries_authorities=["com.target.provider"],
    )
    matches = evaluate_probe_reuse(q_req, [zero_29, permbox_29])
    assert len(matches) == 1  # permbox rejected for zero-perm request!
    assert matches[0][0]["package_name"] == "dev.catdroid.agent"
    assert matches[0][1] == "queries_skipped_for_target_sdk_le_29"

    # Zero-perm request NEVER reuses high-perm probe
    assert evaluate_probe_reuse(ManifestSpec(target_sdk=29), [permbox_29, normal_29]) == []

    # Normal perm request prefers minimal covering probe (normal_29 has fewer extras than permbox_29)
    net_req = ManifestSpec(
        package_name="dev.catdroid.agent.net",
        target_sdk=29,
        permissions=["android.permission.INTERNET"],
    )
    net_matches = evaluate_probe_reuse(net_req, [permbox_29, normal_29])
    assert [m[0]["package_name"] for m in net_matches] == [
        "dev.catdroid.agent.normal_all",
        "dev.catdroid.agent.permbox",
    ]

    # Exact match returns exact_probe_match
    exact_matches = evaluate_probe_reuse(ManifestSpec(target_sdk=29), [zero_29])
    assert exact_matches[0][1] == "exact_probe_match"

    # Custom spoofed package NEVER reuses dev.catdroid.agent
    assert evaluate_probe_reuse(
        ManifestSpec(package_name="com.spoof.trusted", target_sdk=29),
        [zero_29],
    ) == []

    # Explicit package_pinned forbids matching a different package name
    assert evaluate_probe_reuse(
        ManifestSpec(package_name="dev.catdroid.agent.pinned", target_sdk=29),
        [zero_29],
        package_pinned=True,
    ) == []

    # Explicit target_sdk=35 NEVER reuses target_sdk=29 probe
    assert evaluate_probe_reuse(
        ManifestSpec(target_sdk=35),
        [zero_29],
    ) == []

    # target_sdk=35 with un-covered <queries> does NOT reuse
    sdk35_cand = _cand("dev.catdroid.agent", target_sdk=35, permissions=[])
    assert evaluate_probe_reuse(
        ManifestSpec(target_sdk=35, queries_packages=["com.target.app"]),
        [sdk35_cand],
    ) == []

    # Incompatible activity_filters, receiver_filters, meta_data, custom_permissions, sink_authority
    assert evaluate_probe_reuse(
        ManifestSpec(target_sdk=29, activity_filters=[IntentFilterSpec(actions=["com.a.ACT"])]),
        [zero_29],
    ) == []
    assert evaluate_probe_reuse(
        ManifestSpec(target_sdk=29, receiver_filters=[IntentFilterSpec(actions=["com.a.RCV"])]),
        [zero_29],
    ) == []
    assert evaluate_probe_reuse(
        ManifestSpec(target_sdk=29, meta_data=[MetaDataSpec(name="k", value="v")]),
        [zero_29],
    ) == []
    assert evaluate_probe_reuse(
        ManifestSpec(target_sdk=29, custom_permissions=[CustomPermissionSpec(name="com.x.PERM")]),
        [zero_29],
    ) == []
    assert evaluate_probe_reuse(
        ManifestSpec(target_sdk=29, sink_authority="com.custom.sink"),
        [zero_29],
    ) == []

    # Candidate synced from device with resolver intent filter must NOT satisfy empty-filter request
    filtered_cand = _cand(
        "dev.catdroid.agent",
        target_sdk=29,
        synced_from_device=True,
        resolver_components={
            "activities": [
                {
                    "component": "dev.catdroid.agent/dev.catdroid.agent.sink.ProbeActivity",
                    "intent_filters": [{"actions": ["com.x.HIJACK"]}],
                }
            ]
        },
    )
    assert evaluate_probe_reuse(ManifestSpec(target_sdk=29), [filtered_cand]) == []

    # Authoritative zero-perm targetSdk=29 probe with an OS-synthesized additive permission
    # still satisfies zero-perm reuse (declared manifest_spec.permissions == []).
    os_added_cand = _cand(
        "dev.catdroid.agent",
        target_sdk=29,
        permissions=["android.permission.ACCESS_LOCAL_NETWORK"],
        manifest_spec={
            "package_name": "dev.catdroid.agent",
            "target_sdk": 29,
            "min_sdk": 29,
            "permissions": [],
        },
        synced_from_device=False,
    )
    os_added_matches = evaluate_probe_reuse(ManifestSpec(target_sdk=29), [os_added_cand])
    assert len(os_added_matches) == 1
    assert os_added_matches[0][1] == "exact_probe_match"


def test_session_spawn_reuses_online_probe_falls_through_offline_and_preserves_shared_alias(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    st_path = tmp_path / "state.json"
    monkeypatch.setattr("catdroid.sdk.session.state.state_file_path", lambda: st_path)

    build_calls: list[str] = []
    install_calls: list[str] = []
    uninstall_calls: list[str] = []
    ping_attempts: list[str] = []

    monkeypatch.setattr(
        "catdroid.sdk.session.build_probe_apk",
        lambda spec, fresh_key=False: build_calls.append(spec.package_name) or (b"apk", {"package_name": spec.package_name, "target_sdk": spec.target_sdk, "permissions": list(spec.permissions), "manifest_spec": spec.model_dump()}),
    )

    class _FakeAgent:
        def __init__(self, adb: Any, pkg: str) -> None:
            self.pkg = pkg

        def request(self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
            ping_attempts.append(self.pkg)
            if self.pkg == "dev.catdroid.agent":
                raise ProtocolError("ERR_AGENT_UNREACHABLE", "offline")
            return {"ok": True, "outcome": "allowed", "data": {"pong": True, "pkg": self.pkg}}

        def close(self) -> None:
            pass

    monkeypatch.setattr("catdroid.sdk.session.AgentClient", _FakeAgent)

    cand_offline = _cand(
        "dev.catdroid.agent",
        alias="default",
        target_sdk=29,
        permissions=["android.permission.INTERNET"],
    )
    cand_online = _cand(
        "dev.catdroid.agent.net",
        alias="net",
        target_sdk=29,
        permissions=["android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"],
    )
    state.record_spawn("SER1", "default", cand_offline, path=st_path)
    state.record_spawn("SER1", "net", cand_online, path=st_path)

    class _FakeAdb:
        serial = "SER1"
        user_id = None

        def reconcile_probes(self, *, persist: bool = True) -> list[dict[str, Any]]:
            return [cand_offline, cand_online]

        def install_apk(self, apk: Any, **kwargs: Any) -> dict[str, Any]:
            install_calls.append(str(kwargs.get("package_name")))
            return {"installed": True}

        def uninstall(self, pkg: str) -> dict[str, Any]:
            uninstall_calls.append(pkg)
            return {"package_name": pkg, "uninstalled": True}

        def remove_forward_for_socket(self, sock: str) -> int:
            return 0

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = _FakeAdb()  # type: ignore[assignment]
    sess.serial = "SER1"
    sess.alias = "default"
    sess.user_id = None
    sess.pkg = "dev.catdroid.agent"
    sess.timeout_s = 5.0
    sess.agent = _FakeAgent(sess.adb, sess.pkg)  # type: ignore[assignment]

    req = ManifestSpec(
        package_name="dev.catdroid.agent.hunt1",
        target_sdk=29,
        permissions=["android.permission.INTERNET"],
        queries_packages=["com.target.app"],
    )
    res = sess.spawn(req, alias="hunt1")
    assert res["ok"] is True
    assert res["reused"] is True
    assert res["reused_reason"] == "queries_skipped_for_target_sdk_le_29"
    assert res["reused_package"] == "dev.catdroid.agent.net"
    assert res["reused_from_alias"] == "net"
    assert res["install"]["installed"] is False
    assert build_calls == []
    assert install_calls == []
    assert ping_attempts == ["dev.catdroid.agent", "dev.catdroid.agent.net"]

    # Both original alias 'net' and reused alias 'hunt1' coexist in state.json
    assert sorted(state.aliases_for_package("SER1", "dev.catdroid.agent.net", path=st_path)) == ["hunt1", "net"]

    # despawn(alias="hunt1") removes only alias without uninstalling the shared probe
    despawn_res = sess.despawn(alias="hunt1")
    assert despawn_res["uninstall"]["skipped_shared_probe"] is True
    assert despawn_res["uninstall"]["uninstalled"] is False
    assert uninstall_calls == []
    assert state.aliases_for_package("SER1", "dev.catdroid.agent.net", path=st_path) == ["net"]

    # force_reinstall=True and fresh_key=True bypass Reuse-First
    r_force = sess.spawn(req, alias="hunt1", force_reinstall=True)
    assert r_force["reused"] is False
    assert install_calls == ["dev.catdroid.agent.hunt1"]

    req2 = req.model_copy(update={"package_name": "dev.catdroid.agent.hunt2"})
    r_fresh = sess.spawn(req2, alias="hunt2", fresh_key=True)
    assert r_fresh["reused"] is False
    assert install_calls == ["dev.catdroid.agent.hunt1", "dev.catdroid.agent.hunt2"]


# ---------------------------------------------------------------------------
# 3. Device-level ERR_INSTALL_REQUIRES_AUTH circuit breaker
# ---------------------------------------------------------------------------


def test_install_auth_cooldown_blocks_concurrent_installs_and_scopes_by_serial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now_box = {"t": 1000.0}
    monkeypatch.setattr("catdroid.adb.install_guard.time.time", lambda: now_box["t"])

    entry = install_guard.record_auth_failure(
        "DEV_A",
        reason="CAPTCHA required",
        activity="com.example/.VerifyActivity",
        package_name="dev.catdroid.agent",
        was_installed=False,
    )
    assert entry is not None
    assert install_guard.get_active_cooldown("DEV_A") is not None
    assert install_guard.get_active_cooldown("DEV_B") is None

    client_a = AdbClient(serial="DEV_A", adb_path="/usr/bin/adb")
    popen_calls: list[Any] = []
    monkeypatch.setattr(client_a.inventory, "sdk_int", lambda: 36)
    monkeypatch.setattr(client_a.inventory, "is_package_installed", lambda _p: False)
    monkeypatch.setattr(
        client_a.inventory,
        "detect_installed_probes",
        lambda: [_cand("dev.catdroid.agent.permbox", alias="permbox", target_sdk=29, permissions=["android.permission.INTERNET"])],
    )
    monkeypatch.setattr(
        "catdroid.adb.installer.subprocess.Popen",
        lambda *a, **k: popen_calls.append(a) or (_ for _ in ()).throw(AssertionError("must not invoke adb install")),
    )
    monkeypatch.setattr(
        client_a.transport,
        "run",
        lambda args, timeout=20.0: (_ for _ in ()).throw(AssertionError("must not run adb install"))
        if args and args[0] == "install"
        else subprocess.CompletedProcess(args, 0, "", ""),
    )

    errors: list[AdbError] = []
    err_lock = threading.Lock()

    def _worker() -> None:
        try:
            client_a.install_apk(b"apk", package_name="dev.catdroid.agent", auto_confirm=False)
        except AdbError as exc:
            with err_lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(errors) == 5
    assert popen_calls == []
    for exc in errors:
        assert exc.code == "ERR_INSTALL_AUTH_COOLDOWN"
        assert exc.details["remaining_cooldown_s"] == 600.0
        assert exc.details["installed_probes"][0]["package_name"] == "dev.catdroid.agent.permbox"

    # CATDROID_INSTALL_AUTH_COOLDOWN_S=0 disables the breaker
    monkeypatch.setenv("CATDROID_INSTALL_AUTH_COOLDOWN_S", "0")
    assert install_guard.get_active_cooldown("DEV_A") is None
    monkeypatch.delenv("CATDROID_INSTALL_AUTH_COOLDOWN_S")

    # Advancing time past 600s expires the cooldown and lets DEV_A install again
    now_box["t"] = 1601.0
    assert install_guard.get_active_cooldown("DEV_A") is None


def test_install_apk_auth_error_records_cooldown_and_clears_on_manual_install(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now_box = {"t": 2000.0}
    monkeypatch.setattr("catdroid.adb.install_guard.time.time", lambda: now_box["t"])
    client = AdbClient(serial="DEV_AUTH", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 36)
    monkeypatch.setattr(client.lockscreen, "is_screen_locked", lambda: False)
    monkeypatch.setattr(client.inventory, "is_package_installed", lambda _p: False)
    monkeypatch.setattr(
        "catdroid.adb.installer.try_auto_confirm_once",
        lambda *a, **k: {"status": "auth_required", "activity": "com.x/.Auth", "reason": "Account verification"},
    )

    class _SlowPopen:
        def __init__(self, *a: Any, **k: Any) -> None:
            self.alive = True

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            if self.alive:
                raise subprocess.TimeoutExpired("adb", timeout or 0.5)
            return "", ""

        def poll(self) -> int | None:
            return None if self.alive else -9

        def kill(self) -> None:
            self.alive = False

    ticks = iter([0.0, 0.9, 1.0, 2.0])
    monkeypatch.setattr("catdroid.adb.installer.subprocess.Popen", _SlowPopen)
    monkeypatch.setattr("catdroid.adb.installer.time.monotonic", lambda: next(ticks, 5.0))

    with pytest.raises(AdbError) as exc1:
        client.install_apk(b"apk", package_name="dev.catdroid.agent", auto_confirm=True)
    assert exc1.value.code == "ERR_INSTALL_REQUIRES_AUTH"
    assert exc1.value.details["cooldown_s"] == 600.0

    # User installs dev.catdroid.agent manually -> next check clears cooldown automatically
    monkeypatch.setattr(client.inventory, "is_package_installed", lambda p: p == "dev.catdroid.agent")
    monkeypatch.setattr(client.inventory, "reconcile_probes", lambda persist=True: [])
    monkeypatch.setattr(
        client.transport,
        "run",
        lambda args, timeout=20.0: subprocess.CompletedProcess(args, 0, "Success\n", ""),
    )
    res = client.install_apk(b"apk", package_name="dev.catdroid.agent", auto_confirm=False)
    assert res["installed"] is True
    assert install_guard.get_active_cooldown("DEV_AUTH") is None


# ---------------------------------------------------------------------------
# 4. catdroid_perm hot operations + auto_morph circuit breaker & env guard
# ---------------------------------------------------------------------------


def test_perm_blocks_auto_morph_during_cooldown_and_env_while_allowing_hot_ops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    box: dict[str, Any] = {
        "declared": ["android.permission.CAMERA", "android.permission.INTERNET"],
        "granted": ["android.permission.INTERNET"],
        "spawns": 0,
        "uninstalls": 0,
    }

    class _Adb:
        serial = "SER_PERM"

        def is_package_installed(self, pkg: str) -> bool:
            return True

        def appops_get(self, pkg: str) -> dict[str, str]:
            return {}

        def pm_grant(self, pkg: str, perm: str) -> dict[str, Any]:
            if perm not in box["granted"]:
                box["granted"].append(perm)
            return {"permission": perm, "ok": True, "status": "granted", "raw": ""}

        def pm_revoke(self, pkg: str, perm: str) -> dict[str, Any]:
            if perm == "android.permission.INTERNET":
                return {"permission": perm, "ok": False, "status": "not_changeable", "raw": "not changeable"}
            if perm in box["granted"]:
                box["granted"].remove(perm)
            return {"permission": perm, "ok": True, "status": "revoked", "raw": ""}

        def uninstall(self, pkg: str) -> dict[str, Any]:
            box["uninstalls"] += 1
            return {"package_name": pkg, "uninstalled": True}

        def detect_installed_probes(self) -> list[dict[str, Any]]:
            return [
                _cand(
                    "dev.catdroid.agent.permbox",
                    alias="permbox",
                    target_sdk=29,
                    permissions=["android.permission.RECORD_AUDIO", "android.permission.INTERNET"],
                )
            ]

    class _Agent:
        def request(self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "pid": 1,
                "epoch": "e1",
                "data": {
                    "requested_permissions": list(box["declared"]),
                    "granted_permissions": list(box["granted"]),
                },
            }

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = _Adb()  # type: ignore[assignment]
    sess.serial = "SER_PERM"
    sess.alias = "default"
    sess.user_id = None
    sess.pkg = "dev.catdroid.agent"
    sess.timeout_s = 5.0
    sess.agent = _Agent()  # type: ignore[assignment]
    sess.spawn = lambda *a, **k: box.__setitem__("spawns", box["spawns"] + 1)  # type: ignore[method-assign]

    # Active cooldown allows hot grant/revoke for already-declared permissions
    install_guard.record_auth_failure("SER_PERM", reason="auth UI")
    g_hot = sess.perm_grant(["CAMERA"])
    assert g_hot["data"]["morphed"] is False
    assert "android.permission.CAMERA" in g_hot["data"]["granted"]
    r_hot = sess.perm_revoke(["CAMERA"])
    assert r_hot["data"]["morphed"] is False

    # Undeclared/non-revocable ops fail cleanly without uninstall/spawn during cooldown
    for call in (
        lambda: sess.perm_grant(["RECORD_AUDIO"]),
        lambda: sess.perm_revoke(["INTERNET"]),
        lambda: sess.perm_set(["RECORD_AUDIO"]),
        lambda: sess.perm_request(["RECORD_AUDIO"]),
    ):
        with pytest.raises(ProtocolError) as exc:
            call()
        assert exc.value.code == "ERR_INSTALL_AUTH_COOLDOWN"
        assert exc.value.details["matching_probes"][0]["package_name"] == "dev.catdroid.agent.permbox" if "RECORD_AUDIO" in str(exc.value.details["missing_permissions"]) else True
    assert box["spawns"] == 0
    assert box["uninstalls"] == 0

    # Independent CATDROID_NO_AUTO_MORPH=1 guard also blocks silent morphs
    install_guard.clear_cooldown("SER_PERM")
    monkeypatch.setenv("CATDROID_NO_AUTO_MORPH", "1")
    with pytest.raises(ProtocolError) as env_exc:
        sess.perm_grant(["RECORD_AUDIO"])
    assert env_exc.value.code == "ERR_AUTO_MORPH_DISABLED"
    assert env_exc.value.details["missing_permissions"] == ["android.permission.RECORD_AUDIO"]
    assert env_exc.value.details["matching_probes"][0]["package_name"] == "dev.catdroid.agent.permbox"
    assert box["spawns"] == 0
    assert box["uninstalls"] == 0


# ---------------------------------------------------------------------------
# 5. State self-healing (reconcile), permbox preset, and generic normal scan
# ---------------------------------------------------------------------------


def test_reconcile_heals_default_alias_after_manual_install_and_prunes_stale(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    st_path = tmp_path / "state.json"
    monkeypatch.setattr("catdroid.adb.inventory.state.state_file_path", lambda: st_path)
    monkeypatch.setattr("catdroid.sdk.session.state.state_file_path", lambda: st_path)

    # Stale state: default points to old targetSdk=37 probe; 'dead' probe was uninstalled
    state.record_spawn(
        "SER_HEAL",
        "default",
        {"package_name": "dev.catdroid.agent.old37", "target_sdk": 37, "min_sdk": 29, "permissions": []},
        path=st_path,
    )
    state.record_spawn(
        "SER_HEAL",
        "dead",
        {"package_name": "dev.catdroid.agent.dead", "target_sdk": 29, "min_sdk": 29, "permissions": []},
        path=st_path,
    )
    install_guard.record_auth_failure(
        "SER_HEAL",
        reason="manual verification",
        package_name="dev.catdroid.agent",
        was_installed=False,
        pending_alias="default",
    )

    client = AdbClient(serial="SER_HEAL", adb_path="/usr/bin/adb")
    dumps = {
        "dev.catdroid.agent": _dumpsys_for("dev.catdroid.agent", target_sdk=29, permissions=[]),
        "dev.catdroid.agent.old37": _dumpsys_for("dev.catdroid.agent.old37", target_sdk=37, permissions=[]),
    }

    def _fake_run(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        if args[:4] == ["shell", "pm", "list", "packages"]:
            return subprocess.CompletedProcess(
                args, 0, "package:dev.catdroid.agent\npackage:dev.catdroid.agent.old37\n", ""
            )
        if args[:3] == ["shell", "dumpsys", "package"]:
            return subprocess.CompletedProcess(args, 0, dumps.get(args[3], ""), "")
        if args[:3] == ["shell", "pm", "path"]:
            pkg = args[-1]
            if pkg in dumps:
                return subprocess.CompletedProcess(args, 0, f"package:/data/app/{pkg}/base.apk\n", "")
            return subprocess.CompletedProcess(args, 1, "", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(client.transport, "run", _fake_run)
    probes = client.reconcile_probes(persist=True)
    by_alias = {p["alias"]: p for p in probes}

    assert "dead" not in by_alias
    assert by_alias["default"]["package_name"] == "dev.catdroid.agent"
    assert by_alias["default"]["target_sdk"] == 29
    assert by_alias["old37"]["package_name"] == "dev.catdroid.agent.old37"
    assert by_alias["old37"]["target_sdk"] == 37
    assert state.resolve_package("SER_HEAL", path=st_path) == "dev.catdroid.agent"
    assert install_guard.get_active_cooldown("SER_HEAL") is None


def test_session_lazy_reconcile_routes_default_to_healed_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    st_path = tmp_path / "state.json"
    monkeypatch.setattr("catdroid.adb.inventory.state.state_file_path", lambda: st_path)
    monkeypatch.setattr("catdroid.sdk.session.state.state_file_path", lambda: st_path)

    # Also verify sync_probe_record preserves manifest_spec when OS adds an implicit permission
    # without changing target_sdk/version_code/last_update_time.
    state.record_spawn(
        "SER_LAZY",
        "kept",
        {
            "package_name": "dev.catdroid.agent.kept",
            "target_sdk": 29,
            "min_sdk": 29,
            "version_code": 1,
            "last_update_time": "2026-12-24 10:00:00",
            "permissions": [],
            "manifest_spec": {
                "package_name": "dev.catdroid.agent.kept",
                "target_sdk": 29,
                "min_sdk": 29,
                "permissions": [],
                "meta_data": [{"name": "catdroid.tag", "value": "keep-me"}],
            },
        },
        path=st_path,
    )
    synced_kept = state.sync_probe_record(
        "SER_LAZY",
        "kept",
        {
            "package_name": "dev.catdroid.agent.kept",
            "exists_on_device": True,
            "target_sdk": 29,
            "min_sdk": 29,
            "version_code": 1,
            "last_update_time": "2026-12-24 10:00:00",
            "permissions": ["android.permission.ACCESS_LOCAL_NETWORK"],
        },
        path=st_path,
    )
    assert synced_kept["synced_from_device"] is False
    assert synced_kept["manifest_spec"]["meta_data"] == [{"name": "catdroid.tag", "value": "keep-me"}]

    # Stale default points to old37 while cooldown is active for dev.catdroid.agent
    state.record_spawn(
        "SER_LAZY",
        "default",
        {"package_name": "dev.catdroid.agent.old37", "target_sdk": 37, "min_sdk": 29, "permissions": []},
        path=st_path,
    )
    install_guard.record_auth_failure(
        "SER_LAZY",
        reason="manual verification",
        package_name="dev.catdroid.agent",
        was_installed=False,
        pending_alias="default",
    )

    dumps = {
        "dev.catdroid.agent": _dumpsys_for("dev.catdroid.agent", target_sdk=29, permissions=[]),
        "dev.catdroid.agent.old37": _dumpsys_for("dev.catdroid.agent.old37", target_sdk=37, permissions=[]),
    }

    class _FakeLazyAdb:
        serial = "SER_LAZY"
        user_id = None

        def __init__(self, serial: str | None = None, user_id: int | None = None) -> None:
            self.serial = serial or "SER_LAZY"
            self.user_id = user_id
            self.real = AdbClient(serial=self.serial, adb_path="/usr/bin/adb")
            monkeypatch.setattr(self.real.transport, "run", self._run)

        def _run(self, args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
            if args[:4] == ["shell", "pm", "list", "packages"]:
                return subprocess.CompletedProcess(
                    args, 0, "package:dev.catdroid.agent\npackage:dev.catdroid.agent.old37\n", ""
                )
            if args[:3] == ["shell", "dumpsys", "package"]:
                return subprocess.CompletedProcess(args, 0, dumps.get(args[3], ""), "")
            if args[:3] == ["shell", "pm", "path"]:
                pkg = args[-1]
                if pkg in dumps:
                    return subprocess.CompletedProcess(args, 0, f"package:/data/app/{pkg}/base.apk\n", "")
                return subprocess.CompletedProcess(args, 1, "", "")
            return subprocess.CompletedProcess(args, 0, "", "")

        def reconcile_probes(self, *, persist: bool = True) -> list[dict[str, Any]]:
            return self.real.reconcile_probes(persist=persist)

    calls: list[tuple[str, str]] = []

    class _FakeLazyAgent:
        def __init__(self, adb: Any, pkg: str) -> None:
            self.pkg = pkg

        def request(self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
            calls.append((self.pkg, op))
            return {"ok": True, "outcome": "allowed", "data": {"pkg": self.pkg}}

        def close(self) -> None:
            pass

    monkeypatch.setattr("catdroid.sdk.session.AdbClient", _FakeLazyAdb)
    monkeypatch.setattr("catdroid.sdk.session.AgentClient", _FakeLazyAgent)

    sess = CatDroidSession(serial="SER_LAZY")
    assert sess.pkg == "dev.catdroid.agent.old37"
    res = sess.env()
    assert res["ok"] is True
    assert sess.pkg == "dev.catdroid.agent"
    assert calls == [("dev.catdroid.agent", "env.info")]
    assert state.resolve_package("SER_LAZY", path=st_path) == "dev.catdroid.agent"
    assert install_guard.get_active_cooldown("SER_LAZY") is None


def test_generic_permission_scanners_permbox_and_normal_all_build_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert is_normal_protection_level("normal") is True
    assert is_normal_protection_level("normal|instant") is True
    assert is_normal_protection_level("0x0") is True
    assert is_normal_protection_level("normal|privileged") is False
    assert is_normal_protection_level("signature|privileged") is False
    assert is_normal_protection_level("dangerous") is False
    assert is_normal_protection_level("internal") is False

    pm_out = (
        "All Permissions:\n"
        "\n"
        "package:android\n"
        "  + permission:android.permission.INTERNET\n"
        "    package:android\n"
        "    protectionLevel:normal\n"
        "  + permission:android.permission.CAMERA\n"
        "    package:android\n"
        "    protectionLevel:dangerous\n"
        "  + permission:com.example.OEM_NORMAL\n"
        "    package:com.example\n"
        "    protectionLevel:normal|instant\n"
        "  + permission:com.example.PRIV_NORM\n"
        "    package:com.example\n"
        "    protectionLevel:normal|privileged\n"
    )
    parsed_pm = parse_pm_list_permissions(pm_out)
    assert [p["name"] for p in parsed_pm if p["is_normal"]] == [
        "android.permission.INTERNET",
        "com.example.OEM_NORMAL",
    ]

    dumpsys_out = (
        "Permissions:\n"
        "  Permission [android.permission.VIBRATE] (1234):\n"
        "    sourcePackage=android\n"
        "    prot=normal\n"
        "  Permission [android.permission.READ_CONTACTS] (5678):\n"
        "    sourcePackage=android\n"
        "    prot=dangerous\n"
        "  Permission [com.example.SIG_NORM] (9999):\n"
        "    sourcePackage=com.example\n"
        "    prot=normal|signature\n"
    )
    parsed_dump = parse_dumpsys_permissions(dumpsys_out)
    assert [p["name"] for p in parsed_dump if p["is_normal"]] == ["android.permission.VIBRATE"]

    # permbox preset contains ONLY standard android.permission.* names
    presets = list_permission_presets()
    assert "permbox" in presets
    assert "normal-aosp" in presets
    assert all(p.startswith("android.permission.") for p in presets["permbox"])
    assert split_dynamic_presets(["network,normal-all", "permbox"]) == (["network", "permbox"], ["normal-all"])

    # Device primary source is dumpsys package permissions (complete on Android 10-17)
    # with fallback to pm list permissions -f when dumpsys fails or is empty.
    synth_perms = [f"android.permission.TEST_NORM_{i:03d}" for i in range(125)]
    synth_dumpsys = "Permissions:\n" + "\n".join(
        f"  Permission [{p}] (1):\n    sourcePackage=android\n    prot=normal" for p in synth_perms
    )
    client = AdbClient(serial="SER_SCAN", adb_path="/usr/bin/adb")
    install_called = {"n": 0}

    def _run_scan(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        if args[:4] == ["shell", "dumpsys", "package", "permissions"]:
            return subprocess.CompletedProcess(args, 0, synth_dumpsys, "")
        if args[:4] == ["shell", "pm", "list", "permissions"]:
            return subprocess.CompletedProcess(args, 0, pm_out, "")
        if args and args[0] == "install":
            install_called["n"] += 1
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(client.transport, "run", _run_scan)
    scanned = client.list_normal_permissions()
    assert len(scanned) == 125

    # Verify fallback when dumpsys package permissions fails
    monkeypatch.setattr(
        client.transport,
        "run",
        lambda args, timeout=20.0: subprocess.CompletedProcess(args, 1, "", "err")
        if args[:4] == ["shell", "dumpsys", "package", "permissions"]
        else subprocess.CompletedProcess(args, 0, pm_out, ""),
    )
    assert client.list_normal_permissions() == [
        "android.permission.INTERNET",
        "com.example.OEM_NORMAL",
    ]

    # Build-only normal-all APK via SDK & CLI (zero adb install)
    monkeypatch.setattr(client.transport, "run", _run_scan)
    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = client
    sess.serial = "SER_SCAN"
    sess.alias = "normal-all"
    sess.user_id = None
    sess.pkg = "dev.catdroid.agent.normal_all"
    sess.timeout_s = 5.0
    sess.agent = None  # type: ignore[assignment]

    out_apk = tmp_path / "normal-all.apk"
    res = sess.build_normal_all_probe(build_only=True, output_path=out_apk)
    assert res["ok"] is True
    assert res["built_only"] is True
    assert res["install"]["installed"] is False
    assert out_apk.is_file()
    assert install_called["n"] == 0

    import zipfile

    with zipfile.ZipFile(out_apk) as zf:
        parsed_manifest = parse_manifest_axml(zf.read("AndroidManifest.xml"))
    assert parsed_manifest["target_sdk"] == 29
    assert len(parsed_manifest["uses_permissions"]) == 125

    # Also verify MCP tools count remains strictly 16 and new actions work
    tools = {t.name for t in asyncio.run(mcp_srv.mcp_server.list_tools())}
    assert len(tools) == 16
    monkeypatch.setattr(mcp_srv, "_session", lambda *a, **k: sess)
    scan_res = mcp_srv.catdroid_perm(action="scan_normal")
    assert scan_res["ok"] is True
    assert scan_res["data"]["count"] == 125

    # Verify CLI --perm-preset normal-all --build-only
    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", lambda **kw: sess)
    cli_apk = tmp_path / "cli-normal-all.apk"
    r_cli = CliRunner().invoke(
        cli_main.app,
        ["spawn", "--alias", "normal-all", "--perm-preset", "normal-all", "--build-only", "--out", str(cli_apk), "--json"],
    )
    assert r_cli.exit_code == 0, r_cli.output
    cli_data = json.loads(r_cli.output)
    assert cli_data["built_only"] is True
    assert cli_apk.is_file()
    assert install_called["n"] == 0


def test_universal_and_normal_all_exclude_install_blocking_and_health_across_sdk_cli_mcp(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """HyperOS ACCESS_ENTERPRISE_API and 200+ health.* perms must be excluded consistently."""
    client = AdbClient(serial="SER_UNIV_FILTER")
    monkeypatch.setattr(
        client.inventory,
        "list_normal_permissions",
        lambda: [
            "android.permission.INTERNET",
            "com.miui.enterprise.permission.ACCESS_ENTERPRISE_API",
            "com.xiaomi.security.permission.ACCESS_XSOF",
        ],
    )
    monkeypatch.setattr(
        client.inventory,
        "list_dangerous_permissions",
        lambda: [
            "android.permission.CAMERA",
            "android.permission.health.READ_STEPS",
            "android.permission.health.WRITE_HEART_RATE",
        ],
    )

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = client
    sess.serial = "SER_UNIV_FILTER"
    sess.alias = "universal"
    sess.user_id = None
    sess.pkg = "dev.catdroid.agent.universal"
    sess.timeout_s = 5.0
    sess.agent = None  # type: ignore[assignment]

    # 1. SDK build_universal_probe
    sdk_res = sess.build_universal_probe(build_only=True, output_path=tmp_path / "sdk_univ.apk")
    sdk_perms = set(sdk_res["apk"]["permissions"])
    assert "com.miui.enterprise.permission.ACCESS_ENTERPRISE_API" not in sdk_perms
    assert not any(p.startswith("android.permission.health.") for p in sdk_perms)
    assert {"android.permission.INTERNET", "android.permission.CAMERA", "com.xiaomi.security.permission.ACCESS_XSOF"} <= sdk_perms

    # 2. SDK build_normal_all_probe
    norm_res = sess.build_normal_all_probe(build_only=True, output_path=tmp_path / "sdk_norm.apk")
    norm_perms = set(norm_res["apk"]["permissions"])
    assert "com.miui.enterprise.permission.ACCESS_ENTERPRISE_API" not in norm_perms
    assert "com.xiaomi.security.permission.ACCESS_XSOF" in norm_perms

    # 3. CLI --perm-preset universal matches SDK (and explicit --perm still passes through)
    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", lambda **kw: sess)
    r_cli = CliRunner().invoke(
        cli_main.app,
        ["spawn", "--alias", "universal", "--perm-preset", "universal", "--build-only", "--out", str(tmp_path / "cli_univ.apk"), "--json"],
    )
    assert r_cli.exit_code == 0, r_cli.output
    cli_perms = set(json.loads(r_cli.output)["apk"]["permissions"])
    assert "com.miui.enterprise.permission.ACCESS_ENTERPRISE_API" not in cli_perms
    assert not any(p.startswith("android.permission.health.") for p in cli_perms)
    assert "android.permission.CAMERA" in cli_perms

    r_explicit = CliRunner().invoke(
        cli_main.app,
        [
            "spawn", "--alias", "explicit_ent", "--perm-preset", "normal-all",
            "--perm", "com.miui.enterprise.permission.ACCESS_ENTERPRISE_API",
            "--build-only", "--out", str(tmp_path / "explicit.apk"), "--json",
        ],
    )
    assert r_explicit.exit_code == 0, r_explicit.output
    assert "com.miui.enterprise.permission.ACCESS_ENTERPRISE_API" in json.loads(r_explicit.output)["apk"]["permissions"]

    # 4. MCP catdroid_spawn(perm_presets=["universal"]) matches SDK
    monkeypatch.setattr(mcp_srv, "CatDroidSession", lambda **kw: sess)
    mcp_res = mcp_srv.catdroid_spawn(
        action="spawn",
        alias="universal",
        perm_presets=["universal"],
        build_only=True,
        output_path=str(tmp_path / "mcp_univ.apk"),
    )
    assert mcp_res["ok"] is True
    mcp_perms = set(mcp_res["apk"]["permissions"])
    assert "com.miui.enterprise.permission.ACCESS_ENTERPRISE_API" not in mcp_perms
    assert not any(p.startswith("android.permission.health.") for p in mcp_perms)
    assert "android.permission.CAMERA" in mcp_perms


def test_inspect_installed_probe_ignores_implicit_ungranted_post_notifications_on_sdk29(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Android 13+ implicitly injects ungranted POST_NOTIFICATIONS on targetSdk<=32 zero-perm APKs."""
    client = AdbClient(serial="SER_IMPLICIT_PN")

    dumpsys_ungranted_29 = (
        _dumpsys_for(
            "dev.catdroid.agent.provq1",
            target_sdk=29,
            permissions=["android.permission.POST_NOTIFICATIONS"],
        )
        + "      runtime permissions:\n"
        + "        android.permission.POST_NOTIFICATIONS: granted=false, flags=[ USER_SENSITIVE_WHEN_DENIED]\n"
    )
    monkeypatch.setattr(client.inventory, "dumpsys_package", lambda pkg: dumpsys_ungranted_29)
    live = client.inspect_installed_probe("dev.catdroid.agent.provq1")
    assert live["permissions"] == []
    # Reconciled candidate must now be reusable for zero-perm targetSdk=29 requests!
    reconciled_cand = {**live, "alias": "provq1", "installed": True, "synced_from_device": True}
    matches = evaluate_probe_reuse(ManifestSpec(package_name="dev.catdroid.agent.newzero", target_sdk=29), [reconciled_cand])
    assert len(matches) == 1
    assert matches[0][0]["package_name"] == "dev.catdroid.agent.provq1"

    # Granted POST_NOTIFICATIONS must NOT be stripped!
    dumpsys_granted_29 = (
        _dumpsys_for(
            "dev.catdroid.agent.pn_granted",
            target_sdk=29,
            permissions=["android.permission.POST_NOTIFICATIONS"],
        )
        + "      runtime permissions:\n"
        + "        android.permission.POST_NOTIFICATIONS: granted=true, flags=[ USER_SET]\n"
    )
    monkeypatch.setattr(client.inventory, "dumpsys_package", lambda pkg: dumpsys_granted_29)
    assert client.inspect_installed_probe("dev.catdroid.agent.pn_granted")["permissions"] == [
        "android.permission.POST_NOTIFICATIONS"
    ]

    # targetSdk=35 never gets implicit POST_NOTIFICATIONS, so it must NOT be stripped!
    dumpsys_35 = (
        _dumpsys_for(
            "dev.catdroid.agent.pn35",
            target_sdk=35,
            permissions=["android.permission.POST_NOTIFICATIONS"],
        )
        + "      runtime permissions:\n"
        + "        android.permission.POST_NOTIFICATIONS: granted=false, flags=[ USER_SENSITIVE_WHEN_DENIED]\n"
    )
    monkeypatch.setattr(client.inventory, "dumpsys_package", lambda pkg: dumpsys_35)
    assert client.inspect_installed_probe("dev.catdroid.agent.pn35")["permissions"] == [
        "android.permission.POST_NOTIFICATIONS"
    ]


def test_install_conflict_refuses_to_uninstall_real_non_catdroid_app(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """P0 safety boundary: reinstall_on_conflict=True must NEVER uninstall a real user app."""
    client = AdbClient(serial="SER_REAL_APP_GUARD")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)
    monkeypatch.setattr(client.lockscreen, "resolve_unlock_pin_file", lambda: None)

    uninstall_calls: list[str] = []
    monkeypatch.setattr(
        client.installer,
        "uninstall",
        lambda pkg: (uninstall_calls.append(pkg), {"uninstalled": True})[1],
    )
    monkeypatch.setattr(
        client.installer,
        "_run_install_command",
        lambda *a, **k: (1, "", "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: signatures do not match]", []),
    )
    # Real app (no BootstrapProvider)
    monkeypatch.setattr(
        client.inventory,
        "inspect_installed_probe",
        lambda pkg: {"package_name": pkg, "exists_on_device": True, "is_catdroid_probe": False},
    )

    dummy_apk = tmp_path / "spoof.apk"
    dummy_apk.write_bytes(b"PK\x03\x04")

    with pytest.raises(AdbError) as exc_info:
        client.install_apk(
            dummy_apk,
            package_name="com.tencent.mm",
            reinstall_on_conflict=True,
            probe_only_conflict_uninstall=True,
        )
    assert exc_info.value.code == "ERR_INSTALL_CONFLICT_REAL_APP"
    assert uninstall_calls == []

    # Already-installed CatDroid probe under a custom pkg IS still safe to replace on conflict
    monkeypatch.setattr(
        client.inventory,
        "inspect_installed_probe",
        lambda pkg: {"package_name": pkg, "exists_on_device": True, "is_catdroid_probe": True},
    )
    seq = iter(
        [
            (1, "", "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: signatures do not match]", []),
            (0, "Success", "", []),
        ]
    )
    monkeypatch.setattr(client.installer, "_run_install_command", lambda *a, **k: next(seq))
    res = client.install_apk(
        dummy_apk,
        package_name="com.example.empty_slot",
        reinstall_on_conflict=True,
        probe_only_conflict_uninstall=True,
    )
    assert res["installed"] is True
    assert res["reinstalled_after_conflict"] is True
    assert uninstall_calls == ["com.example.empty_slot"]
