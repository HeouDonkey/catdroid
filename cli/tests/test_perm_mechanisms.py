"""Unit tests for zero-reinstall permission ON/OFF mechanisms (ADB + Agent revoke_self + reset)."""

from __future__ import annotations

import asyncio
import json
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.adb import (
    AdbClient,
    is_dangerous_protection_level,
    parse_dumpsys_permissions,
    parse_dumpsys_runtime_permissions,
    try_auto_confirm_once,
)
from catdroid.cli import main as cli_main
from catdroid.mcp import server as mcp_srv
from catdroid.sdk import CatDroidSession
from catdroid.spawn import parse_manifest_axml, split_dynamic_presets


def _make_self_revoke_session(
    *,
    declared: list[str],
    granted: list[str],
    dangerous_list: list[str] | None = None,
    device_sdk: int = 35,
    shell_denied_revoke: bool = True,
    kill_exits: bool = True,
    revoke_self_effective: bool = True,
    pre_exit_one_time_delay_polls: int = 1,
    post_exit_revoke_delay_polls: int = 1,
) -> tuple[CatDroidSession, dict[str, Any]]:
    box: dict[str, Any] = {
        "declared": list(declared),
        "granted": list(granted),
        "appops": {},
        "pid": 1001,
        "exited": False,
        "scheduled": [],
        "pre_exit_polls": 0,
        "post_exit_polls": 0,
        "one_time_marked": False,
        "events": [],
        "revoke_self_calls": [],
        "revoke_self_params": [],
        "perm_exit_calls": 0,
        "uninstalls": 0,
        "spawns": 0,
        "force_stops": 0,
        "pidof_polls": 0,
        "closed": 0,
        "invalidated": 0,
    }

    def _finish_revoke() -> None:
        if revoke_self_effective and box["scheduled"]:
            for p in list(box["scheduled"]):
                if p in box["granted"]:
                    box["granted"].remove(p)
            box["scheduled"] = []
            box["one_time_marked"] = False
            box["pid"] += 1

    class _FakeAdb:
        serial = "SER_MECH"

        def is_package_installed(self, pkg: str) -> bool:
            return True

        def sdk_int(self) -> int:
            return device_sdk

        def appops_get(self, pkg: str) -> dict[str, str]:
            return dict(box["appops"])

        def appops_set(self, pkg: str, op: str, mode: str = "allow") -> dict[str, Any]:
            box["appops"][op] = mode
            return {"op": op, "mode": mode, "ok": True, "raw": ""}

        def list_dangerous_permissions(self) -> list[str]:
            return list(dangerous_list or [])

        def pm_grant(self, pkg: str, perm: str) -> dict[str, Any]:
            if perm not in box["granted"]:
                box["granted"].append(perm)
            return {"permission": perm, "ok": True, "status": "granted", "raw": ""}

        def pm_revoke(self, pkg: str, perm: str) -> dict[str, Any]:
            if perm == "android.permission.INTERNET":
                return {"permission": perm, "ok": False, "status": "not_changeable", "raw": "not changeable"}
            if shell_denied_revoke:
                return {
                    "permission": perm,
                    "ok": False,
                    "status": "shell_denied",
                    "raw": "REVOKE_RUNTIME_PERMISSIONS denied",
                }
            if perm in box["granted"]:
                box["granted"].remove(perm)
            return {"permission": perm, "ok": True, "status": "revoked", "raw": ""}

        def get_runtime_permissions(self, pkg: str) -> dict[str, dict[str, Any]]:
            if not box["exited"] and box["force_stops"] == 0:
                box["pre_exit_polls"] += 1
                if box["scheduled"] and box["pre_exit_polls"] > pre_exit_one_time_delay_polls:
                    box["one_time_marked"] = True
                    box["events"].append("rt_one_time")
                else:
                    box["events"].append("rt_pre_wait")
                out: dict[str, dict[str, Any]] = {}
                for p in box["declared"]:
                    is_g = p in box["granted"]
                    flags = ["USER_SET"] if is_g else []
                    if is_g and box["one_time_marked"] and p in box["scheduled"]:
                        flags.append("ONE_TIME")
                    out[p] = {"granted": is_g, "flags": flags}
                return out

            box["post_exit_polls"] += 1
            if box["post_exit_polls"] > post_exit_revoke_delay_polls:
                _finish_revoke()
                box["events"].append("rt_revoked")
            else:
                box["events"].append("rt_post_wait")
            return {
                p: {"granted": p in box["granted"], "flags": []}
                for p in box["declared"]
            }

        def pidof(self, pkg: str) -> int | None:
            box["pidof_polls"] += 1
            if box["exited"] or box["force_stops"] > 0:
                return None
            return box["pid"]

        def force_stop(self, pkg: str) -> bool:
            box["force_stops"] += 1
            box["exited"] = True
            box["events"].append("force_stop")
            return True

        def invalidate_forward_cache(self, sock: str | None = None) -> None:
            box["invalidated"] += 1

        def uninstall(self, pkg: str) -> dict[str, Any]:
            box["uninstalls"] += 1
            return {"package_name": pkg, "uninstalled": True}

    class _FakeAgent:
        def close(self) -> None:
            box["closed"] += 1
            box["events"].append("agent_close")

        def request(self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
            if op == "env.info":
                box["events"].append("env.info")
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": box["pid"],
                    "epoch": f"ep_{box['pid']}",
                    "data": {
                        "requested_permissions": list(box["declared"]),
                        "granted_permissions": list(box["granted"]),
                        "device": {"sdk_int": device_sdk},
                        "special_permissions_effective": {
                            "android.permission.SYSTEM_ALERT_WINDOW": box["appops"].get("SYSTEM_ALERT_WINDOW") == "allow",
                        },
                    },
                }
            if op == "perm.revoke_self":
                req_params = dict(params or {})
                req_perms = list(req_params.get("permissions") or [])
                box["revoke_self_calls"].append(req_perms)
                box["revoke_self_params"].append(req_params)
                box["events"].append("perm.revoke_self")
                if device_sdk < 33:
                    return {
                        "ok": True,
                        "outcome": "denied",
                        "pid": box["pid"],
                        "data": {"scheduled": []},
                        "error": {"code": "ERR_API_TOO_LOW"},
                    }
                to_revoke = [p for p in req_perms if p in box["granted"]]
                box["scheduled"] = list(to_revoke)
                box["exited"] = False
                box["pre_exit_polls"] = 0
                box["post_exit_polls"] = 0
                box["one_time_marked"] = False
                exit_after_ms = int(req_params.get("exit_after_ms", 0))
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": 1001,
                    "data": {
                        "pid": 1001,
                        "scheduled": to_revoke,
                        "exit_after_ms": exit_after_ms,
                        "will_exit": exit_after_ms > 0 and bool(to_revoke),
                    },
                }
            if op == "perm.exit":
                box["perm_exit_calls"] += 1
                box["events"].append("perm.exit")
                if kill_exits:
                    box["exited"] = True
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": box["pid"],
                    "data": {"pid": box["pid"], "exiting": True, "exit_after_ms": 30},
                }
            raise AssertionError(f"Unexpected op: {op}")

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = _FakeAdb()  # type: ignore[assignment]
    sess.serial = "SER_MECH"
    sess.alias = "universal"
    sess.user_id = None
    sess.pkg = "dev.catdroid.agent.universal"
    sess.timeout_s = 5.0
    sess.agent = _FakeAgent()  # type: ignore[assignment]
    sess.spawn = lambda *a, **k: box.__setitem__("spawns", box["spawns"] + 1)  # type: ignore[method-assign]
    return sess, box


def test_parse_dumpsys_runtime_permissions_flags_and_users() -> None:
    sample = (
        "Package [dev.catdroid.agent.universal] (abc123):\n"
        "  requested permissions:\n"
        "    android.permission.CAMERA\n"
        "    android.permission.READ_CONTACTS\n"
        "  User 0: ceDataInode=1 installed=true stopped=true\n"
        "    runtime permissions:\n"
        "      android.permission.CAMERA: granted=true, flags=[ USER_SET|USER_SENSITIVE_WHEN_GRANTED|ONE_TIME]\n"
        "      android.permission.READ_CONTACTS: granted=false, flags=[ ]\n"
        "      android.permission.POST_NOTIFICATIONS: granted=false\n"
        "  User 10: ceDataInode=2 installed=true\n"
        "    runtime permissions:\n"
        "      android.permission.CAMERA: granted=false, flags=[ USER_SENSITIVE_WHEN_DENIED]\n"
        "Queries:\n"
        "  queryable via interaction:\n"
        "    User 0:\n"
        "      runtime permissions:\n"
        "        android.permission.FAKE_QUERY_PERM: granted=true, flags=[ ONE_TIME]\n"
        "Dexopt state:\n"
        "  [dev.catdroid.agent.universal]\n"
    )
    u0 = parse_dumpsys_runtime_permissions(sample)
    assert u0 == {
        "android.permission.CAMERA": {
            "granted": True,
            "flags": ["USER_SET", "USER_SENSITIVE_WHEN_GRANTED", "ONE_TIME"],
        },
        "android.permission.READ_CONTACTS": {"granted": False, "flags": []},
        "android.permission.POST_NOTIFICATIONS": {"granted": False, "flags": []},
    }
    assert "android.permission.FAKE_QUERY_PERM" not in u0

    u10 = parse_dumpsys_runtime_permissions(sample, user_id=10)
    assert u10 == {
        "android.permission.CAMERA": {
            "granted": False,
            "flags": ["USER_SENSITIVE_WHEN_DENIED"],
        }
    }
    assert parse_dumpsys_runtime_permissions(sample, user_id=99) == {}


def test_revoke_self_on_shell_denied_api33_plus_without_reinstall(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("catdroid.sdk._perm.time.sleep", lambda _s: None)
    sess, box = _make_self_revoke_session(
        declared=["android.permission.INTERNET", "android.permission.CAMERA", "android.permission.READ_CONTACTS"],
        granted=["android.permission.INTERNET", "android.permission.CAMERA", "android.permission.READ_CONTACTS"],
        device_sdk=37,
        shell_denied_revoke=True,
    )
    res = sess.perm_revoke(["CAMERA"], auto_morph=False)
    assert res["ok"] is True
    assert res["outcome"] == "allowed"
    assert res["data"]["morphed"] is False
    assert res["data"]["actions"]["revoked"] == ["android.permission.CAMERA"]
    assert res["data"]["actions"]["revoked_via_self_kill"] == ["android.permission.CAMERA"]
    assert res["data"]["actions"]["requires_reinstall"] == []
    assert res["data"]["actions"]["self_revoke"]["one_time_observed"] is True
    assert res["data"]["actions"]["self_revoke"]["old_pid"] == 1001
    assert res["data"]["actions"]["self_revoke"]["new_pid"] == 1002
    assert "android.permission.CAMERA" not in res["data"]["granted"]
    assert "android.permission.READ_CONTACTS" in res["data"]["granted"]
    assert box["revoke_self_calls"] == [["android.permission.CAMERA"]]
    assert box["revoke_self_params"][0]["exit_after_ms"] == 0
    assert box["perm_exit_calls"] == 1
    assert box["force_stops"] == 0
    assert box["closed"] == 1
    assert box["invalidated"] == 1
    assert box["uninstalls"] == 0
    assert box["spawns"] == 0

    events = box["events"]
    idx_rev = events.index("perm.revoke_self")
    idx_ot = events.index("rt_one_time")
    idx_exit = events.index("perm.exit")
    idx_revoked = events.index("rt_revoked")
    idx_post_env = events.index("env.info", idx_revoked)
    assert idx_rev < idx_ot < idx_exit < idx_revoked < idx_post_env


def test_revoke_self_falls_back_to_force_stop_when_pid_lingers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = {"t": 0.0}

    def _fake_mono() -> float:
        clock["t"] += 0.5
        return clock["t"]

    monkeypatch.setattr("catdroid.sdk._perm.time.sleep", lambda _s: None)
    monkeypatch.setattr("catdroid.sdk._perm.time.monotonic", _fake_mono)
    sess, box = _make_self_revoke_session(
        declared=["android.permission.CAMERA"],
        granted=["android.permission.CAMERA"],
        device_sdk=34,
        shell_denied_revoke=True,
        kill_exits=False,
    )
    res = sess._revoke_via_self_kill(["android.permission.CAMERA"], device_sdk=34, old_pid=1001)
    assert res["supported"] is True
    assert res["one_time_observed"] is True
    assert res["revoked"] == ["android.permission.CAMERA"]
    assert box["perm_exit_calls"] == 1
    assert box["force_stops"] == 1
    assert box["events"].index("rt_one_time") < box["events"].index("perm.exit") < box["events"].index("force_stop")


def test_pm_revoke_closes_keepalive_socket_proactively(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("catdroid.sdk._perm.time.sleep", lambda _s: None)
    sess, box = _make_self_revoke_session(
        declared=["android.permission.CAMERA"],
        granted=["android.permission.CAMERA"],
        device_sdk=37,
        shell_denied_revoke=False,
    )
    res = sess.perm_revoke(["CAMERA"], auto_morph=False)
    assert res["outcome"] == "allowed"
    assert res["data"]["actions"]["revoked"] == ["android.permission.CAMERA"]
    assert box["closed"] == 1


def test_perm_reset_clears_dangerous_and_appops_keeps_normal_and_zero_reinstall(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("catdroid.sdk._perm.time.sleep", lambda _s: None)
    sess, box = _make_self_revoke_session(
        declared=[
            "android.permission.INTERNET",
            "android.permission.CAMERA",
            "android.permission.SYSTEM_ALERT_WINDOW",
        ],
        granted=["android.permission.INTERNET", "android.permission.CAMERA"],
        dangerous_list=["android.permission.CAMERA"],
        device_sdk=37,
        shell_denied_revoke=True,
    )
    box["appops"]["SYSTEM_ALERT_WINDOW"] = "allow"

    res = sess.perm_reset()
    assert res["ok"] is True
    assert res["outcome"] == "allowed"
    assert res["data"]["environment_clean"] is True
    assert res["data"]["revoked"] == ["android.permission.CAMERA"]
    assert res["data"]["revoked_via_self_kill"] == ["android.permission.CAMERA"]
    assert res["data"]["appops_denied"] == [
        {"permission": "android.permission.SYSTEM_ALERT_WINDOW", "op": "SYSTEM_ALERT_WINDOW", "mode": "deny"}
    ]
    assert res["data"]["residual_dangerous"] == []
    assert res["data"]["residual_appops"] == []
    assert res["data"]["kept_normal_permissions"] == ["android.permission.INTERNET"]
    assert res["data"]["special_permissions_effective"]["android.permission.SYSTEM_ALERT_WINDOW"] is False
    assert box["uninstalls"] == 0
    assert box["spawns"] == 0

    # API < 33 with shell_denied leaves residual dangerous permission -> environment_clean=False
    old_sess, _ = _make_self_revoke_session(
        declared=["android.permission.CAMERA"],
        granted=["android.permission.CAMERA"],
        dangerous_list=["android.permission.CAMERA"],
        device_sdk=31,
        shell_denied_revoke=True,
    )
    old_res = old_sess.perm_reset()
    assert old_res["outcome"] == "denied"
    assert old_res["data"]["environment_clean"] is False
    assert old_res["data"]["residual_dangerous"] == ["android.permission.CAMERA"]


def test_ui_confirm_generic_permission_detection_and_safety_guards() -> None:
    taps: list[tuple[int, int]] = []

    class _FakeUi:
        def __init__(self, top: str, xml: str) -> None:
            self._top = top
            self._xml = xml

        def top_activity(self) -> str:
            return self._top

        def dump_ui_hierarchy(self) -> str:
            return self._xml

        def tap(self, x: int, y: int) -> None:
            taps.append((x, y))

    perm_xml = (
        '<hierarchy rotation="0">'
        '<node text="Allow App to take pictures?" bounds="[50,500][950,600]" />'
        '<node text="Allow all the time" clickable="true" bounds="[100,900][900,1000]" />'
        '<node text="Don\'t allow" clickable="true" bounds="[100,1050][900,1150]" />'
        "</hierarchy>"
    )

    # 1. Generic activity name containing "permission" matches without hardcoded OEM marker
    r1 = try_auto_confirm_once(
        _FakeUi("com.example.sysui/.RuntimePermissionDialog", perm_xml),
        kind="permission",
    )
    assert r1["status"] == "tapped"
    assert r1["label"] == "Allow all the time"

    # 2. Unknown activity name matches ONLY when allow_generic_xml_fallback=True and not probe_pkg
    r2 = try_auto_confirm_once(
        _FakeUi("com.example.custom/.ModalDialog", perm_xml),
        kind="permission",
        allow_generic_xml_fallback=False,
        probe_pkg="dev.catdroid.agent.universal",
    )
    assert r2["status"] == "idle"

    r3 = try_auto_confirm_once(
        _FakeUi("com.example.custom/.ModalDialog", perm_xml),
        kind="permission",
        allow_generic_xml_fallback=True,
        probe_pkg="dev.catdroid.agent.universal",
    )
    assert r3["status"] == "tapped"

    # 3. Never clicks probe_pkg's own activity even with generic XML fallback enabled
    r4 = try_auto_confirm_once(
        _FakeUi("dev.catdroid.agent.universal/.SomeActivity", perm_xml),
        kind="permission",
        allow_generic_xml_fallback=True,
        probe_pkg="dev.catdroid.agent.universal",
    )
    assert r4["status"] == "idle"

    # 4. Random non-permission UI without negative sibling or permission IDs is ignored
    random_xml = '<hierarchy><node text="Allow" clickable="true" bounds="[10,10][100,100]" /></hierarchy>'
    r5 = try_auto_confirm_once(
        _FakeUi("com.example.app/.HomeActivity", random_xml),
        kind="permission",
        allow_generic_xml_fallback=True,
        probe_pkg="dev.catdroid.agent.universal",
    )
    assert r5["status"] == "idle"


def test_perm_request_flags_user_fixed_instant_denial(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("catdroid.sdk.session.state.get_probe_record", lambda *a, **k: None)
    monkeypatch.setattr(
        "catdroid.sdk.session.try_auto_confirm_once",
        lambda *a, **k: {"status": "idle"},
    )

    class _Adb:
        serial = "SER_UF"

        def is_package_installed(self, pkg: str) -> bool:
            return True

        def appops_get(self, pkg: str) -> dict[str, str]:
            return {}

        def ensure_screen_awake(self) -> dict[str, Any]:
            return {"woke": False, "still_locked": False}

        def start_trampoline(self, pkg: str, launch_id: str) -> dict[str, Any]:
            return {"started": True, "launch_id": launch_id}

    class _Agent:
        def request(self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
            if op == "env.info":
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": 10,
                    "epoch": "e1",
                    "data": {
                        "requested_permissions": ["android.permission.CAMERA"],
                        "granted_permissions": [],
                    },
                }
            if op == "perm.prepare":
                return {"ok": True, "outcome": "allowed", "data": {"launch_id": "uf_01"}}
            if op == "perm.await":
                return {
                    "ok": True,
                    "outcome": "denied",
                    "data": {
                        "launch_id": "uf_01",
                        "all_granted": False,
                        "granted": [],
                        "denied": ["android.permission.CAMERA"],
                        "elapsed_ms": 42,
                        "results": {
                            "android.permission.CAMERA": {
                                "granted": False,
                                "granted_before": False,
                                "rationale_before": False,
                                "rationale_after": False,
                                "grant_result": -1,
                            }
                        },
                    },
                    "error": None,
                }
            raise AssertionError(op)

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = _Adb()  # type: ignore[assignment]
    sess.serial = "SER_UF"
    sess.alias = "universal"
    sess.user_id = None
    sess.pkg = "dev.catdroid.agent.universal"
    sess.timeout_s = 5.0
    sess.agent = _Agent()  # type: ignore[assignment]

    res = sess.perm_request(["CAMERA"], auto_morph=False, auto_confirm=True)
    assert res["outcome"] == "denied"
    assert res["data"]["user_fixed_permissions"] == ["android.permission.CAMERA"]
    assert res["data"]["results"]["android.permission.CAMERA"]["user_fixed_suspected"] is True
    assert res["error"]["code"] == "ERR_PERMISSION_USER_FIXED"


def test_universal_probe_dangerous_scanner_cli_and_mcp_16_tools(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert is_dangerous_protection_level("dangerous") is True
    assert is_dangerous_protection_level("dangerous|instant") is True
    assert is_dangerous_protection_level("dangerous|runtime") is True
    assert is_dangerous_protection_level("dangerous|privileged") is False
    assert is_dangerous_protection_level("normal") is False

    dumpsys_out = (
        "Permissions:\n"
        "  Permission [android.permission.INTERNET] (1):\n"
        "    sourcePackage=android\n"
        "    prot=normal|instant\n"
        "  Permission [android.permission.CAMERA] (2):\n"
        "    sourcePackage=android\n"
        "    prot=dangerous|instant\n"
        "  Permission [android.permission.READ_CONTACTS] (3):\n"
        "    sourcePackage=android\n"
        "    prot=dangerous\n"
        "  Permission [com.example.PRIV_DANG] (4):\n"
        "    sourcePackage=com.example\n"
        "    prot=dangerous|privileged\n"
        "  Permission [android.permission.health.READ_HEART_RATE] (5):\n"
        "    sourcePackage=com.android.healthconnect.controller\n"
        "    prot=dangerous\n"
    )
    parsed = parse_dumpsys_permissions(dumpsys_out)
    assert [p["name"] for p in parsed if p["is_dangerous"]] == [
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
        "android.permission.health.READ_HEART_RATE",
    ]
    assert split_dynamic_presets(["universal,normal-all", "network"]) == (
        ["network"],
        ["universal", "normal-all"],
    )

    client = AdbClient(serial="SER_UNIV", adb_path="/usr/bin/adb")
    monkeypatch.setattr(
        client.transport,
        "run",
        lambda args, timeout=20.0: subprocess.CompletedProcess(args, 0, dumpsys_out, "")
        if args[:4] == ["shell", "dumpsys", "package", "permissions"]
        else subprocess.CompletedProcess(args, 0, "", ""),
    )
    assert client.list_dangerous_permissions() == [
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
        "android.permission.health.READ_HEART_RATE",
    ]

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = client
    sess.serial = "SER_UNIV"
    sess.alias = "universal"
    sess.user_id = None
    sess.pkg = "dev.catdroid.agent.universal"
    sess.timeout_s = 5.0
    sess.agent = None  # type: ignore[assignment]

    out_apk = tmp_path / "universal.apk"
    res = sess.build_universal_probe(build_only=True, output_path=out_apk)
    assert res["ok"] is True and res["built_only"] is True
    with zipfile.ZipFile(out_apk) as zf:
        manifest = parse_manifest_axml(zf.read("AndroidManifest.xml"))
    assert manifest["target_sdk"] == 29
    uses = set(manifest["uses_permissions"])
    assert {
        "android.permission.INTERNET",
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
        "android.permission.SYSTEM_ALERT_WINDOW",
    } <= uses
    assert "android.permission.health.READ_HEART_RATE" not in uses

    out_apk_health = tmp_path / "universal-health.apk"
    res_health = sess.build_universal_probe(
        build_only=True, output_path=out_apk_health, include_health=True
    )
    assert res_health["ok"] is True and res_health["built_only"] is True
    with zipfile.ZipFile(out_apk_health) as zf:
        manifest_health = parse_manifest_axml(zf.read("AndroidManifest.xml"))
    assert "android.permission.health.READ_HEART_RATE" in set(manifest_health["uses_permissions"])

    # CLI & MCP plumbing preserve strictly 16 MCP tools
    tools = {t.name for t in asyncio.run(mcp_srv.mcp_server.list_tools())}
    assert len(tools) == 16

    monkeypatch.setattr(mcp_srv, "_session", lambda *a, **k: sess)
    assert mcp_srv.catdroid_perm(action="scan_dangerous")["data"]["count"] == 3

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", lambda **kw: sess)
    cli_apk = tmp_path / "cli-univ.apk"
    r_univ = CliRunner().invoke(
        cli_main.app,
        ["spawn", "--alias", "universal", "--perm-preset", "universal", "--build-only", "--out", str(cli_apk), "--json"],
    )
    assert r_univ.exit_code == 0, r_univ.output
    assert json.loads(r_univ.output)["built_only"] is True
    assert cli_apk.is_file()

    r_scan = CliRunner().invoke(cli_main.app, ["perm", "scan-dangerous", "--json"])
    assert r_scan.exit_code == 0, r_scan.output
    assert json.loads(r_scan.output)["data"]["count"] == 3
