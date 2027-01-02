"""Tests for automatic APK install UI confirmation, conflict recovery, and composable permissions."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.adb import (
    AdbClient,
    AdbError,
    auto_confirm_ui,
    detect_auth_blocker,
    find_confirm_target,
    parse_bounds,
    try_auto_confirm_once,
)
from catdroid.cli import main as cli_main
from catdroid.demo import DemoRunner
from catdroid.protocol import ProtocolError
from catdroid.sdk import CatDroidSession
from catdroid.spawn import (
    ManifestSpec,
    appop_for_permission,
    list_permission_presets,
    normalize_permission_name,
    resolve_permissions,
)


# ---------------------------------------------------------------------------
# Composable permissions & ManifestSpec normalization
# ---------------------------------------------------------------------------


def test_permission_normalization_and_presets() -> None:
    assert normalize_permission_name("camera") == "android.permission.CAMERA"
    assert normalize_permission_name("  read_contacts ") == "android.permission.READ_CONTACTS"
    assert normalize_permission_name("com.vendor.perm.CUSTOM") == "com.vendor.perm.CUSTOM"
    assert appop_for_permission("SYSTEM_ALERT_WINDOW") == "SYSTEM_ALERT_WINDOW"
    assert appop_for_permission("PACKAGE_USAGE_STATS") == "GET_USAGE_STATS"
    assert appop_for_permission("CAMERA") is None

    with pytest.raises(ValueError):
        normalize_permission_name("   ")

    presets = list_permission_presets()
    assert presets["zero"] == []
    assert "android.permission.INTERNET" in presets["network"]
    assert "android.permission.CAMERA" in presets["dangerous-all"]

    combined = resolve_permissions(
        ["CAMERA, com.custom.PERM", "android.permission.INTERNET"],
        ["network,contacts"],
    )
    assert combined == [
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
        "android.permission.CAMERA",
        "com.custom.PERM",
    ]

    with pytest.raises(ValueError, match="Unknown permission preset"):
        resolve_permissions(presets=["nonexistent"])

    spec = ManifestSpec(permissions=["camera, internet", "CAMERA"])
    assert spec.permissions == ["android.permission.CAMERA", "android.permission.INTERNET"]


# ---------------------------------------------------------------------------
# UIAutomator XML confirmation & auth blocker safety guards
# ---------------------------------------------------------------------------


def test_parse_bounds_and_auth_blocker() -> None:
    assert parse_bounds("[100,200][300,280]") == (100, 200, 300, 280)
    assert parse_bounds("[10,10][10,20]") is None
    assert parse_bounds("invalid") is None

    pwd_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<hierarchy rotation="0">'
        '<node text="请输入验证密码" class="android.widget.TextView" bounds="[0,0][500,100]" />'
        '<node text="" password="true" class="android.widget.EditText" bounds="[100,200][500,280]" />'
        '<node text="继续安装" clickable="true" class="android.widget.Button" bounds="[200,400][400,480]" />'
        "</hierarchy>"
    )
    assert detect_auth_blocker(pwd_xml) is not None


def test_find_confirm_target_oem_play_protect_and_runtime_perm() -> None:
    oplus_xml = (
        '<hierarchy rotation="0">'
        '<node resource-id="com.oplus.appdetail:id/cancel" text="取消" clickable="true" '
        'bounds="[50,1800][450,1920]" />'
        '<node resource-id="com.oplus.appdetail:id/btn_container" clickable="true" '
        'bounds="[500,1800][950,1920]">'
        '<node text="继续安装" clickable="false" bounds="[520,1810][930,1910]" />'
        "</node>"
        "</hierarchy>"
    )
    target = find_confirm_target(oplus_xml, kind="install")
    assert target is not None
    assert target["label"] == "继续安装"
    assert (target["x"], target["y"]) == (725, 1860)
    assert target["step_kind"] == "confirm"

    play_protect_step1 = (
        '<hierarchy rotation="0">'
        '<node text="More details" clickable="true" bounds="[100,1200][500,1300]" />'
        '<node text="Got it" resource-id="android:id/button1" clickable="true" bounds="[600,1200][900,1300]" />'
        "</hierarchy>"
    )
    step1 = find_confirm_target(play_protect_step1, kind="install")
    assert step1 is not None
    assert step1["label"] == "More details"
    assert step1["step_kind"] == "expand"

    play_protect_step2 = (
        '<hierarchy rotation="0">'
        '<node text="More details" clickable="true" bounds="[100,1200][500,1300]" />'
        '<node text="Install anyway" clickable="true" bounds="[600,1500][950,1600]" />'
        "</hierarchy>"
    )
    step2 = find_confirm_target(play_protect_step2, kind="install")
    assert step2 is not None
    assert step2["label"] == "Install anyway"
    assert step2["step_kind"] == "confirm"

    negative_button1_only = (
        '<hierarchy rotation="0">'
        '<node resource-id="android:id/button1" text="取消" clickable="true" bounds="[100,200][300,300]" />'
        "</hierarchy>"
    )
    assert find_confirm_target(negative_button1_only, kind="install") is None

    perm_xml = (
        '<hierarchy rotation="0">'
        '<node resource-id="com.android.permissioncontroller:id/permission_allow_one_time_button" '
        'text="Only this time" clickable="true" bounds="[100,1400][900,1500]" />'
        '<node resource-id="com.android.permissioncontroller:id/permission_allow_foreground_only_button" '
        'text="While using the app" clickable="true" bounds="[100,1250][900,1350]" />'
        "</hierarchy>"
    )
    ptarget = find_confirm_target(perm_xml, kind="permission")
    assert ptarget is not None
    assert ptarget["label"] == "While using the app"
    assert (ptarget["x"], ptarget["y"]) == (500, 1300)

    zh_short_perm_xml = (
        '<hierarchy rotation="0">'
        '<node resource-id="com.android.permissioncontroller:id/custom_btn" '
        'text="使用应用时" clickable="true" bounds="[100,1200][900,1300]" />'
        "</hierarchy>"
    )
    zh_target = find_confirm_target(zh_short_perm_xml, kind="permission")
    assert zh_target is not None
    assert zh_target["label"] == "使用应用时"


def test_try_auto_confirm_once_respects_cooldown_and_auth() -> None:
    taps: list[tuple[int, int]] = []

    class _FakeAdb:
        def __init__(self, xml: str) -> None:
            self.xml = xml

        def top_activity(self) -> str:
            return "com.oplus.appdetail/.modelv2.parsing.PackageParsingV2Activity"

        def dump_ui_hierarchy(self) -> str:
            return self.xml

        def tap(self, x: int, y: int) -> None:
            taps.append((x, y))

    install_xml = (
        '<hierarchy><node text="继续安装" clickable="true" bounds="[100,200][300,400]" /></hierarchy>'
    )
    adb = _FakeAdb(install_xml)
    res1 = try_auto_confirm_once(adb, kind="install")
    assert res1["status"] == "tapped"
    assert taps == [(200, 300)]

    last_tap = (res1["activity"], res1["label"], res1["x"], res1["y"], res1["timestamp"])
    res2 = try_auto_confirm_once(adb, kind="install", last_tap=last_tap, cooldown_s=10.0)
    assert res2["status"] == "cooldown"
    assert taps == [(200, 300)]

    auth_adb = _FakeAdb(
        '<hierarchy><node text="输入账号密码" password="true" class="android.widget.EditText" bounds="[0,0][100,100]" /></hierarchy>'
    )
    res_auth = try_auto_confirm_once(auth_adb, kind="install")
    assert res_auth["status"] == "auth_required"


def test_coloros_install_guide_targets_inline_continue_and_ignores_ad_card() -> None:
    install_guide_xml = (
        '<hierarchy rotation="0">'
        '<node class="android.widget.FrameLayout" bounds="[0,0][1272,2800]">'
        '<node resource-id="com.oplus.appdetail:id/content_layout" class="android.view.ViewGroup" bounds="[0,0][1272,2744]">'
        '<node resource-id="com.oplus.appdetail:id/nsv_content" class="android.widget.ScrollView" bounds="[0,0][1272,1551]">'
        '<node class="android.widget.LinearLayout" bounds="[0,323][1272,1551]">'
        '<node class="android.view.ViewGroup" bounds="[56,659][1216,963]">'
        '<node resource-id="com.oplus.appdetail:id/tv_card_title" class="android.widget.TextView" text="开发者身份未验证" clickable="false" bounds="[112,715][1160,781]" />'
        '<node resource-id="com.oplus.appdetail:id/tv_adv_desc" class="android.widget.TextView" '
        'text="此应用开发者未通过身份验证，出现问题时可能无法追溯责任方，请谨慎安装使用。继续安装" '
        'clickable="false" enabled="true" bounds="[112,792][1160,907]" />'
        "</node>"
        '<node resource-id="com.oplus.appdetail:id/suggest_A_scroll_layout" class="android.widget.LinearLayout" bounds="[56,1019][1216,1495]">'
        '<node resource-id="com.oplus.appdetail:id/recommend_card_title_layout" class="android.widget.LinearLayout" bounds="[56,1019][1216,1439]">'
        '<node resource-id="com.oplus.appdetail:id/install_done_suggest_A_title" class="android.widget.LinearLayout" bounds="[112,1068][1160,1152]">'
        '<node resource-id="com.oplus.appdetail:id/tv_card_title" class="android.widget.TextView" text="大家还喜欢" clickable="false" bounds="[112,1075][971,1145]" />'
        '<node resource-id="com.oplus.appdetail:id/tv_recommend" class="android.widget.TextView" text="更多" clickable="true" bounds="[1027,1075][1111,1145]" />'
        "</node>"
        '<node resource-id="com.oplus.appdetail:id/install_done_suggest_A" class="android.widget.FrameLayout" bounds="[56,1152][1216,1439]">'
        '<node class="android.view.ViewGroup" clickable="true" bounds="[56,1152][1216,1439]">'
        '<node resource-id="com.oplus.appdetail:id/tv_name" class="android.widget.TextView" text="推荐应用" clickable="false" bounds="[350,1184][759,1254]" />'
        '<node resource-id="com.oplus.appdetail:id/btn_install" class="android.widget.Button" text="安装" clickable="true" enabled="true" bounds="[978,1236][1160,1334]" />'
        "</node>"
        "</node>"
        "</node>"
        "</node>"
        "</node>"
        "</node>"
        '<node resource-id="com.oplus.appdetail:id/bottom_view" class="android.view.ViewGroup" bounds="[0,2478][1272,2744]">'
        '<node resource-id="com.oplus.appdetail:id/btn_left" class="android.widget.Button" text="取消安装" clickable="true" enabled="true" bounds="[84,2506][622,2660]" />'
        '<node resource-id="com.oplus.appdetail:id/btn_right" class="android.widget.Button" text="搜索相关应用" clickable="true" enabled="true" bounds="[650,2506][1188,2660]" />'
        "</node>"
        "</node>"
        "</node>"
        "</hierarchy>"
    )

    target = find_confirm_target(install_guide_xml, kind="install")
    assert target is not None
    assert target["label"] == "继续安装"
    assert target["step_kind"] == "confirm"
    assert target["resource_id"] == "com.oplus.appdetail:id/tv_adv_desc"
    assert (target["x"], target["y"]) != (1069, 1285)
    # Coordinates must land on the inline "继续安装" span on line 2 ([660, 861][823, 899]).
    assert 660 <= target["x"] <= 823
    assert 861 <= target["y"] <= 899

    # Ad-only dialog without "继续安装" must NEVER click recommendation "安装" / btn_install.
    ad_only_xml = (
        '<hierarchy rotation="0">'
        '<node class="android.view.ViewGroup" bounds="[0,0][1272,2744]">'
        '<node class="android.widget.ScrollView" bounds="[0,0][1272,1551]">'
        '<node class="android.widget.LinearLayout" bounds="[56,1019][1216,1495]">'
        '<node class="android.widget.TextView" text="大家还喜欢" clickable="false" bounds="[112,1075][971,1145]" />'
        '<node resource-id="com.oplus.appdetail:id/btn_install" class="android.widget.Button" text="安装" clickable="true" enabled="true" bounds="[978,1236][1160,1334]" />'
        "</node>"
        '<node class="android.widget.LinearLayout" bounds="[56,1520][1216,1800]">'
        '<node class="android.widget.TextView" text="猜你喜欢" clickable="false" bounds="[112,1540][971,1600]" />'
        '<node class="android.widget.Button" text="安装" clickable="true" enabled="true" bounds="[978,1620][1160,1720]" />'
        "</node>"
        "</node>"
        '<node class="android.widget.Button" text="取消安装" clickable="true" enabled="true" bounds="[84,2506][622,2660]" />'
        "</node>"
        "</hierarchy>"
    )
    assert find_confirm_target(ad_only_xml, kind="install") is None

    # Auth prompt alongside "继续安装" still blocks cleanly (and PIN regex works with `import re`).
    taps: list[tuple[int, int]] = []

    class _FakeAuthAdb:
        def top_activity(self) -> str:
            return "com.oplus.appdetail/.model.guide.ui.InstallGuideActivity"

        def dump_ui_hierarchy(self) -> str:
            return (
                '<hierarchy rotation="0">'
                '<node text="Enter PIN to install" clickable="false" bounds="[100,400][900,500]" />'
                '<node resource-id="com.oplus.appdetail:id/tv_adv_desc" '
                'text="此应用开发者未通过身份验证，请谨慎安装使用。继续安装" bounds="[112,792][1160,907]" />'
                "</hierarchy>"
            )

        def tap(self, x: int, y: int) -> None:
            taps.append((x, y))

    auth_res = try_auto_confirm_once(_FakeAuthAdb(), kind="install")
    assert auth_res["status"] == "auth_required"
    assert taps == []

    # Second ColorOS prompt: risk-aware checkbox must be checked BEFORE tapping "仍然安装".
    risk_dialog_template = (
        '<hierarchy rotation="0">'
        '<node resource-id="com.oplus.appdetail:id/alertTitle" text="未验证应用提醒" bounds="[140,1513][1132,1598]" />'
        '<node resource-id="com.oplus.appdetail:id/checkbox_risk_aware" class="android.widget.CompoundButton" '
        'text="已知悉应用风险" clickable="true" enabled="true" checkable="true" checked="{checked}" '
        'bounds="[140,2352][546,2436]" />'
        '<node resource-id="android:id/button2" text="暂不安装" clickable="true" enabled="true" bounds="[112,2478][622,2632]" />'
        '<node resource-id="android:id/button1" text="仍然安装" clickable="true" enabled="true" bounds="[650,2478][1160,2632]" />'
        "</hierarchy>"
    )
    step_check = find_confirm_target(risk_dialog_template.format(checked="false"), kind="install")
    assert step_check is not None
    assert step_check["label"] == "已知悉应用风险"
    assert step_check["step_kind"] == "check"
    assert (step_check["x"], step_check["y"]) == (343, 2394)

    step_confirm = find_confirm_target(risk_dialog_template.format(checked="true"), kind="install")
    assert step_confirm is not None
    assert step_confirm["label"] == "仍然安装"
    assert step_confirm["step_kind"] == "confirm"
    assert (step_confirm["x"], step_confirm["y"]) == (905, 2555)


# ---------------------------------------------------------------------------
# AdbClient auto-install, conflict reinstall, and external APK path
# ---------------------------------------------------------------------------


def test_install_apk_auto_confirm_and_auth_abort(monkeypatch: pytest.MonkeyPatch) -> None:
    client = AdbClient(serial="FAKE123", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)

    class _FakeClock:
        def __init__(self) -> None:
            self.t = 0.0

        def monotonic(self) -> float:
            self.t += 0.5
            return self.t

    clock = _FakeClock()
    monkeypatch.setattr("catdroid.adb.installer.time.monotonic", clock.monotonic)

    class _FakePopen:
        calls = 0

        def __init__(self, cmd: list[str], **kwargs: Any) -> None:
            self.cmd = cmd
            self.returncode = 0
            self.killed = False

        def poll(self) -> int | None:
            return None if _FakePopen.calls < 3 else 0

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            _FakePopen.calls += 1
            if _FakePopen.calls < 3:
                raise subprocess.TimeoutExpired(self.cmd, timeout or 0.5)
            return ("Success\n", "")

        def kill(self) -> None:
            self.killed = True

    monkeypatch.setattr("catdroid.adb.installer.subprocess.Popen", _FakePopen)
    seen_last_taps: list[Any] = []

    def fake_confirm(adb: Any, *, kind: str, last_tap: Any = None) -> dict[str, Any]:
        seen_last_taps.append(last_tap)
        if last_tap is not None:
            return {"status": "cooldown"}
        return {
            "status": "tapped",
            "activity": "com.oplus.appdetail/.PackageParsingV2Activity",
            "label": "继续安装",
            "x": 500,
            "y": 1800,
            "step_kind": "confirm",
            "timestamp": 1.0,
        }

    monkeypatch.setattr("catdroid.adb.installer.try_auto_confirm_once", fake_confirm)

    res = client.install_apk(b"fake-apk", target_sdk=35, grant_permissions=True)
    assert res["installed"] is True
    assert res["grant_permissions"] is True
    assert len(res["auto_confirmed_steps"]) == 1
    assert res["auto_confirmed_steps"][0]["label"] == "继续安装"
    assert seen_last_taps[0] is None

    # Auth prompt aborts cleanly with ERR_INSTALL_REQUIRES_AUTH
    _FakePopen.calls = 0
    clock.t = 0.0
    monkeypatch.setattr(
        "catdroid.adb.installer.try_auto_confirm_once",
        lambda adb, *, kind, last_tap=None: {
            "status": "auth_required",
            "activity": "com.oplus.appdetail/.VerifyActivity",
            "reason": "Password input field detected",
        },
    )
    with pytest.raises(AdbError) as exc_info:
        client.install_apk(b"fake-apk", target_sdk=35, auto_confirm=True)
    assert exc_info.value.code == "ERR_INSTALL_REQUIRES_AUTH"


def test_install_apk_reinstall_on_conflict_and_file_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = AdbClient(serial="FAKE123", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)

    with pytest.raises(AdbError) as missing_exc:
        client.install_apk(tmp_path / "missing.apk")
    assert missing_exc.value.code == "ERR_APK_NOT_FOUND"

    apk_file = tmp_path / "sample.apk"
    apk_file.write_bytes(b"PK\x03\x04fake")

    attempts = {"n": 0}
    uninstalled: list[str] = []

    def fake_run(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return subprocess.CompletedProcess(
                args, 1, "", "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: signatures do not match]"
            )
        return subprocess.CompletedProcess(args, 0, "Success\n", "")

    monkeypatch.setattr(client.transport, "run", fake_run)
    monkeypatch.setattr(
        client.installer,
        "uninstall",
        lambda pkg: uninstalled.append(pkg) or {"package_name": pkg, "uninstalled": True},
    )
    monkeypatch.setattr(client.installer, "_infer_apk_package_name", lambda p: "com.example.inferred")

    res = client.install_apk(apk_file, reinstall_on_conflict=True, auto_confirm=False)
    assert res["installed"] is True
    assert res["reinstalled_after_conflict"] is True
    assert uninstalled == ["com.example.inferred"]


# ---------------------------------------------------------------------------
# CatDroidSession permission workflows (hot toggle + auto-morph + AppOps + request)
# ---------------------------------------------------------------------------


def _make_perm_session(
    initial_declared: list[str],
    initial_granted: list[str],
    *,
    normal_perms: set[str] | None = None,
) -> tuple[CatDroidSession, dict[str, Any]]:
    normal_set = normal_perms or {"android.permission.INTERNET", "android.permission.QUERY_ALL_PACKAGES"}
    state_box: dict[str, Any] = {
        "installed": True,
        "declared": list(initial_declared),
        "granted": list(initial_granted),
        "appops": {},
        "spawns": [],
        "pm_grants": [],
        "pm_revokes": [],
        "appop_sets": [],
        "trampoline_starts": [],
    }

    class _FakeAdb:
        serial = "EMU_PERM"

        def is_package_installed(self, pkg: str) -> bool:
            return bool(state_box["installed"])

        def appops_get(self, pkg: str) -> dict[str, str]:
            return dict(state_box["appops"])

        def appops_set(self, pkg: str, op: str, mode: str = "allow") -> dict[str, Any]:
            state_box["appops"][op] = mode
            state_box["appop_sets"].append((op, mode))
            return {"op": op, "mode": mode, "ok": True, "raw": ""}

        def pm_grant(self, pkg: str, perm: str) -> dict[str, Any]:
            state_box["pm_grants"].append(perm)
            if perm not in state_box["declared"]:
                return {"permission": perm, "ok": False, "status": "not_requested", "raw": ""}
            if perm in normal_set:
                return {"permission": perm, "ok": False, "status": "not_changeable", "raw": ""}
            if perm not in state_box["granted"]:
                state_box["granted"].append(perm)
            return {"permission": perm, "ok": True, "status": "granted", "raw": ""}

        def pm_revoke(self, pkg: str, perm: str) -> dict[str, Any]:
            state_box["pm_revokes"].append(perm)
            if perm not in state_box["declared"]:
                return {"permission": perm, "ok": False, "status": "not_requested", "raw": ""}
            if perm in normal_set:
                return {
                    "permission": perm,
                    "ok": False,
                    "status": "not_changeable",
                    "raw": f"Permission {perm} is not a changeable permission type",
                }
            if perm in state_box["granted"]:
                state_box["granted"].remove(perm)
            return {"permission": perm, "ok": True, "status": "revoked", "raw": ""}

        def start_trampoline(self, pkg: str, launch_id: str) -> dict[str, Any]:
            state_box["trampoline_starts"].append(launch_id)
            return {"component": f"{pkg}/TrampolineActivity", "launch_id": launch_id, "started": True}

    class _FakeAgent:
        def request(self, op: str, params: dict[str, Any], *, timeout_s: float = 10.0) -> dict[str, Any]:
            if op == "env.info":
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": 2222,
                    "epoch": "cafe1234",
                    "data": {
                        "requested_permissions": list(state_box["declared"]),
                        "granted_permissions": list(state_box["granted"]),
                    },
                }
            if op == "perm.prepare":
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": 2222,
                    "epoch": "cafe1234",
                    "data": {"launch_id": "launch_perm_01", "permissions": params["permissions"]},
                }
            if op == "perm.await":
                req_perms = ["android.permission.CAMERA"]
                for p in req_perms:
                    if p not in state_box["granted"]:
                        state_box["granted"].append(p)
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": 2222,
                    "epoch": "cafe1234",
                    "data": {
                        "launch_id": params["launch_id"],
                        "all_granted": True,
                        "granted": req_perms,
                        "denied": [],
                        "results": {p: {"granted": True} for p in req_perms},
                    },
                }
            raise AssertionError(f"Unexpected op: {op}")

    session = CatDroidSession.__new__(CatDroidSession)
    session.adb = _FakeAdb()  # type: ignore[assignment]
    session.serial = "EMU_PERM"
    session.alias = "permtest"
    session.pkg = "dev.catdroid.permtest"
    session.timeout_s = 10.0
    session.agent = _FakeAgent()  # type: ignore[assignment]

    def fake_spawn(spec: ManifestSpec, **kwargs: Any) -> dict[str, Any]:
        state_box["installed"] = True
        state_box["declared"] = list(spec.permissions)
        state_box["granted"] = [
            p for p in spec.permissions if p in normal_set or kwargs.get("grant_permissions")
        ]
        state_box["spawns"].append(list(spec.permissions))
        return {"ok": True, "outcome": "allowed", "install": {"installed": True}}

    session.spawn = fake_spawn  # type: ignore[method-assign]
    return session, state_box


def test_session_perm_grant_revoke_set_and_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("catdroid.sdk.session.state.get_probe_record", lambda *a, **k: None)

    session, box = _make_perm_session(
        ["android.permission.INTERNET", "android.permission.CAMERA"],
        ["android.permission.INTERNET"],
    )

    # 1. Hot grant already-declared runtime permission (no morph!)
    g1 = session.perm_grant(["CAMERA"])
    assert g1["data"]["morphed"] is False
    assert g1["data"]["actions"]["granted"] == ["android.permission.CAMERA"]
    assert "android.permission.CAMERA" in g1["data"]["granted"]

    # 2. Grant undeclared runtime + special AppOps permission (auto-morphs Manifest)
    g2 = session.perm_grant(["READ_CONTACTS", "SYSTEM_ALERT_WINDOW"])
    assert g2["data"]["morphed"] is True
    assert set(g2["data"]["added_to_manifest"]) == {
        "android.permission.READ_CONTACTS",
        "android.permission.SYSTEM_ALERT_WINDOW",
    }
    assert ("SYSTEM_ALERT_WINDOW", "allow") in box["appop_sets"]
    assert "android.permission.SYSTEM_ALERT_WINDOW" in g2["data"]["appops_allowed"]

    # 3. auto_morph=False refuses undeclared permissions cleanly
    with pytest.raises(ProtocolError) as err:
        session.perm_grant(["RECORD_AUDIO"], auto_morph=False)
    assert err.value.code == "ERR_PERMISSION_NOT_DECLARED"

    # 4. Revoke normal permission -> auto-morphs Manifest to drop INTERNET
    r1 = session.perm_revoke(["INTERNET"])
    assert r1["data"]["morphed"] is True
    assert r1["data"]["removed_from_manifest"] == ["android.permission.INTERNET"]
    assert "android.permission.INTERNET" not in r1["data"]["declared"]

    # 5. Declarative perm_set to zero removes remaining active permissions cleanly
    s1 = session.perm_set(presets=["zero"])
    assert s1["data"]["desired"] == []
    assert s1["data"]["granted"] == []
    assert s1["data"]["appops_allowed"] == []

    # 6. perm_request triggers TrampolineActivity flow and auto-confirms UI prompt
    monkeypatch.setattr(
        "catdroid.sdk.session.try_auto_confirm_once",
        lambda *a, **k: {"status": "idle"},
    )
    req_res = session.perm_request(["CAMERA"])
    assert req_res["ok"] is True
    assert req_res["outcome"] == "allowed"
    assert req_res["data"]["all_granted"] is True
    assert box["trampoline_starts"] == ["launch_perm_01"]

    # 7. perm_request timeout while device screen is locked adds screen_locked hint
    session.adb.is_screen_locked = lambda: True  # type: ignore[method-assign]
    orig_req = session.agent.request

    def _timeout_req(op: str, params: dict[str, Any], *, timeout_s: float = 10.0) -> dict[str, Any]:
        if op == "perm.await":
            return {
                "ok": True,
                "outcome": "timeout",
                "pid": 2222,
                "epoch": "cafe1234",
                "data": {"launch_id": params["launch_id"], "timeout_ms": 10000},
                "error": {"code": "ERR_TIMEOUT", "message": "Timed out waiting for runtime permission result"},
            }
        return orig_req(op, params, timeout_s=timeout_s)

    session.agent.request = _timeout_req  # type: ignore[method-assign]
    locked_res = session.perm_request(["CAMERA"])
    assert locked_res["outcome"] == "timeout"
    assert locked_res["data"]["screen_locked"] is True
    assert locked_res["error"]["screen_locked"] is True
    assert "unlock screen" in locked_res["error"]["message"]


def test_cli_perm_presets_and_help() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_main.app, ["perm", "presets", "--json"])
    assert res.exit_code == 0, res.output
    parsed = json.loads(res.output)
    assert parsed["ok"] is True
    assert "network" in parsed["data"]["presets"]
    assert "dangerous-all" in parsed["data"]["presets"]
    assert "android.permission.SYSTEM_ALERT_WINDOW" in parsed["data"]["special_appops"]

    for args in (["install", "--help"], ["perm", "--help"], ["spawn", "--help"], ["ui", "--help"]):
        h = runner.invoke(cli_main.app, args)
        assert h.exit_code == 0, h.output


def test_pm_shell_denied_and_auto_confirm_ui(monkeypatch: pytest.MonkeyPatch) -> None:
    client = AdbClient(serial="FAKE_OEM", adb_path="/usr/bin/adb")
    monkeypatch.setattr(
        client.transport,
        "run",
        lambda args, timeout=20.0: subprocess.CompletedProcess(
            args,
            255,
            "",
            "java.lang.SecurityException: grantRuntimePermission: Neither user 2000 nor current process has android.permission.GRANT_RUNTIME_PERMISSIONS.",
        ),
    )
    g_res = client.pm_grant("dev.catdroid.agent", "android.permission.CAMERA")
    assert g_res["ok"] is False
    assert g_res["status"] == "shell_denied"

    r_res = client.pm_revoke("dev.catdroid.agent", "android.permission.CAMERA")
    assert r_res["ok"] is False
    assert r_res["status"] == "shell_denied"

    oplus_perm_xml = (
        '<hierarchy rotation="0">'
        '<node resource-id="com.android.permissioncontroller:id/btn_allow" '
        'text="确定" clickable="true" bounds="[800,2400][1000,2600]" />'
        "</hierarchy>"
    )
    matched = find_confirm_target(oplus_perm_xml, kind="permission")
    assert matched is not None
    assert matched["label"] == "确定"
    assert find_confirm_target(oplus_perm_xml, kind="auto") is not None

    state_seq = [
        ("com.android.permissioncontroller/.permission.ui.GrantPermissionsActivity", oplus_perm_xml),
        ("dev.catdroid.agent/.TrampolineActivity", "<hierarchy />"),
        ("dev.catdroid.agent/.TrampolineActivity", "<hierarchy />"),
    ]
    taps: list[tuple[int, int]] = []
    woke: list[bool] = []

    class _FakeUiAdb:
        def __init__(self) -> None:
            self.idx = 0

        def ensure_screen_awake(self) -> dict[str, bool]:
            woke.append(True)
            return {"woke": True, "still_locked": False}

        def is_screen_locked(self) -> bool:
            return False

        def top_activity(self) -> str:
            act = state_seq[min(self.idx, len(state_seq) - 1)][0]
            return act

        def dump_ui_hierarchy(self) -> str:
            xml = state_seq[min(self.idx, len(state_seq) - 1)][1]
            self.idx += 1
            return xml

        def tap(self, x: int, y: int) -> None:
            taps.append((x, y))
            self.idx = max(self.idx, 1)

    monkeypatch.setattr("catdroid.adb.ui_confirm.time.sleep", lambda _s: None)
    ui_res = auto_confirm_ui(_FakeUiAdb(), kind="auto", timeout_s=3.0)
    assert woke == [True]
    assert ui_res["ok"] is True
    assert ui_res["outcome"] == "allowed"
    assert ui_res["status"] == "confirmed"
    assert taps == [(900, 2500)]


def test_session_oem_shell_denied_ui_fallback_and_clean_reinstall(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("catdroid.sdk.session.state.get_probe_record", lambda *a, **k: None)
    session, box = _make_perm_session(
        ["android.permission.INTERNET", "android.permission.READ_CONTACTS"],
        ["android.permission.INTERNET"],
    )
    box["uninstalled"] = []

    def oem_pm_grant(pkg: str, perm: str) -> dict[str, Any]:
        return {
            "permission": perm,
            "ok": False,
            "status": "shell_denied",
            "raw": "GRANT_RUNTIME_PERMISSIONS denied",
        }

    def oem_pm_revoke(pkg: str, perm: str) -> dict[str, Any]:
        if perm in {"android.permission.INTERNET", "android.permission.QUERY_ALL_PACKAGES"}:
            return {"permission": perm, "ok": False, "status": "not_changeable", "raw": ""}
        return {
            "permission": perm,
            "ok": False,
            "status": "shell_denied",
            "raw": "REVOKE_RUNTIME_PERMISSIONS denied",
        }

    def fake_uninstall(pkg: str) -> dict[str, Any]:
        box["uninstalled"].append(pkg)
        box["granted"] = []
        return {"package_name": pkg, "uninstalled": True}

    session.adb.pm_grant = oem_pm_grant  # type: ignore[method-assign]
    session.adb.pm_revoke = oem_pm_revoke  # type: ignore[method-assign]
    session.adb.uninstall = fake_uninstall  # type: ignore[method-assign]

    ui_requests: list[tuple[list[str], bool, bool]] = []

    def fake_perm_request(
        perms: list[str] | None = None,
        *,
        auto_morph: bool = True,
        auto_confirm: bool = True,
        **kwargs: Any,
    ) -> dict[str, Any]:
        req = list(perms or [])
        ui_requests.append((req, auto_morph, auto_confirm))
        for p in req:
            if p not in box["granted"]:
                box["granted"].append(p)
        return {
            "ok": True,
            "outcome": "allowed",
            "data": {
                "granted": req,
                "auto_confirmed_steps": [
                    {"activity": "GrantPermissionsActivity", "label": "确定", "x": 900, "y": 2500}
                ],
            },
        }

    session.perm_request = fake_perm_request  # type: ignore[method-assign]

    # auto_confirm=False does not invoke UI fallback and preserves shell_denied in failed
    g_no_ui = session.perm_grant(["READ_CONTACTS"], auto_confirm=False)
    assert g_no_ui["outcome"] == "denied"
    assert g_no_ui["data"]["actions"]["failed"][0]["status"] == "shell_denied"
    assert ui_requests == []

    # auto_confirm=True falls back to perm_request seamlessly
    g_ui = session.perm_grant(["READ_CONTACTS"], auto_confirm=True)
    assert g_ui["outcome"] == "allowed"
    assert g_ui["data"]["actions"]["granted_via_ui"] == ["android.permission.READ_CONTACTS"]
    assert g_ui["data"]["actions"]["failed"] == []
    assert ui_requests == [(["android.permission.READ_CONTACTS"], False, True)]

    # perm_set(presets=["zero"]) triggers uninstall + clean respawn when pm_revoke returns shell_denied
    s_zero = session.perm_set(presets=["zero"])
    assert s_zero["outcome"] == "allowed"
    assert box["uninstalled"] == ["dev.catdroid.permtest"]
    assert s_zero["data"]["declared"] == []
    assert s_zero["data"]["granted"] == []


def test_resolve_unlock_pin_file_precedence_and_wireless_ro_serialno(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from catdroid.adb import LockscreenController

    pin_dir = tmp_path / "pins"
    pin_dir.mkdir(parents=True)
    explicit_pin = tmp_path / "explicit.pin"
    explicit_pin.write_text("112233\n", encoding="utf-8")
    env_pin = tmp_path / "env.pin"
    env_pin.write_text("112233\n", encoding="utf-8")
    usb_pin = pin_dir / "usb_dev_1.pin"
    usb_pin.write_text("112233\n", encoding="utf-8")
    hw_pin = pin_dir / "8dc3679c.pin"
    hw_pin.write_text("112233\n", encoding="utf-8")

    monkeypatch.setenv("CATDROID_PIN_DIR", str(pin_dir))

    wireless_client = AdbClient(serial="192.168.7.206:35047", adb_path="/usr/bin/adb")
    monkeypatch.setattr(
        wireless_client.transport,
        "shell",
        lambda cmd, timeout=5.0: subprocess.CompletedProcess(
            ["shell", cmd], 0, "8dc3679c\n", ""
        ),
    )

    # 1) Explicit arg wins over env var and pin_dir
    monkeypatch.setenv("CATDROID_UNLOCK_PIN_FILE", str(env_pin))
    assert wireless_client.resolve_unlock_pin_file(explicit_pin) == explicit_pin

    # 2) Env var wins over pin_dir
    assert wireless_client.resolve_unlock_pin_file() == env_pin

    # 3) Wireless ip:port falls back safely via ro.serialno -> <pin_dir>/8dc3679c.pin
    monkeypatch.delenv("CATDROID_UNLOCK_PIN_FILE", raising=False)
    assert wireless_client.resolve_unlock_pin_file() == hw_pin

    # 4) Direct serial <pin_dir>/<serial>.pin wins without querying ro.serialno
    usb_client = AdbClient(serial="usb_dev_1", adb_path="/usr/bin/adb")
    monkeypatch.setattr(
        usb_client.transport,
        "shell",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("unexpected shell call")),
    )
    assert usb_client.resolve_unlock_pin_file() == usb_pin


def test_install_apk_auto_resolves_pin_file_from_ro_serialno_when_locked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pin_dir = tmp_path / "pins"
    pin_dir.mkdir(parents=True)
    hw_pin = pin_dir / "8dc3679c.pin"
    hw_pin.write_text("112233\n", encoding="utf-8")
    monkeypatch.setenv("CATDROID_PIN_DIR", str(pin_dir))

    client = AdbClient(serial="192.168.7.206:35047", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)
    monkeypatch.setattr(
        client.transport,
        "shell",
        lambda cmd, timeout=5.0: subprocess.CompletedProcess(
            ["shell", cmd], 0, "8dc3679c\n" if "ro.serialno" in cmd else "", ""
        ),
    )
    monkeypatch.setattr(client.lockscreen, "is_screen_locked", lambda: True)
    unlock_calls: list[Any] = []
    monkeypatch.setattr(
        client.lockscreen,
        "unlock_device",
        lambda p: (
            unlock_calls.append(p)
            or {"attempted": True, "unlocked": True, "still_locked": False}
        ),
    )

    monkeypatch.setattr(
        client.transport,
        "run",
        lambda args, timeout=20.0: subprocess.CompletedProcess(args, 0, "Success\n", ""),
    )

    res = client.install_apk(b"fake-apk", auto_confirm=False)
    assert res["installed"] is True
    assert res["unlock"]["unlocked"] is True
    assert unlock_calls == [hw_pin]


def test_demo_runner_auto_resolves_pin_file_when_locked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fake_transport: Any
) -> None:
    from catdroid.adb import LockscreenController

    pin_dir = tmp_path / "pins"
    pin_dir.mkdir(parents=True)
    serial_pin = pin_dir / "FAKE_SERIAL.pin"
    serial_pin.write_text("112233\n", encoding="utf-8")
    monkeypatch.setenv("CATDROID_PIN_DIR", str(pin_dir))

    fake_transport.locked = True
    lock = LockscreenController(fake_transport)
    seen_pins: list[Any] = []

    def _fake_unlock(pin_file: str | Path) -> dict[str, Any]:
        seen_pins.append(pin_file)
        fake_transport.locked = False
        return {"attempted": True, "unlocked": True, "still_locked": False}

    fake_transport.resolve_unlock_pin_file = lock.resolve_unlock_pin_file
    fake_transport.unlock_device = _fake_unlock

    out_dir = tmp_path / "demo-out"
    out_dir.mkdir()
    runner = DemoRunner(
        fake_transport,
        {"steps": [{"op": "sleep", "seconds": 0}]},
        out_dir,
        no_record=True,
    )
    trace = runner.run()
    assert trace["passed"] is True
    assert seen_pins == [serial_pin]
