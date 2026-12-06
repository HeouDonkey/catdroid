"""Regression tests for CatDroid inbox fixes (B1, B2, F4, F5, D1, D2)."""

from __future__ import annotations

import io
import json
import re
import struct
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.adb import (
    AdbClient,
    AdbError,
    detect_auth_blocker,
    is_lockscreen_auth_reason,
    list_devices,
    merge_manifest_surface,
    parse_dumpsys_package,
)
from catdroid.cli import main as cli_main
from catdroid.mcp import server as mcp_server_module
from catdroid.sdk.session import CatDroidSession
from catdroid.spawn import ManifestSpec, derive_package_for_alias, parse_manifest_axml
from catdroid.spawn.axml import (
    ANDROID_NS,
    ANDROID_PREFIX,
    Attr,
    Element,
    RES_XML_END_NAMESPACE_TYPE,
    RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE,
    _StringTable,
    _android_bool,
    _android_str,
    _assign_lines,
    _build_resource_map_chunk,
    _build_string_pool_chunk,
    _emit_element_chunks,
    _ns_chunk,
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[mK]")


def _cli() -> CliRunner:
    return CliRunner()


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def _compile_element_axml(tree: Element) -> bytes:
    """Compile an arbitrary ``Element`` tree into binary AXML using CatDroid's encoder chunks."""
    _assign_lines(tree, [1])
    st = _StringTable()
    st.register_string(ANDROID_PREFIX)
    st.register_string(ANDROID_NS)
    st.collect_tree(tree)
    st.seal()

    sp_chunk = _build_string_pool_chunk(st.strings)
    rmap_chunk = _build_resource_map_chunk(st.resource_ids)
    body = bytearray()
    prefix_idx = st.idx(ANDROID_PREFIX)
    uri_idx = st.idx(ANDROID_NS)
    body.extend(_ns_chunk(RES_XML_START_NAMESPACE_TYPE, prefix_idx, uri_idx, 1))
    _emit_element_chunks(tree, st, body)
    body.extend(_ns_chunk(RES_XML_END_NAMESPACE_TYPE, prefix_idx, uri_idx, tree.line))
    total_size = 8 + len(sp_chunk) + len(rmap_chunk) + len(body)
    return struct.pack("<HHI", RES_XML_TYPE, 8, total_size) + sp_chunk + rmap_chunk + bytes(body)


# ---------------------------------------------------------------------------
# B1: CATDROID_SERIAL / -s / --all device scoping BEFORE probing devices
# ---------------------------------------------------------------------------


def test_b1_list_devices_scopes_before_probing(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.adb import DeviceInventory

    adb_devices_stdout = (
        "List of devices attached\n"
        "8dc3679c               device usb:1-1 product:x model:Redmi device:redmi\n"
        "29221FDHOW87ZM         device usb:1-2 product:y model:Pixel_7_Pro device:cheetah\n"
    )
    probed_props: list[str] = []
    probed_probes: list[str] = []
    probed_users: list[str] = []

    monkeypatch.setattr(
        "catdroid.adb.inventory.subprocess.run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, adb_devices_stdout, ""),
    )
    monkeypatch.setattr(
        DeviceInventory,
        "read_props",
        lambda self: (probed_props.append(self.transport.serial) or {"model": self.transport.serial, "sdk": "37"}),
    )
    monkeypatch.setattr(
        DeviceInventory,
        "detect_installed_probes",
        lambda self: (probed_probes.append(self.transport.serial) or []),
    )
    monkeypatch.setattr(
        DeviceInventory,
        "list_users",
        lambda self: (probed_users.append(self.transport.serial) or []),
    )

    # 1. CATDROID_SERIAL prevents touching non-target device completely.
    monkeypatch.setenv("CATDROID_SERIAL", "8dc3679c")
    devs = list_devices(adb_path="/usr/bin/adb", include_users=True)
    assert [d.serial for d in devs] == ["8dc3679c"]
    assert probed_props == ["8dc3679c"]
    assert probed_probes == ["8dc3679c"]
    assert probed_users == ["8dc3679c"]
    assert "29221FDHOW87ZM" not in probed_props

    # 2. Explicit serial overrides CATDROID_SERIAL.
    probed_props.clear()
    probed_probes.clear()
    probed_users.clear()
    devs2 = list_devices(adb_path="/usr/bin/adb", serial="29221FDHOW87ZM")
    assert [d.serial for d in devs2] == ["29221FDHOW87ZM"]
    assert probed_props == ["29221FDHOW87ZM"]

    # 3. all_devices=True overrides CATDROID_SERIAL.
    probed_props.clear()
    devs3 = list_devices(adb_path="/usr/bin/adb", all_devices=True)
    assert [d.serial for d in devs3] == ["8dc3679c", "29221FDHOW87ZM"]
    assert probed_props == ["8dc3679c", "29221FDHOW87ZM"]

    # 4. AdbClient._resolve_serial with unset CATDROID_SERIAL detects ambiguity without read_props.
    monkeypatch.delenv("CATDROID_SERIAL", raising=False)
    probed_props.clear()
    with pytest.raises(AdbError) as exc:
        AdbClient(serial=None, adb_path="/usr/bin/adb")
    assert exc.value.code == "ERR_MULTIPLE_DEVICES"
    assert probed_props == []


def test_b1_cli_devices_and_doctor_and_mcp_scoping(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.adb.client import DeviceRecord
    from catdroid.toolchain import ToolchainInfo

    calls: list[dict[str, Any]] = []

    def fake_list_devices(*args: Any, **kwargs: Any) -> list[DeviceRecord]:
        calls.append({"args": args, **kwargs})
        env_ser = kwargs.get("serial")
        all_devs = kwargs.get("all_devices", False)
        import os

        eff = env_ser or (None if all_devs else (os.environ.get("CATDROID_SERIAL") or None))
        pool = [
            DeviceRecord(serial="8dc3679c", state="device", model="Redmi"),
            DeviceRecord(serial="29221FDHOW87ZM", state="device", model="Pixel"),
        ]
        return [d for d in pool if eff is None or d.serial == eff]

    monkeypatch.setattr(cli_main, "list_devices", fake_list_devices)
    monkeypatch.setattr(
        cli_main,
        "inspect_toolchain",
        lambda: ToolchainInfo(
            sdk_roots=[],
            adb="/usr/bin/adb",
            javac=None,
            d8=None,
            aapt2=None,
            apksigner=None,
            zipalign=None,
            android_jars=[],
        ),
    )
    monkeypatch.setattr(cli_main, "load_agent_dex", lambda: b"dex\n035\x00")
    monkeypatch.setenv("CATDROID_SERIAL", "8dc3679c")

    runner = _cli()
    # CLI devices honors CATDROID_SERIAL
    r_env = runner.invoke(cli_main.app, ["devices", "--json"])
    assert r_env.exit_code == 0, r_env.output
    p_env = json.loads(r_env.stdout)
    assert [d["serial"] for d in p_env["data"]["devices"]] == ["8dc3679c"]
    assert p_env["data"]["serial_filter"] == "8dc3679c"
    assert p_env["data"]["scope"] == "single"

    # CLI devices --all ignores CATDROID_SERIAL
    r_all = runner.invoke(cli_main.app, ["devices", "--all", "--json"])
    assert r_all.exit_code == 0, r_all.output
    p_all = json.loads(r_all.stdout)
    assert p_all["count"] == 2
    assert p_all["data"]["serial_filter"] is None
    assert p_all["data"]["scope"] == "all"

    # CLI devices --all -s X rejected cleanly
    r_bad = runner.invoke(cli_main.app, ["devices", "--all", "-s", "8dc3679c", "--json"])
    assert r_bad.exit_code == 1
    assert json.loads(r_bad.stdout)["ok"] is False

    # CLI doctor supports global --json, -s, --all, and rejects --all + -s
    r_doc = runner.invoke(cli_main.app, ["--json", "doctor"])
    assert r_doc.exit_code == 0, r_doc.output
    assert [d["serial"] for d in json.loads(r_doc.stdout)["devices"]] == ["8dc3679c"]

    r_doc_all = runner.invoke(cli_main.app, ["doctor", "--all", "--json"])
    assert r_doc_all.exit_code == 0, r_doc_all.output
    assert len(json.loads(r_doc_all.stdout)["devices"]) == 2

    r_doc_bad = runner.invoke(cli_main.app, ["--json", "doctor", "--all", "-s", "8dc3679c"])
    assert r_doc_bad.exit_code == 1
    assert json.loads(r_doc_bad.stdout)["ok"] is False

    # MCP catdroid_devices: zero-arg compatibility + CATDROID_SERIAL reflection + serial/all_devices
    class _Dev:
        def __init__(self, serial: str) -> None:
            self.serial = serial

        def to_dict(self) -> dict[str, Any]:
            return {"serial": self.serial}

    monkeypatch.setattr(mcp_server_module, "list_devices", lambda: [_Dev("8dc3679c"), _Dev("OTHER")])
    mcp_env = mcp_server_module.catdroid_devices()
    assert [d["serial"] for d in mcp_env["devices"]] == ["8dc3679c"]
    assert mcp_env["serial_filter"] == "8dc3679c"
    assert mcp_env["scope"] == "single"

    mcp_calls: list[dict[str, Any]] = []
    monkeypatch.setattr(
        mcp_server_module,
        "list_devices",
        lambda **kw: (mcp_calls.append(kw) or [_Dev("8dc3679c"), _Dev("OTHER")]),
    )
    mcp_all = mcp_server_module.catdroid_devices(all_devices=True)
    assert mcp_calls[-1] == {"serial": None, "all_devices": True}
    assert mcp_all["count"] == 2
    assert mcp_all["scope"] == "all"

    mcp_bad = mcp_server_module.catdroid_devices(serial="8dc3679c", all_devices=True)
    assert mcp_bad["ok"] is False


# ---------------------------------------------------------------------------
# B2: <path-permission> & <grant-uri-permission> AXML parsing + surface merge
# ---------------------------------------------------------------------------


def test_b2_path_permissions_and_grant_uri_patterns_roundtrip() -> None:
    provider = Element(
        "provider",
        [
            _android_str("name", "com.android.providers.downloads.provider.DownloadProvider"),
            _android_str("authorities", "downloads"),
            _android_bool("exported", True),
        ],
        [
            Element(
                "path-permission",
                [
                    _android_str("path", "/exact"),
                    _android_str("readPermission", "com.p.READ"),
                    _android_str("writePermission", "com.p.WRITE"),
                ],
                [],
            ),
            Element(
                "path-permission",
                [
                    _android_str("pathPrefix", "/my_downloads"),
                    _android_str("permission", "android.permission.INTERNET"),
                ],
                [],
            ),
            Element(
                "path-permission",
                [
                    _android_str("pathPattern", "/items/.*"),
                    _android_str("permission", "com.p.BASE"),
                    _android_str("writePermission", "com.p.WRITE_ONLY"),
                ],
                [],
            ),
            Element(
                "path-permission",
                [
                    _android_str("pathSuffix", "/xl_download_bytes_limit_over_mobile"),
                    _android_str("permission", "android.permission.ACCESS_ALL_DOWNLOADS"),
                ],
                [],
            ),
            Element(
                "path-permission",
                [
                    _android_str("pathAdvancedPattern", "/adv/[0-9]+"),
                    _android_str("permission", "com.p.ADV"),
                ],
                [],
            ),
            Element("grant-uri-permission", [_android_str("path", "/exact")], []),
            Element("grant-uri-permission", [_android_str("pathPrefix", "/all_downloads/")], []),
            Element("grant-uri-permission", [_android_str("pathPattern", "/pat/.*")], []),
            Element("grant-uri-permission", [_android_str("pathSuffix", "/suf")], []),
            Element("grant-uri-permission", [_android_str("pathAdvancedPattern", "/adv/.*")], []),
        ],
    )
    manifest_tree = Element(
        "manifest",
        [Attr(None, "package", 0x03, "com.android.providers.downloads")],
        [Element("application", [], [provider])],
    )
    axml_bytes = _compile_element_axml(manifest_tree)

    parsed = parse_manifest_axml(axml_bytes)
    prov = parsed["providers"][0]
    pps = prov["path_permissions"]
    assert len(pps) == 5

    assert pps[0] == {
        "path": "/exact",
        "path_prefix": None,
        "path_pattern": None,
        "path_suffix": None,
        "path_advanced_pattern": None,
        "match_type": "path",
        "pattern": "/exact",
        "permission": None,
        "read_permission": "com.p.READ",
        "write_permission": "com.p.WRITE",
    }
    assert pps[1]["path_prefix"] == "/my_downloads"
    assert pps[1]["match_type"] == "path_prefix"
    assert pps[1]["pattern"] == "/my_downloads"
    assert pps[1]["permission"] == "android.permission.INTERNET"
    assert pps[1]["read_permission"] == "android.permission.INTERNET"
    assert pps[1]["write_permission"] == "android.permission.INTERNET"

    assert pps[2]["path_pattern"] == "/items/.*"
    assert pps[2]["match_type"] == "path_pattern"
    assert pps[2]["read_permission"] == "com.p.BASE"
    assert pps[2]["write_permission"] == "com.p.WRITE_ONLY"

    assert pps[3]["path_suffix"] == "/xl_download_bytes_limit_over_mobile"
    assert pps[3]["match_type"] == "path_suffix"
    assert pps[3]["read_permission"] == "android.permission.ACCESS_ALL_DOWNLOADS"
    assert pps[3]["write_permission"] == "android.permission.ACCESS_ALL_DOWNLOADS"

    assert pps[4]["path_advanced_pattern"] == "/adv/[0-9]+"
    assert pps[4]["match_type"] == "path_advanced_pattern"
    assert pps[4]["read_permission"] == "com.p.ADV"

    assert prov["grant_uri_permission_patterns"] == [
        "/exact",
        "prefix:/all_downloads/",
        "pattern:/pat/.*",
        "suffix:/suf",
        "advanced:/adv/.*",
    ]

    surface = parse_dumpsys_package(
        "Package [com.android.providers.downloads]\n  versionCode=1 minSdk=29 targetSdk=35\n",
        "com.android.providers.downloads",
    )
    merged = merge_manifest_surface(surface, axml_bytes)
    assert len(merged["path_permissions"]) == 5
    assert merged["path_permissions"][1]["component"] == "com.android.providers.downloads.provider.DownloadProvider"
    assert merged["path_permissions"][1]["path_prefix"] == "/my_downloads"
    assert merged["path_permissions"][1]["read_permission"] == "android.permission.INTERNET"
    assert merged["manifest_components"]["providers"][0]["grant_uri_permission_patterns"] == prov["grant_uri_permission_patterns"]


# ---------------------------------------------------------------------------
# F4: Lockscreen auth guidance + secure --unlock-pin-file
# ---------------------------------------------------------------------------


def test_f4_lockscreen_detection_and_err_install_requires_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    miui_lock_xml = (
        '<hierarchy rotation="0">'
        '<node text="请用数字密码或指纹解锁" class="android.widget.TextView" bounds="[0,0][500,100]" />'
        "</hierarchy>"
    )
    reason = detect_auth_blocker(miui_lock_xml)
    assert reason is not None
    assert is_lockscreen_auth_reason(reason) is True

    for phrase in ("解锁", "锁屏", "数字密码", "指纹解锁", "图案", "Unlock screen", "Keyguard", "Enter PIN", "passcode"):
        assert is_lockscreen_auth_reason(phrase) is True, phrase
    assert is_lockscreen_auth_reason("Verify your identity") is False
    assert is_lockscreen_auth_reason(None) is False

    client = AdbClient(serial="8dc3679c", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)
    monkeypatch.setattr(client.lockscreen, "ensure_screen_awake", lambda: {"woke": False, "still_locked": True})
    monkeypatch.setattr(client.lockscreen, "is_screen_locked", lambda: True)
    monkeypatch.setattr(
        "catdroid.adb.installer.try_auto_confirm_once",
        lambda adb, *, kind, last_tap=None: {
            "status": "auth_required",
            "activity": "com.miui.securitycenter/com.miui.permcenter.install.AdbInstallActivity",
            "reason": reason,
        },
    )

    class _SlowPopen:
        def __init__(self, *a: Any, **kw: Any) -> None:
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

    with pytest.raises(AdbError) as exc:
        client.install_apk(b"fake-apk", auto_confirm=True)
    assert exc.value.code == "ERR_INSTALL_REQUIRES_AUTH"
    assert "--unlock-pin-file" in exc.value.message
    assert exc.value.details["screen_locked"] is True
    assert exc.value.details["lockscreen_detected"] is True
    assert "--unlock-pin-file" in exc.value.details["hint"]


def test_f4_unlock_device_reads_file_and_stdin_without_leaking_secret(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret_pin = "246810"
    pin_file = tmp_path / "pin.txt"
    pin_file.write_text(f"{secret_pin}\n", encoding="utf-8")

    client = AdbClient(serial="8dc3679c", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.lockscreen, "ensure_screen_awake", lambda: {"woke": True, "still_locked": True})
    monkeypatch.setattr("catdroid.adb.lockscreen.time.sleep", lambda _s: None)

    # 1. Empty / multiline / NUL rejected without leaking secret
    bad_empty = tmp_path / "empty.txt"
    bad_empty.write_text("\n", encoding="utf-8")
    with pytest.raises(ValueError, match="empty"):
        client.unlock_device(bad_empty)

    bad_multi = tmp_path / "multi.txt"
    bad_multi.write_text("1234\n5678\n", encoding="utf-8")
    with pytest.raises(ValueError) as multi_exc:
        client.unlock_device(bad_multi)
    assert "1234" not in str(multi_exc.value) and "5678" not in str(multi_exc.value)

    # 2. Already unlocked returns early
    monkeypatch.setattr(client.lockscreen, "is_screen_locked", lambda: False)
    already = client.unlock_device(pin_file)
    assert already == {"attempted": False, "unlocked": True, "already_unlocked": True, "still_locked": False}

    # 3. Locked -> parses Override size, swipes, pipes PIN only via stdin (never argv)
    lock_states = iter([True, False])
    monkeypatch.setattr(client.lockscreen, "is_screen_locked", lambda: next(lock_states, False))
    swipes: list[tuple[int, int, int, int, int]] = []
    monkeypatch.setattr(client.transport, "swipe", lambda x1, y1, x2, y2, dur=300: swipes.append((x1, y1, x2, y2, dur)))
    monkeypatch.setattr(
        client.transport,
        "run",
        lambda args, **kw: subprocess.CompletedProcess(args, 0, "Physical size: 1080x2400\nOverride size: 1200x2600\n", ""),
    )

    seen_subproc: list[dict[str, Any]] = []

    def fake_subproc(cmd: list[str], *, input: str | None = None, **kw: Any) -> subprocess.CompletedProcess[str]:
        seen_subproc.append({"cmd": list(cmd), "input": input})
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("catdroid.adb.lockscreen.subprocess.run", fake_subproc)
    res = client.unlock_device(pin_file)
    assert res["attempted"] is True
    assert res["unlocked"] is True
    assert res["still_locked"] is False
    assert res["input_method"] == "digit_keyevents"
    assert res["keyguard_showing"] is False
    assert res["device_locked"] is False
    assert secret_pin not in json.dumps(res)
    assert swipes == [(600, 2080, 600, 650, 300)]
    assert seen_subproc[0]["cmd"] == ["/usr/bin/adb", "-s", "8dc3679c", "shell", "sh"]
    assert all(ch not in str(arg) for arg in seen_subproc[0]["cmd"] for ch in (secret_pin, "KEYCODE_2"))
    for ch in secret_pin:
        assert f"input keyevent KEYCODE_{ch}" in (seen_subproc[0]["input"] or "")

    # 3b. Alphanumeric password uses input text via stdin (never argv), and KEYCODE_ENTER
    # is sent if digits alone leave screen locked
    pass_file = tmp_path / "pass.txt"
    pass_secret = "Pass#2026"
    pass_file.write_text(f"{pass_secret}\n", encoding="utf-8")
    lock_states_pass = iter([True, False])
    monkeypatch.setattr(client.lockscreen, "is_screen_locked", lambda: next(lock_states_pass, False))
    res_pass = client.unlock_device(pass_file)
    assert res_pass["unlocked"] is True
    assert res_pass["input_method"] == "input_text"
    assert pass_secret not in json.dumps(res_pass)
    assert seen_subproc[1]["cmd"] == ["/usr/bin/adb", "-s", "8dc3679c", "shell", "sh"]
    assert all(pass_secret not in str(arg) for arg in seen_subproc[1]["cmd"])
    assert pass_secret in (seen_subproc[1]["input"] or "")
    assert "KEYCODE_ENTER" in (seen_subproc[1]["input"] or "")

    # 4. Stdin '-' path and TimeoutExpired never leak PIN
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{secret_pin}\n"))
    lock_states2 = iter([True, False])
    monkeypatch.setattr(client.lockscreen, "is_screen_locked", lambda: next(lock_states2, False))

    def fake_timeout(*a: Any, **kw: Any) -> Any:
        raise subprocess.TimeoutExpired(["adb"], 10.0)

    monkeypatch.setattr("catdroid.adb.lockscreen.subprocess.run", fake_timeout)
    with pytest.raises(AdbError) as t_exc:
        client.unlock_device("-")
    assert t_exc.value.code == "ERR_ADB_TIMEOUT"
    assert secret_pin not in t_exc.value.message


def test_f4_install_apk_and_cli_mcp_unlock_plumbing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pin_file = tmp_path / "pin.txt"
    pin_file.write_text("1122\n", encoding="utf-8")

    # Pre-install unlock + in-flight auth_required unlock
    client = AdbClient(serial="8dc3679c", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)
    unlock_calls: list[Any] = []
    monkeypatch.setattr(
        client.lockscreen,
        "unlock_device",
        lambda p: (unlock_calls.append(p) or {"attempted": True, "unlocked": True, "still_locked": False}),
    )
    monkeypatch.setattr(client.lockscreen, "is_screen_locked", lambda: True)
    monkeypatch.setattr(client.lockscreen, "ensure_screen_awake", lambda: {"woke": False, "still_locked": False})
    monkeypatch.setattr("catdroid.adb.installer.try_auto_confirm_once", lambda *a, **k: {"status": "auth_required", "activity": "AdbInstallActivity", "reason": "解锁"})

    class _OneTickPopen:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self.calls = 0
            self.returncode = 0

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            self.calls += 1
            if self.calls == 1:
                raise subprocess.TimeoutExpired("adb", timeout or 0.5)
            return "Success\n", ""

        def poll(self) -> int | None:
            return 0 if self.calls >= 2 else None

        def kill(self) -> None:
            pass

    ticks = iter([0.0, 0.9, 1.2])
    monkeypatch.setattr("catdroid.adb.installer.subprocess.Popen", _OneTickPopen)
    monkeypatch.setattr("catdroid.adb.installer.time.monotonic", lambda: next(ticks, 1.5))

    res = client.install_apk(b"apk", auto_confirm=True, unlock_pin_file=pin_file)
    assert res["installed"] is True
    assert res["unlock"]["unlocked"] is True
    assert len(unlock_calls) == 2  # once pre-install, once in-flight on lockscreen

    # CLI spawn/install and MCP catdroid_spawn forward unlock_pin_file
    seen: list[tuple[str, dict[str, Any]]] = []

    class _FakeSess:
        def __init__(self, **_: Any) -> None:
            pass

        def spawn(self, spec: ManifestSpec, **kw: Any) -> dict[str, Any]:
            seen.append(("spawn", kw))
            return {"ok": True, "outcome": "allowed", "data": {"pkg": spec.package_name}}

        def install_apk(self, apk_path: Any, **kw: Any) -> dict[str, Any]:
            seen.append(("install_apk", kw))
            return {"ok": True, "outcome": "allowed", "data": {}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeSess)
    apk = tmp_path / "a.apk"
    apk.write_bytes(b"PK\x03\x04")

    r1 = _cli().invoke(cli_main.app, ["spawn", "--unlock-pin-file", str(pin_file), "--json"])
    r2 = _cli().invoke(cli_main.app, ["install", str(apk), "--unlock-pin-file", str(pin_file), "--json"])
    assert r1.exit_code == 0 and r2.exit_code == 0
    assert seen[0] == ("spawn", {**seen[0][1], "unlock_pin_file": str(pin_file)})
    assert seen[1] == ("install_apk", {**seen[1][1], "unlock_pin_file": str(pin_file)})

    monkeypatch.setattr(mcp_server_module, "CatDroidSession", _FakeSess)
    m_res = mcp_server_module.catdroid_spawn(action="spawn", unlock_pin_file=str(pin_file))
    assert m_res["ok"] is True
    assert seen[-1][1]["unlock_pin_file"] == str(pin_file)


# ---------------------------------------------------------------------------
# F5: spawn --alias derives unique package name unless --pkg is given
# ---------------------------------------------------------------------------


def test_f5_derive_package_for_alias_and_cli_mcp_plumbing(monkeypatch: pytest.MonkeyPatch) -> None:
    assert derive_package_for_alias(None) == "dev.catdroid.agent"
    assert derive_package_for_alias("") == "dev.catdroid.agent"
    assert derive_package_for_alias("default") == "dev.catdroid.agent"
    assert derive_package_for_alias("DEFAULT") == "dev.catdroid.agent"
    assert derive_package_for_alias("hunt1") == "dev.catdroid.agent.hunt1"
    assert derive_package_for_alias("hdrlk-victim") == "dev.catdroid.agent.hdrlk_victim"
    assert derive_package_for_alias("2fa") == "dev.catdroid.agent.p_2fa"
    assert derive_package_for_alias("class") == "dev.catdroid.agent.p_class"
    assert derive_package_for_alias("a.b/c") == "dev.catdroid.agent.a_b_c"

    uni = derive_package_for_alias("探针")
    assert uni.startswith("dev.catdroid.agent.p_")
    long_pkg = derive_package_for_alias("a" * 70)
    assert len(long_pkg.removeprefix("dev.catdroid.agent.")) <= 48

    for candidate in (
        derive_package_for_alias("hunt1"),
        derive_package_for_alias("hdrlk-victim"),
        derive_package_for_alias("2fa"),
        derive_package_for_alias("class"),
        uni,
        long_pkg,
    ):
        assert ManifestSpec(package_name=candidate).package_name == candidate

    spawned_pkgs: list[tuple[str, str]] = []

    class _AliasSess:
        def __init__(self, **_: Any) -> None:
            pass

        def spawn(self, spec: ManifestSpec, **kw: Any) -> dict[str, Any]:
            spawned_pkgs.append((kw["alias"], spec.package_name))
            return {"ok": True, "outcome": "allowed", "data": {"pkg": spec.package_name}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _AliasSess)
    runner = _cli()
    assert runner.invoke(cli_main.app, ["spawn", "-a", "victim", "--json"]).exit_code == 0
    assert runner.invoke(cli_main.app, ["spawn", "-a", "atk", "--json"]).exit_code == 0
    assert runner.invoke(cli_main.app, ["spawn", "-a", "default", "--json"]).exit_code == 0
    assert runner.invoke(cli_main.app, ["spawn", "-a", "victim", "--pkg", "com.custom.probe", "--json"]).exit_code == 0

    assert spawned_pkgs == [
        ("victim", "dev.catdroid.agent.victim"),
        ("atk", "dev.catdroid.agent.atk"),
        ("default", "dev.catdroid.agent"),
        ("victim", "com.custom.probe"),
    ]

    monkeypatch.setattr(mcp_server_module, "CatDroidSession", _AliasSess)
    mcp_server_module.catdroid_spawn(action="spawn", alias="victim")
    assert spawned_pkgs[-1] == ("victim", "dev.catdroid.agent.victim")


# ---------------------------------------------------------------------------
# D1: perm grant / perm set report auto_added_permissions
# ---------------------------------------------------------------------------


def test_d1_perm_grant_and_set_report_auto_added_permissions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("catdroid.sdk.session.state.get_probe_record", lambda *a, **k: None)

    def _make_session(*, synthesize_local_net: bool) -> CatDroidSession:
        state_box: dict[str, Any] = {"installed": True, "declared": [], "granted": []}

        class _Adb:
            def is_package_installed(self, pkg: str) -> bool:
                return bool(state_box["installed"])

            def appops_get(self, pkg: str) -> dict[str, str]:
                return {}

            def pm_grant(self, pkg: str, perm: str) -> dict[str, Any]:
                return {"permission": perm, "ok": True, "status": "granted", "raw": ""}

            def pm_revoke(self, pkg: str, perm: str) -> dict[str, Any]:
                return {
                    "permission": perm,
                    "ok": False,
                    "status": "not_changeable",
                    "raw": f"Permission {perm} is not a changeable permission type",
                }

        class _Agent:
            def request(self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
                assert op == "env.info"
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": 100,
                    "epoch": "ep",
                    "data": {
                        "requested_permissions": list(state_box["declared"]),
                        "granted_permissions": list(state_box["granted"]),
                    },
                }

        sess = CatDroidSession.__new__(CatDroidSession)
        sess.adb = _Adb()  # type: ignore[assignment]
        sess.serial = "SER"
        sess.alias = "atk"
        sess.pkg = "dev.catdroid.agent.atk"
        sess.timeout_s = 10.0
        sess.agent = _Agent()  # type: ignore[assignment]

        def fake_spawn(spec: ManifestSpec, **kw: Any) -> dict[str, Any]:
            declared = list(spec.permissions)
            if synthesize_local_net and "android.permission.INTERNET" in declared:
                if "android.permission.ACCESS_LOCAL_NETWORK" not in declared:
                    declared = ["android.permission.ACCESS_LOCAL_NETWORK", *declared]
            state_box["declared"] = declared
            state_box["granted"] = list(declared)
            return {"ok": True, "outcome": "allowed", "install": {"installed": True}}

        sess.spawn = fake_spawn  # type: ignore[method-assign]
        return sess

    s_extra = _make_session(synthesize_local_net=True)
    res_grant = s_extra.perm_grant(["INTERNET"])
    assert res_grant["data"]["auto_added_permissions"] == ["android.permission.ACCESS_LOCAL_NETWORK"]

    s_extra2 = _make_session(synthesize_local_net=True)
    res_set = s_extra2.perm_set(["INTERNET"])
    assert res_set["data"]["auto_added_permissions"] == ["android.permission.ACCESS_LOCAL_NETWORK"]

    s_clean = _make_session(synthesize_local_net=False)
    assert s_clean.perm_grant(["INTERNET"])["data"]["auto_added_permissions"] == []
    assert s_clean.perm_set(["INTERNET"])["data"]["auto_added_permissions"] == []


# ---------------------------------------------------------------------------
# D2: provider call accepts --uri and documents examples in --help
# ---------------------------------------------------------------------------


def test_d2_provider_call_supports_positional_and_uri_flag_and_help(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class _FakeProvSess:
        def __init__(self, **_: Any) -> None:
            pass

        def provider_call(self, uri: str, method: str, **kw: Any) -> dict[str, Any]:
            calls.append({"uri": uri, "method": method, **kw})
            return {"ok": True, "outcome": "allowed", "data": {"uri": uri}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeProvSess)
    runner = _cli()

    r_pos = runner.invoke(cli_main.app, ["provider", "call", "content://com.x.docs/doc/1", "-m", "get", "--json"])
    assert r_pos.exit_code == 0, r_pos.output
    assert calls[-1]["uri"] == "content://com.x.docs/doc/1"

    r_opt = runner.invoke(cli_main.app, ["provider", "call", "--uri", "content://com.x.docs/doc/2", "-m", "get", "--json"])
    assert r_opt.exit_code == 0, r_opt.output
    assert calls[-1]["uri"] == "content://com.x.docs/doc/2"

    r_missing = runner.invoke(cli_main.app, ["provider", "call", "-m", "get", "--json"])
    assert r_missing.exit_code == 1
    assert json.loads(r_missing.stdout)["ok"] is False

    r_conflict = runner.invoke(
        cli_main.app,
        ["provider", "call", "content://a", "--uri", "content://b", "-m", "get", "--json"],
    )
    assert r_conflict.exit_code == 1
    assert json.loads(r_conflict.stdout)["ok"] is False

    r_help = runner.invoke(cli_main.app, ["provider", "call", "--help"])
    assert r_help.exit_code == 0
    help_text = _strip_ansi(r_help.output)
    assert "--uri" in help_text
    assert "Examples:" in help_text
    assert "catdroid provider call --uri" in help_text


# ---------------------------------------------------------------------------
# F8: Symmetric standalone package uninstall (SDK + CLI + MCP)
# ---------------------------------------------------------------------------


def test_f8_uninstall_sdk_cli_and_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeUninstallAdb:
        def __init__(self, result: dict[str, Any]) -> None:
            self.calls: list[str] = []
            self._result = result

        def uninstall(self, pkg: str) -> dict[str, Any]:
            self.calls.append(pkg)
            return dict(self._result)

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.serial = "SER"
    sess.adb = _FakeUninstallAdb({"package_name": "com.example.poc", "uninstalled": True, "adb_output": "Success"})  # type: ignore[assignment]
    res_ok = sess.uninstall_apk("com.example.poc")
    assert res_ok["ok"] is True
    assert res_ok["outcome"] == "allowed"
    assert res_ok["package_name"] == "com.example.poc"
    assert res_ok["uninstall"]["uninstalled"] is True

    sess.adb = _FakeUninstallAdb(
        {"package_name": "com.example.missing", "uninstalled": False, "adb_output": "Failure [DELETE_FAILED_INTERNAL_ERROR]"}
    )  # type: ignore[assignment]
    res_missing = sess.uninstall_apk("com.example.missing")
    assert res_missing["ok"] is True
    assert res_missing["outcome"] == "not_found"
    assert res_missing["uninstall"]["uninstalled"] is False

    with pytest.raises(ValueError, match="package name is required"):
        sess.uninstall_apk("   ")

    # CLI catdroid uninstall
    cli_calls: list[dict[str, Any]] = []

    class _FakeCliSess:
        def __init__(self, **kw: Any) -> None:
            self.kw = kw

        def uninstall_apk(self, pkg: str) -> dict[str, Any]:
            cli_calls.append({"pkg": pkg, **self.kw})
            return {"ok": True, "outcome": "allowed", "package_name": pkg, "uninstall": {"uninstalled": True}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeCliSess)
    r_cli = _cli().invoke(
        cli_main.app,
        ["uninstall", "com.example.poc", "-s", "SER", "--user", "10", "--json"],
    )
    assert r_cli.exit_code == 0, r_cli.output
    assert json.loads(r_cli.stdout)["outcome"] == "allowed"
    assert cli_calls == [{"pkg": "com.example.poc", "serial": "SER", "timeout_s": 10.0, "user_id": 10}]

    # MCP catdroid_device(action="uninstall_apk")
    mcp_calls: list[dict[str, Any]] = []

    class _FakeMcpSess:
        def __init__(self, **kw: Any) -> None:
            self.kw = kw

        def uninstall_apk(self, pkg: str) -> dict[str, Any]:
            mcp_calls.append({"pkg": pkg, **self.kw})
            return {"ok": True, "outcome": "allowed", "package_name": pkg}

    monkeypatch.setattr(mcp_server_module, "CatDroidSession", _FakeMcpSess)
    from catdroid.mcp import tools_core

    res_mcp = tools_core.catdroid_device(action="uninstall_apk", pkg="com.example.poc", serial="SER")
    assert res_mcp["ok"] is True
    assert mcp_calls == [{"pkg": "com.example.poc", "serial": "SER", "timeout_s": 15.0}]

    res_mcp_err = tools_core.catdroid_device(action="uninstall_apk", serial="SER")
    assert res_mcp_err["ok"] is False
    assert "pkg is required" in res_mcp_err["error"]["message"]


# ---------------------------------------------------------------------------
# B8: Fail-fast ERR_UNLOCK_FAILED, deviceLocked gate, HyperOS numeric PIN & blockers
# ---------------------------------------------------------------------------


def test_b8_install_apk_fails_fast_with_err_unlock_failed_when_still_locked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pin_file = tmp_path / "pin.txt"
    pin_file.write_text("9876\n", encoding="utf-8")

    client = AdbClient(serial="8dc3679c", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)
    monkeypatch.setattr(
        client.lockscreen,
        "unlock_device",
        lambda _p: {
            "attempted": True,
            "unlocked": False,
            "still_locked": True,
            "input_method": "digit_keyevents",
            "wakefulness": "awake",
            "keyguard_showing": True,
            "device_locked": True,
            "reason": "Device remained locked after digit_keyevents unlock attempt",
        },
    )

    popen_called = False

    def _forbid_popen(*a: Any, **kw: Any) -> Any:
        nonlocal popen_called
        popen_called = True
        raise AssertionError("adb install must not run after unlock failure")

    monkeypatch.setattr("catdroid.adb.installer.subprocess.Popen", _forbid_popen)

    with pytest.raises(AdbError) as exc:
        client.install_apk(b"fake-apk", auto_confirm=True, unlock_pin_file=pin_file)
    assert popen_called is False
    assert exc.value.code == "ERR_UNLOCK_FAILED"
    assert exc.value.details["stage"] == "pre_install"
    assert exc.value.details["still_locked"] is True
    assert exc.value.details["device_locked"] is True
    assert exc.value.details["keyguard_showing"] is True
    assert "9876" not in json.dumps(exc.value.to_dict())


def test_b8_in_flight_unlock_failure_kills_install_and_raises_err_unlock_failed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pin_file = tmp_path / "pin.txt"
    pin_file.write_text("9876\n", encoding="utf-8")

    client = AdbClient(serial="8dc3679c", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)
    unlock_seq = iter(
        [
            {"attempted": False, "unlocked": True, "already_unlocked": True, "still_locked": False},
            {
                "attempted": True,
                "unlocked": False,
                "still_locked": True,
                "device_locked": True,
                "keyguard_showing": True,
                "wakefulness": "awake",
                "reason": "anti-mistouch overlay blocked unlock",
                "blocker": "anti_mistouch",
            },
        ]
    )
    monkeypatch.setattr(client.lockscreen, "unlock_device", lambda _p: next(unlock_seq))
    monkeypatch.setattr(client.lockscreen, "is_screen_locked", lambda: True)
    monkeypatch.setattr(client.lockscreen, "ensure_screen_awake", lambda: {"woke": False, "still_locked": True, "wakefulness": "awake"})
    monkeypatch.setattr(
        "catdroid.adb.installer.try_auto_confirm_once",
        lambda *a, **k: {"status": "auth_required", "activity": "AdbInstallActivity", "reason": "解锁"},
    )

    killed = {"val": False}

    class _BlockedPopen:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self.alive = True
            self.returncode = None

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            if self.alive:
                raise subprocess.TimeoutExpired("adb", timeout or 0.5)
            return "", ""

        def poll(self) -> int | None:
            return None if self.alive else -9

        def kill(self) -> None:
            killed["val"] = True
            self.alive = False

    ticks = iter([0.0, 0.9, 1.0, 2.0])
    monkeypatch.setattr("catdroid.adb.installer.subprocess.Popen", _BlockedPopen)
    monkeypatch.setattr("catdroid.adb.installer.time.monotonic", lambda: next(ticks, 3.0))

    with pytest.raises(AdbError) as exc:
        client.install_apk(b"apk", auto_confirm=True, unlock_pin_file=pin_file)
    assert killed["val"] is True
    assert exc.value.code == "ERR_UNLOCK_FAILED"
    assert exc.value.details["stage"] == "in_flight_install"
    assert exc.value.details["blocker"] == "anti_mistouch"


def test_b8_is_screen_locked_checks_dumpsys_trust_device_locked(monkeypatch: pytest.MonkeyPatch) -> None:
    client = AdbClient(serial="8dc3679c", adb_path="/usr/bin/adb", user_id=0)
    trust_output = {"text": 'User "Owner" (id=0): trusted=false trustManaged=true deviceLocked=1\n'}

    def fake_shell(cmd: str, *, timeout: float = 5.0) -> subprocess.CompletedProcess[str]:
        if "dumpsys window" in cmd:
            return subprocess.CompletedProcess(["adb"], 0, "mKeyguardShowing=false\n", "")
        if "dumpsys trust" in cmd:
            return subprocess.CompletedProcess(["adb"], 0, trust_output["text"], "")
        if "dumpsys power" in cmd:
            return subprocess.CompletedProcess(["adb"], 0, "mWakefulness=Awake\n", "")
        return subprocess.CompletedProcess(["adb"], 0, "", "")

    monkeypatch.setattr(client.transport, "shell", fake_shell)
    assert client.is_screen_locked() is True
    state = client.get_lock_state()
    assert state == {
        "wakefulness": "awake",
        "keyguard_showing": False,
        "device_locked": True,
        "locked": True,
        "aod_or_dozing": False,
    }

    trust_output["text"] = 'User "Owner" (id=0): trusted=true trustManaged=true deviceLocked=0\n'
    assert client.is_screen_locked() is False
    assert client.get_lock_state()["locked"] is False


def test_b8_unlock_device_diagnoses_blockers_and_skips_swipe_when_keypad_visible(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("catdroid.adb.lockscreen.time.sleep", lambda _s: None)
    pin_file = tmp_path / "pin.txt"
    secret = "2468"
    pin_file.write_text(f"{secret}\n", encoding="utf-8")

    # 1. Persistent AOD / Dozing stops cleanly without sending PIN
    now_aod = {"t": 0.0}
    monkeypatch.setattr("catdroid.adb.lockscreen.time.monotonic", lambda: now_aod["t"])
    monkeypatch.setattr("catdroid.adb.lockscreen.time.sleep", lambda s: now_aod.__setitem__("t", now_aod["t"] + float(s)))

    client_aod = AdbClient(serial="8dc3679c", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client_aod.lockscreen, "ensure_screen_awake", lambda: {"woke": True, "still_locked": True, "wakefulness": "dozing"})
    monkeypatch.setattr(client_aod.lockscreen, "is_screen_locked", lambda: True)
    monkeypatch.setattr(client_aod.lockscreen, "_get_wakefulness", lambda: "dozing")
    monkeypatch.setattr(client_aod.lockscreen, "_is_keyguard_showing", lambda: True)
    monkeypatch.setattr(client_aod.lockscreen, "_is_device_locked_trust", lambda: True)
    aod_runs: list[list[str]] = []
    monkeypatch.setattr(
        client_aod.transport,
        "run",
        lambda args, **kw: aod_runs.append(list(args)) or subprocess.CompletedProcess(args, 0, "", ""),
    )
    subproc_calls: list[Any] = []
    monkeypatch.setattr(
        "catdroid.adb.lockscreen.subprocess.run",
        lambda cmd, **kw: subproc_calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""),
    )

    res_aod = client_aod.unlock_device(pin_file)
    assert res_aod["attempted"] is False
    assert res_aod["unlocked"] is False
    assert res_aod["still_locked"] is True
    assert res_aod["environment_blocked"] is True
    assert res_aod["blocker"] == "aod_or_dozing"
    assert res_aod["device_locked"] is True
    assert res_aod["next_steps"]
    assert ["shell", "input", "keyevent", "KEYCODE_POWER"] in aod_runs
    assert subproc_calls == []

    # 2. Anti-mistouch overlay stops cleanly without sending PIN when still active after VOLUME_UP
    client_anti = AdbClient(serial="8dc3679c", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client_anti.lockscreen, "ensure_screen_awake", lambda: {"woke": False, "still_locked": True, "wakefulness": "awake"})
    monkeypatch.setattr(client_anti.lockscreen, "is_screen_locked", lambda: True)
    monkeypatch.setattr(client_anti.lockscreen, "_is_keyguard_showing", lambda: True)
    monkeypatch.setattr(client_anti.lockscreen, "_is_device_locked_trust", lambda: True)
    monkeypatch.setattr(client_anti.lockscreen, "_is_proximity_guide_visible", lambda: False)
    anti_runs: list[list[str]] = []
    monkeypatch.setattr(
        client_anti.transport,
        "run",
        lambda args, **kw: anti_runs.append(list(args)) or subprocess.CompletedProcess(args, 0, "", ""),
    )
    monkeypatch.setattr(
        client_anti.transport,
        "dump_ui_hierarchy",
        lambda: '<hierarchy><node text="防误触模式：请勿遮挡屏幕上方区域"/></hierarchy>',
    )
    res_anti = client_anti.unlock_device(pin_file)
    assert res_anti["attempted"] is False
    assert res_anti["unlocked"] is False
    assert res_anti["environment_blocked"] is True
    assert res_anti["blocker"] == "anti_mistouch"
    assert res_anti["next_steps"]
    assert ["shell", "input", "keyevent", "KEYCODE_VOLUME_UP"] in anti_runs
    assert subproc_calls == []

    # 3. Visible PIN keypad skips swipe and enters digits + fallback ENTER once if still locked
    now = {"t": 0.0}
    monkeypatch.setattr("catdroid.adb.lockscreen.time.monotonic", lambda: now["t"])
    monkeypatch.setattr("catdroid.adb.lockscreen.time.sleep", lambda s: now.__setitem__("t", now["t"] + float(s)))

    client_pad = AdbClient(serial="8dc3679c", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client_pad.lockscreen, "ensure_screen_awake", lambda: {"woke": False, "still_locked": True, "wakefulness": "awake"})
    monkeypatch.setattr(client_pad.lockscreen, "_get_wakefulness", lambda: "awake")
    monkeypatch.setattr(client_pad.lockscreen, "_is_keyguard_showing", lambda: True)
    monkeypatch.setattr(client_pad.lockscreen, "_is_device_locked_trust", lambda: True)
    monkeypatch.setattr(client_pad.lockscreen, "_is_proximity_guide_visible", lambda: False)
    keyevents: list[Any] = []
    monkeypatch.setattr(client_pad.lockscreen, "is_screen_locked", lambda: "KEYCODE_ENTER" not in keyevents)
    monkeypatch.setattr(
        client_pad.transport,
        "dump_ui_hierarchy",
        lambda: '<hierarchy><node resource-id="com.android.systemui:id/keyguard_pin_view"/></hierarchy>',
    )
    swipes: list[Any] = []
    monkeypatch.setattr(client_pad.transport, "swipe", lambda *a, **k: swipes.append(a))
    monkeypatch.setattr(client_pad.transport, "keyevent", lambda k: keyevents.append(k))

    res_pad = client_pad.unlock_device(pin_file)
    assert swipes == []
    assert len(subproc_calls) == 1
    assert keyevents == ["KEYCODE_ENTER"]
    assert res_pad["unlocked"] is True
    assert res_pad["input_method"] == "digit_keyevents"
    assert secret not in json.dumps(res_pad)


def test_f10_hyperos_power_fallback_and_volume_up_dismisses_proximity_guide(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = {"t": 0.0}
    monkeypatch.setattr("catdroid.adb.lockscreen.time.monotonic", lambda: now["t"])
    monkeypatch.setattr("catdroid.adb.lockscreen.time.sleep", lambda s: now.__setitem__("t", now["t"] + float(s)))

    client = AdbClient(serial="192.168.7.206:35047", adb_path="/usr/bin/adb")
    state: dict[str, Any] = {"wakefulness": "Dozing", "guide": False, "guide_exit_at": None}
    keys: list[str] = []

    def fake_run(args: list[str], *, timeout: float = 5.0) -> subprocess.CompletedProcess[str]:
        if len(args) >= 4 and args[:3] == ["shell", "input", "keyevent"]:
            key = args[3]
            keys.append(key)
            if key == "KEYCODE_WAKEUP":
                # HyperOS immediately goes back to Dozing when proximity sensor is covered
                state["wakefulness"] = "Dozing"
            elif key == "KEYCODE_POWER":
                state["wakefulness"] = "Awake"
                state["guide"] = True
                state["guide_exit_at"] = None
            elif key == "KEYCODE_VOLUME_UP":
                # Simulate HyperOS ~525ms fade-out animation after VOLUME_UP
                state["guide_exit_at"] = now["t"] + 0.55
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    def fake_shell(cmd: str, *, timeout: float = 5.0) -> subprocess.CompletedProcess[str]:
        if "mWakefulness=" in cmd:
            return subprocess.CompletedProcess(["adb"], 0, f"  mWakefulness={state['wakefulness']}\n", "")
        if "ScreenOnProximitySensorGuide" in cmd:
            if state["guide_exit_at"] is not None and now["t"] >= float(state["guide_exit_at"]):
                state["guide"] = False
            out = "  Window{e45b657 ScreenOnProximitySensorGuide}\n" if state["guide"] else ""
            return subprocess.CompletedProcess(["adb"], 0 if state["guide"] else 1, out, "")
        if "dumpsys window" in cmd:
            return subprocess.CompletedProcess(["adb"], 0, "  mKeyguardShowing=true\n", "")
        if "dumpsys trust" in cmd:
            return subprocess.CompletedProcess(["adb"], 0, '  User "Owner" (id=0): deviceLocked=1\n', "")
        return subprocess.CompletedProcess(["adb"], 0, "", "")

    monkeypatch.setattr(client.transport, "run", fake_run)
    monkeypatch.setattr(client.transport, "shell", fake_shell)

    res = client.ensure_screen_awake()
    assert keys == ["KEYCODE_WAKEUP", "KEYCODE_POWER", "KEYCODE_VOLUME_UP"]
    assert res["woke"] is True
    assert res["wakefulness"] == "awake"
    assert res["wake_method"] == "power_key_fallback"
    assert res["dismissed_anti_mistouch"] is True
    assert res["still_locked"] is True


def test_f10_environment_blocked_error_code_and_outcome(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from catdroid.protocol import format_tool_error

    pin_file = tmp_path / "pin.txt"
    pin_file.write_text("9876\n", encoding="utf-8")

    client = AdbClient(serial="192.168.7.206:35047", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.inventory, "sdk_int", lambda: 37)
    monkeypatch.setattr(
        client.lockscreen,
        "unlock_device",
        lambda _p: {
            "attempted": False,
            "unlocked": False,
            "still_locked": True,
            "environment_blocked": True,
            "wakefulness": "dozing",
            "keyguard_showing": True,
            "device_locked": True,
            "blocker": "aod_or_dozing",
            "reason": "Device remained in wakefulness=dozing (AOD/sleep) after KEYCODE_WAKEUP and KEYCODE_POWER fallback",
            "next_steps": ["Uncover the proximity sensor and wake with the power button."],
        },
    )

    with pytest.raises(AdbError) as exc:
        client.install_apk(b"fake-apk", auto_confirm=True, unlock_pin_file=pin_file)
    assert exc.value.code == "ERR_ENVIRONMENT_BLOCKED"
    assert exc.value.details["environment_blocked"] is True
    assert exc.value.details["blocker"] == "aod_or_dozing"
    assert exc.value.details["next_steps"] == ["Uncover the proximity sensor and wake with the power button."]

    formatted = format_tool_error(exc.value)
    assert formatted["ok"] is False
    assert formatted["outcome"] == "environment_blocked"
    assert formatted["error"]["code"] == "ERR_ENVIRONMENT_BLOCKED"
