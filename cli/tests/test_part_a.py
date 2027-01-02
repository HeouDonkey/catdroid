"""Tests for Part A: modular facades, keep-alive NDJSON + forward cache, and AXML parser."""

from __future__ import annotations

import json
import socket
import struct
import threading
from typing import Any

import pytest

from catdroid.adb import AdbClient, merge_manifest_surface, parse_dumpsys_package
from catdroid.adb.client import _FORWARD_CACHE
from catdroid.cli import main as cli_main
from catdroid.mcp import server as mcp_server_module
from catdroid.protocol import AgentClient
from catdroid.sdk import session as sdk_session_module
from catdroid.spawn import (
    CustomPermissionSpec,
    DataSpec,
    IntentFilterSpec,
    ManifestSpec,
    MetaDataSpec,
    parse_axml,
    parse_file_provider_paths_axml,
    parse_manifest_axml,
)
from catdroid.spawn.axml import (
    ANDROID_NS,
    RES_STRING_POOL_TYPE,
    RES_XML_END_ELEMENT_TYPE,
    RES_XML_RESOURCE_MAP_TYPE,
    RES_XML_START_ELEMENT_TYPE,
    RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE,
    TYPE_STRING,
    compile_manifest,
)
from catdroid.spawn.axml_parser import UTF8_FLAG


def _encode_utf8_pool(strings: list[str]) -> bytes:
    entries: list[bytes] = []
    offsets: list[int] = []
    cursor = 0
    for text in strings:
        raw = text.encode("utf-8")
        offsets.append(cursor)
        entry = bytes([len(text), len(raw)]) + raw + b"\x00"
        entries.append(entry)
        cursor += len(entry)
    blob = b"".join(entries)
    pad = (-len(blob)) % 4
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    total_size = strings_start + len(blob) + pad
    header = struct.pack(
        "<HHIIIIII",
        RES_STRING_POOL_TYPE,
        header_size,
        total_size,
        len(strings),
        0,
        UTF8_FLAG,
        strings_start,
        0,
    )
    return header + struct.pack(f"<{len(strings)}I", *offsets) + blob + (b"\x00" * pad)


def _build_utf8_paths_axml() -> bytes:
    # String 0 ("") has a resource ID entry so name lookup falls back to ANDROID_ATTR_NAMES["name"].
    strings = ["", "http://schemas.android.com/apk/res/android", "android", "paths", "files-path", "shared", "exports/", "path"]
    pool = _encode_utf8_pool(strings)
    res_map_body = struct.pack("<I", 0x01010003)  # android:attr/name
    res_map = struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, 8 + len(res_map_body)) + res_map_body

    ns_start = struct.pack("<HHIiiii", RES_XML_START_NAMESPACE_TYPE, 16, 24, 1, -1, 2, 1)
    paths_start = struct.pack("<HHIiiiiHHHHHH", RES_XML_START_ELEMENT_TYPE, 16, 36, 1, -1, -1, 3, 20, 20, 0, 0, 0, 0)
    attr_name = struct.pack("<iiiHBBI", 1, 0, 5, 8, 0, TYPE_STRING, 5)
    attr_path = struct.pack("<iiiHBBI", 1, 7, 6, 8, 0, TYPE_STRING, 6)
    child_start = struct.pack("<HHIiiiiHHHHHH", RES_XML_START_ELEMENT_TYPE, 16, 36 + 40, 2, -1, -1, 4, 20, 20, 2, 0, 0, 0)
    child_end = struct.pack("<HHIiiii", RES_XML_END_ELEMENT_TYPE, 16, 24, 2, -1, -1, 4)
    paths_end = struct.pack("<HHIiiii", RES_XML_END_ELEMENT_TYPE, 16, 24, 3, -1, -1, 3)

    body = pool + res_map + ns_start + paths_start + child_start + attr_name + attr_path + child_end + paths_end
    return struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body)) + body


# ---------------------------------------------------------------------------
# A3: Pure-Python Binary AXML parser & surface fusion
# ---------------------------------------------------------------------------


def test_axml_manifest_roundtrip_and_utf8_fileprovider() -> None:
    spec = ManifestSpec(
        package_name="dev.catdroid.roundtrip",
        version_code=7,
        version_name="2.1.0",
        min_sdk=29,
        target_sdk=35,
        debuggable=True,
        shared_user_id="dev.catdroid.shared",
        permissions=["CAMERA", "android.permission.INTERNET"],
        custom_permissions=[
            CustomPermissionSpec(name="dev.catdroid.PERM_PRIV", protection_level="signature|privileged")
        ],
        queries_packages=["com.target.app"],
        queries_actions=["android.intent.action.VIEW"],
        queries_authorities=["com.target.provider"],
        meta_data=[MetaDataSpec(name="catdroid.meta", value="v1")],
        activity_filters=[
            IntentFilterSpec(
                actions=["android.intent.action.VIEW"],
                categories=["android.intent.category.DEFAULT", "android.intent.category.BROWSABLE"],
                data=[DataSpec(scheme="https", host="example.com", path_prefix="/deep")],
                auto_verify=True,
            ),
            IntentFilterSpec(
                actions=["android.intent.action.VIEW"],
                categories=["android.intent.category.DEFAULT"],
                data=[DataSpec(scheme="catdroid", host="open", mime_type="text/plain")],
                auto_verify=False,
            ),
        ],
    )
    axml_bytes = compile_manifest(spec)
    tree = parse_axml(axml_bytes)
    assert tree.tag == "manifest"
    assert tree.ns is None

    parsed = parse_manifest_axml(axml_bytes)
    assert parsed["package_name"] == "dev.catdroid.roundtrip"
    assert parsed["version_code"] == 7
    assert parsed["version_name"] == "2.1.0"
    assert parsed["min_sdk"] == 29
    assert parsed["target_sdk"] == 35
    assert parsed["debuggable"] is True
    assert parsed["shared_user_id"] == "dev.catdroid.shared"
    assert parsed["uses_permissions"] == ["android.permission.CAMERA", "android.permission.INTERNET"]
    assert parsed["defined_permissions"][0]["name"] == "dev.catdroid.PERM_PRIV"
    assert parsed["defined_permissions"][0]["protection_level"] == "signature|privileged"
    assert parsed["queries"] == {
        "packages": ["com.target.app"],
        "actions": ["android.intent.action.VIEW"],
        "authorities": ["com.target.provider"],
    }
    assert parsed["meta_data"] == {"catdroid.meta": "v1"}
    assert len(parsed["deeplinks"]) == 2
    assert parsed["deeplinks"][0]["scheme"] == "https"
    assert parsed["deeplinks"][0]["host"] == "example.com"
    assert parsed["deeplinks"][0]["path_prefix"] == "/deep"
    assert parsed["deeplinks"][0]["auto_verify"] is True

    # UTF-8 string pool + stripped resource attr name fallback + FileProvider <paths>
    utf8_axml = _build_utf8_paths_axml()
    paths = parse_file_provider_paths_axml(utf8_axml)
    assert paths == [{"tag": "files-path", "name": "shared", "path": "exports/"}]

    # Surface merge attaches manifest facts non-destructively
    surface = parse_dumpsys_package(
        "Package [dev.catdroid.roundtrip]\n  versionCode=7 minSdk=29 targetSdk=35\n",
        "dev.catdroid.roundtrip",
    )
    merged = merge_manifest_surface(surface, axml_bytes)
    assert merged["manifest_summary"]["package_name"] == "dev.catdroid.roundtrip"
    assert merged["defined_permissions_detail"][0]["protection_level"] == "signature|privileged"
    assert len(merged["deeplinks"]) == 2
    assert merge_manifest_surface(surface, b"not-axml") is surface


# ---------------------------------------------------------------------------
# A2: Keep-alive NDJSON reuse, EOF reconnect & forward port cache
# ---------------------------------------------------------------------------


def test_agent_client_keep_alive_reuse_and_eof_reconnect() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    conn_counts = {"accepted": 0, "reqs": []}

    def server_loop() -> None:
        # Conn 1 serves 2 keep-alive requests cleanly then closes (EOF).
        # Close the makefile wrapper alongside c1 so Python actually releases the fd and sends FIN.
        c1, _ = srv.accept()
        conn_counts["accepted"] += 1
        with c1, c1.makefile("rb") as r1:
            for _ in range(2):
                raw = r1.readline()
                req = json.loads(raw.decode("utf-8"))
                conn_counts["reqs"].append(req["op"])
                resp = {
                    "id": req["id"],
                    "type": "result",
                    "ok": True,
                    "outcome": "allowed",
                    "epoch": "keep0001",
                    "pid": 99,
                    "duration_ms": 1,
                    "data": {"op": req["op"]},
                    "error": None,
                }
                c1.sendall((json.dumps(resp) + "\n").encode("utf-8"))

        # Conn 2 accepts after silent reconnect on stale EOF
        c2, _ = srv.accept()
        conn_counts["accepted"] += 1
        with c2, c2.makefile("rb") as r2:
            raw = r2.readline()
            req = json.loads(raw.decode("utf-8"))
            conn_counts["reqs"].append(req["op"])
            resp = {
                "id": req["id"],
                "type": "result",
                "ok": True,
                "outcome": "allowed",
                "epoch": "keep0001",
                "pid": 99,
                "duration_ms": 1,
                "data": {"op": req["op"]},
                "error": None,
            }
            c2.sendall((json.dumps(resp) + "\n").encode("utf-8"))

    t = threading.Thread(target=server_loop, daemon=True)
    t.start()

    class _FakeAdb:
        woke = 0
        forward_calls = 0

        def ensure_forward(self, socket_name: str) -> int:
            self.forward_calls += 1
            return port

        def wakeup_provider(self, pkg: str) -> dict[str, Any]:
            self.woke += 1
            return {"ok": True}

    adb = _FakeAdb()
    client = AgentClient(adb, "dev.catdroid.keepalive")  # type: ignore[arg-type]
    r1 = client.request("ping")
    r2 = client.request("env.info")
    # Now server closed conn 1; request 3 sees EOF on cached socket & silently reconnects without wakeup
    r3 = client.request("vis.packages")
    client.close()
    t.join(timeout=3.0)
    srv.close()

    assert [r1["data"]["op"], r2["data"]["op"], r3["data"]["op"]] == [
        "ping",
        "env.info",
        "vis.packages",
    ]
    assert conn_counts["accepted"] == 2
    assert adb.woke == 0


def test_adb_forward_cache_hit_and_eviction(monkeypatch: pytest.MonkeyPatch) -> None:
    _FORWARD_CACHE.clear()
    client = AdbClient(serial="CACHE_DEV", adb_path="/usr/bin/adb")
    list_calls = {"n": 0}

    def fake_list() -> list[tuple[str, str, str]]:
        list_calls["n"] += 1
        return [("CACHE_DEV", "tcp:55123", "localabstract:catdroid_dev.catdroid.a")]

    monkeypatch.setattr(client.transport, "list_forwards", fake_list)
    monkeypatch.setattr(client.transport, "run", lambda *a, **k: type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})())

    assert client.ensure_forward("catdroid_dev.catdroid.a") == 55123
    assert client.ensure_forward("catdroid_dev.catdroid.a") == 55123
    assert list_calls["n"] == 1

    assert client.ensure_forward("catdroid_dev.catdroid.a", force_refresh=True) == 55123
    assert list_calls["n"] == 2

    client.remove_forward_for_socket("catdroid_dev.catdroid.a")
    assert client.ensure_forward("catdroid_dev.catdroid.a") == 55123
    assert list_calls["n"] == 4  # 1 inside remove_forward_for_socket + 1 after eviction
    _FORWARD_CACHE.clear()


# ---------------------------------------------------------------------------
# A1: Modular facade exports & MCP ui_confirm action
# ---------------------------------------------------------------------------


def test_modular_facades_and_mcp_ui_confirm(monkeypatch: pytest.MonkeyPatch) -> None:
    assert sdk_session_module.CatDroidSession.__name__ == "CatDroidSession"
    assert hasattr(cli_main, "_session_from")
    assert hasattr(cli_main, "app")
    assert hasattr(mcp_server_module, "catdroid_spawn")
    assert hasattr(mcp_server_module, "catdroid_ui")

    called: dict[str, Any] = {}

    class _FakeUiSession:
        def ui_confirm(self, **kwargs: Any) -> dict[str, Any]:
            called.update(kwargs)
            return {"ok": True, "outcome": "allowed", "data": {"status": "confirmed"}}

    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: _FakeUiSession())
    res = mcp_server_module.catdroid_ui(
        action="confirm",
        serial="S1",
        kind="permission",
        timeout_s=6.5,
        max_taps=4,
    )
    assert res["ok"] is True
    assert called == {"kind": "permission", "timeout_s": 6.5, "max_taps": 4}
