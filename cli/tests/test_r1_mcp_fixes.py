"""Round-1 MCP 2.0 & AI-Agent ergonomics regression suite.

Covers:
1. Domain filtering, pagination, and >16KB smart auto-compaction for ``catdroid_recon``
   (``surface`` and ``vis_package``) so oversized packages never fall into blind 5-item
   ``budget.py`` truncation.
2. Strict ``extra="forbid"`` MCP argument validation with ``ERR_INVALID_ARGS`` JSON error
   envelopes (plus close-match hints) and ``catdroid_broadcast`` ``action`` collision guard.
3. Wire token diet: single-line compact JSON wire outputs (while preserving ``dict`` returns
   for direct Python callers), stripped redundant ``title`` metadata in ``tools/list``, and
   populated ``serverInfo.version``.
4. Schema/implementation alignment: ``catdroid_sink_bait.rows`` object arrays,
   ``catdroid_demo.variables`` dict overrides, ``catdroid_binder.observe_pkg`` plumbing through
   ``CatDroidSession.binder_*``, and ``catdroid_spawn`` structured JSON filter/meta/perm specs.
5. Complete >25 permission list compaction across ``catdroid_spawn(reconcile)``,
   ``catdroid_perm(request)``, and ``catdroid_campaign(batch|diff)``.
"""

from __future__ import annotations

import asyncio
import json
import select
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import catdroid
from catdroid.mcp import server as mcp_srv
from catdroid.mcp.server import mcp_server
from catdroid.sdk import CatDroidSession

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _call_mcp_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Invoke a tool through the real MCP server boundary and parse its single text block."""
    res = asyncio.run(mcp_server.call_tool(name, arguments))
    blocks = res if isinstance(res, list) else res.content
    assert len(blocks) == 1
    raw_text = blocks[0].text
    # Wire output must be single-line compact JSON (no pretty-printed indent=2 newlines).
    assert "\n" not in raw_text, f"{name} emitted multi-line wire JSON"
    return json.loads(raw_text)


def _has_schema_title_metadata(node: Any) -> bool:
    """Return True if any JSON Schema node still carries redundant ``title`` metadata."""
    if isinstance(node, list):
        return any(_has_schema_title_metadata(item) for item in node)
    if not isinstance(node, dict):
        return False
    if "title" in node and isinstance(node["title"], str):
        return True
    for key, val in node.items():
        if key in ("properties", "$defs", "definitions") and isinstance(val, dict):
            if any(_has_schema_title_metadata(sub) for sub in val.values()):
                return True
        elif _has_schema_title_metadata(val):
            return True
    return False


# ---------------------------------------------------------------------------
# 1. Server contract, wire token diet, & stdio JSON-RPC round trip
# ---------------------------------------------------------------------------


def test_mcp_contract_strict_schemas_and_wire_diet() -> None:
    tools = {t.name: t for t in asyncio.run(mcp_server.list_tools())}
    resources = {str(r.uri) for r in asyncio.run(mcp_server.list_resources())}
    assert len(tools) == 16
    assert len(resources) == 3
    assert mcp_server.version == catdroid.__version__
    assert "environment_blocked" in (mcp_server.instructions or "")

    for name, tool in tools.items():
        schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema")
        assert schema.get("additionalProperties") is False, f"{name} missing additionalProperties=False"
        assert not _has_schema_title_metadata(schema), f"{name} still has redundant title metadata"

    # catdroid_campaign's actual parameter named 'title' must remain intact.
    camp_props = (
        getattr(tools["catdroid_campaign"], "input_schema", None)
        or getattr(tools["catdroid_campaign"], "inputSchema")
    )["properties"]
    assert "title" in camp_props

    # Direct Python call returns dict; MCP wire call returns compact JSON text <= 11.5KB.
    py_res = mcp_srv.catdroid_demo(action="schema")
    assert isinstance(py_res, dict) and py_res["ok"] is True

    wire_res = asyncio.run(mcp_server.call_tool("catdroid_demo", {"action": "schema"}))
    blocks = wire_res if isinstance(wire_res, list) else wire_res.content
    text = blocks[0].text
    assert "\n" not in text
    assert len(text.encode("utf-8")) < 10_500
    assert json.loads(text)["ok"] is True


def test_stdio_wire_bytes_version_and_validation_envelopes() -> None:
    frames = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "r1-test", "version": "1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "catdroid_demo", "arguments": {"action": "schema"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "catdroid_spawn",
                "arguments": {"alias": "typo_u", "perm_preset": "universal", "build_only": True},
            },
        },
    ]
    proc = subprocess.Popen(
        [sys.executable, "-m", "catdroid.cli.main", "mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    raw_lines: list[str] = []
    try:
        proc.stdin.write("".join(json.dumps(f) + "\n" for f in frames))
        proc.stdin.flush()
        for _ in range(4):
            ready, _, _ = select.select([proc.stdout], [], [], 30)
            assert ready, f"stdio MCP server timed out; stderr={proc.stderr.read()}"
            line = proc.stdout.readline()
            assert line.strip()
            raw_lines.append(line)
    finally:
        proc.stdin.close()
        proc.wait(timeout=30)

    by_id: dict[int, tuple[str, dict[str, Any]]] = {}
    for line in raw_lines:
        parsed = json.loads(line)
        by_id[int(parsed["id"])] = (line, parsed)

    assert set(by_id) == {1, 2, 3, 4}

    # 1. initialize sets serverInfo.version
    assert by_id[1][1]["result"]["serverInfo"]["version"] == catdroid.__version__

    # 2. tools/list wire size reduced from 43,391 B to ~36,951 B (even with new filter/union schemas)
    tools_list_wire_bytes = len(by_id[2][0].encode("utf-8"))
    assert tools_list_wire_bytes < 38_000, f"tools/list too fat: {tools_list_wire_bytes} B"
    assert len(by_id[2][1]["result"]["tools"]) == 16

    # 3. catdroid_demo(schema) wire size reduced from 17,769 B to 10,952 B (-38.4%)
    demo_wire_bytes = len(by_id[3][0].encode("utf-8"))
    assert demo_wire_bytes < 11_500, f"demo(schema) too fat: {demo_wire_bytes} B"
    assert json.loads(by_id[3][1]["result"]["content"][0]["text"])["ok"] is True

    # 4. Unknown arg rejected over stdio with canonical ERR_INVALID_ARGS JSON envelope
    typo_payload = json.loads(by_id[4][1]["result"]["content"][0]["text"])
    assert typo_payload["ok"] is False
    assert typo_payload["error"]["code"] == "ERR_INVALID_ARGS"
    assert "perm_presets" in typo_payload["error"]["message"]


# ---------------------------------------------------------------------------
# 2. P0-2: Unknown argument rejection & catdroid_broadcast action collision
# ---------------------------------------------------------------------------


def test_unknown_arguments_rejected_across_tools_without_side_effects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _must_not_run(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("Session must not be created when MCP arguments fail validation")

    monkeypatch.setattr(mcp_srv, "CatDroidSession", _must_not_run)
    monkeypatch.setattr(mcp_srv, "_session", _must_not_run)

    # Typo perm_preset -> suggests perm_presets, never builds a 0-perm APK
    err_spawn = _call_mcp_tool(
        "catdroid_spawn",
        {"alias": "typo_u", "perm_preset": "universal", "build_only": True},
    )
    assert err_spawn["ok"] is False
    assert err_spawn["outcome"] == "error"
    assert err_spawn["error"]["code"] == "ERR_INVALID_ARGS"
    assert err_spawn["error"]["type"] == "ValidationError"
    assert "perm_preset" in err_spawn["error"]["message"]
    assert "perm_presets" in err_spawn["error"]["message"]
    assert "errors.pydantic.dev" not in err_spawn["error"]["message"]

    # Wrong discriminator name 'action' on catdroid_dex_run (which uses 'operation')
    err_dex = _call_mcp_tool("catdroid_dex_run", {"action": "status"})
    assert err_dex["ok"] is False
    assert err_dex["error"]["code"] == "ERR_INVALID_ARGS"
    assert "unknown parameter 'action'" in err_dex["error"]["message"]

    # Invalid enum value on catdroid_device returns canonical JSON envelope instead of plain text
    err_enum = _call_mcp_tool("catdroid_device", {"action": "bogus_op"})
    assert err_enum["ok"] is False
    assert err_enum["error"]["code"] == "ERR_INVALID_ARGS"


def test_broadcast_action_collision_guarded_before_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[dict[str, Any]] = []
    listened: list[list[str]] = []

    class _FakeBroadcastSession:
        def broadcast_send(self, spec: dict[str, Any], **_: Any) -> dict[str, Any]:
            sent.append(spec)
            return {"ok": True, "outcome": "allowed", "data": {"sent": spec}}

        def broadcast_listen(self, *, actions: list[str], **_: Any) -> dict[str, Any]:
            listened.append(actions)
            return {"ok": True, "outcome": "allowed", "data": {"actions": actions}}

    def _forbid_session(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("Session must not open when broadcast action collides with operation")

    monkeypatch.setattr(mcp_srv, "_session", _forbid_session)
    for bad_action in ("listen", "send", "LISTEN", " send "):
        res = _call_mcp_tool("catdroid_broadcast", {"action": bad_action})
        assert res["ok"] is False
        assert res["error"]["code"] == "ERR_INVALID_ARGS"
        assert "did you mean operation=" in res["error"]["message"]

    # Valid Android Intent actions and explicit operation='listen' work normally.
    monkeypatch.setattr(mcp_srv, "_session", lambda *a, **k: _FakeBroadcastSession())
    ok_send = _call_mcp_tool("catdroid_broadcast", {"action": "com.example.ACTION_LISTEN"})
    assert ok_send["ok"] is True
    assert sent == [{"action": "com.example.ACTION_LISTEN"}]

    ok_listen = _call_mcp_tool(
        "catdroid_broadcast",
        {"operation": "listen", "action": "com.example.ACTION_PING"},
    )
    assert ok_listen["ok"] is True
    assert listened == [["com.example.ACTION_PING"]]


# ---------------------------------------------------------------------------
# 3. P0-1: Domain filtering & >16KB smart auto-compaction for surface / vis_package
# ---------------------------------------------------------------------------


def _make_settings_scale_surface() -> dict[str, Any]:
    """Synthesize a realistic ~450KB Settings-like surface payload."""
    big_perms = [f"android.permission.TEST_PERM_{i}" for i in range(320)]
    activities: list[dict[str, Any]] = []
    # Put 500 non-exported or permission-protected activities BEFORE the unprotected exported ones
    # so naive [:5] slicing would completely miss every unprotected exported component!
    for i in range(420):
        activities.append(
            {
                "name": f"com.android.settings.internal.InternalActivity{i}",
                "exported": False,
                "permission": None,
                "intent_filters": [],
            }
        )
    for i in range(90):
        activities.append(
            {
                "name": f"com.android.settings.protected.ProtectedActivity{i}",
                "exported": True,
                "permission": "android.permission.MANAGE_USERS",
                "intent_filters": [
                    {
                        "actions": [f"android.settings.PROTECTED_{i}_{j}"],
                        "categories": ["android.intent.category.DEFAULT"],
                        "data": [{"scheme": "content", "host": f"settings{j}"}],
                    }
                    for j in range(6)
                ],
            }
        )
    for i in range(15):
        activities.append(
            {
                "name": f"com.android.settings.open.OpenActivity{i}",
                "exported": True,
                "permission": None,
                "intent_filters": [
                    {
                        "actions": [f"android.settings.OPEN_{i}"],
                        "categories": ["android.intent.category.DEFAULT"],
                        "data": [],
                    }
                ],
            }
        )

    services = [
        {
            "name": f"com.android.settings.svc.PrivateSvc{i}",
            "exported": False,
            "permission": None,
            "intent_filters": [],
        }
        for i in range(50)
    ] + [
        {
            "name": "com.android.settings.svc.ProtectedExportedSvc",
            "exported": True,
            "permission": "android.permission.BIND_SETTINGS",
            "intent_filters": [],
        },
        {
            "name": "com.android.settings.svc.UnprotectedExportedSvc",
            "exported": True,
            "permission": None,
            "intent_filters": [{"actions": ["com.android.settings.SYNC"], "categories": [], "data": []}],
        },
    ]

    receivers = [
        {
            "name": f"com.android.settings.rcv.InternalRcv{i}",
            "exported": False,
            "permission": None,
            "intent_filters": [],
        }
        for i in range(60)
    ] + [
        {
            "name": "com.android.settings.rcv.OpenReceiver",
            "exported": True,
            "permission": None,
            "intent_filters": [{"actions": ["com.android.settings.OPEN_PING"], "categories": [], "data": []}],
        }
    ]

    providers = [
        {
            "name": f"com.android.settings.prov.PrivateProv{i}",
            "exported": False,
            "authorities": [f"com.android.settings.priv{i}"],
            "permission": None,
            "read_permission": None,
            "write_permission": None,
            "grant_uri_permissions": False,
        }
        for i in range(30)
    ] + [
        {
            "name": "com.android.settings.prov.LockedProvider",
            "exported": True,
            "authorities": ["com.android.settings.locked"],
            "permission": "android.permission.WRITE_SECURE_SETTINGS",
            "read_permission": None,
            "write_permission": None,
            "grant_uri_permissions": False,
        },
        {
            "name": "com.android.settings.prov.OpenSliceProvider",
            "exported": True,
            "authorities": ["com.android.settings.slices"],
            "permission": None,
            "read_permission": None,
            "write_permission": None,
            "grant_uri_permissions": True,
        },
    ]

    deeplinks = [
        {
            "component": f"com.android.settings.open.OpenActivity{i % 15}",
            "scheme": "https",
            "host": "settings.android.com",
            "port": "",
            "path": f"/route/{i}",
        }
        for i in range(80)
    ]

    resolver_activities = [
        {"component": f"com.android.settings/{a['name']}", "intent_filters": a["intent_filters"]}
        for a in activities
        if a["exported"]
    ]
    sandbox_activities = [
        {"name": a["name"], "enabled": True, "permission": a["permission"]}
        for a in activities
        if a["exported"]
    ]

    data = {
        "package_name": "com.android.settings",
        "exists_on_device": True,
        "metadata": {"target_sdk": 36, "min_sdk": 36, "system": True, "debuggable": False},
        "defined_permissions": [{"name": "com.android.settings.PERM", "protection": "signature"}],
        "requested_permissions": big_perms,
        "content_provider_authorities": [
            {"authority": "com.android.settings.slices", "provider": "com.android.settings/.OpenSliceProvider"}
        ],
        "resolver_components": {
            "activities": resolver_activities,
            "services": [],
            "receivers": [],
            "providers": [],
        },
        "sandbox_comparison": {
            "visible_from_sandbox": True,
            "exported_components_sandbox": {
                "activities": sandbox_activities,
                "services": [],
                "receivers": [],
                "providers": [],
            },
        },
        "manifest_summary": {
            "package_name": "com.android.settings",
            "target_sdk": 36,
            "debuggable": False,
        },
        "path_permissions": [
            {"component": "com.android.settings.prov.OpenSliceProvider", "path_prefix": "/public"}
        ],
        "file_provider_paths": [
            {"tag": "cache-path", "name": "export_cache", "path": "shared/"}
        ],
        "deeplinks": deeplinks,
        "manifest_components": {
            "activities": activities,
            "activity_aliases": [],
            "services": services,
            "receivers": receivers,
            "providers": providers,
        },
    }
    return {"ok": True, "outcome": "allowed", "serial": "S", "data": data, "error": None}


def test_recon_surface_auto_compacts_huge_apps_and_supports_pagination(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    huge_surface = _make_settings_scale_surface()
    assert len(json.dumps(huge_surface)) > 150_000

    class _FakeReconSession:
        def surface(self, target_pkg: str, **_: Any) -> dict[str, Any]:
            assert target_pkg == "com.android.settings"
            return huge_surface

        def vis_package(self, target_pkg: str, **_: Any) -> dict[str, Any]:
            mc = huge_surface["data"]["manifest_components"]
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {
                    "package_name": target_pkg,
                    "visible": True,
                    "activities": mc["activities"],
                    "services": mc["services"],
                    "receivers": mc["receivers"],
                    "providers": mc["providers"],
                    "requested_permissions": huge_surface["data"]["requested_permissions"],
                    "declared_permissions": [],
                },
                "error": None,
            }

    monkeypatch.setattr(mcp_srv, "_session", lambda *a, **k: _FakeReconSession())

    # 1. Unfiltered call on a huge package auto-compacts cleanly WITHOUT budget.py blind truncation!
    res = _call_mcp_tool(
        "catdroid_recon",
        {"mode": "surface", "target_pkg": "com.android.settings"},
    )
    assert res["ok"] is True
    assert "_truncated" not in res, "Smart compactor should fit under 24KB before budget.py!"
    d = res["data"]
    assert d["requested_permissions_count"] == 320
    assert "requested_permissions" not in d
    assert d["file_provider_paths"] == [{"tag": "cache-path", "name": "export_cache", "path": "shared/"}]
    assert d["path_permissions"] == [
        {"component": "com.android.settings.prov.OpenSliceProvider", "path_prefix": "/public"}
    ]
    assert d["summary_counts"]["activities"] == {
        "total": 525,
        "exported": 105,
        "unprotected_exported": 15,
    }
    assert d["summary_counts"]["providers"] == {
        "total": 32,
        "exported": 2,
        "unprotected_exported": 1,
    }
    assert d["compaction"]["auto_compacted"] is True
    assert d["compaction"]["exported_only_applied"] is True
    assert "drill_down_hint" in d["compaction"]

    # Unprotected exported components are prioritized to index 0 across every kind!
    ret_acts = d["manifest_components"]["activities"]
    assert len(ret_acts) > 5
    assert ret_acts[0]["name"] == "com.android.settings.open.OpenActivity0"
    assert d["manifest_components"]["services"][0]["name"] == (
        "com.android.settings.svc.UnprotectedExportedSvc"
    )
    assert d["manifest_components"]["providers"][0]["name"] == (
        "com.android.settings.prov.OpenSliceProvider"
    )

    # 2. Drill down by kinds + unprotected_only + filter_str
    prov_only = _call_mcp_tool(
        "catdroid_recon",
        {
            "mode": "surface",
            "target_pkg": "com.android.settings",
            "kinds": ["provider"],
            "unprotected_only": True,
        },
    )
    p_comps = prov_only["data"]["manifest_components"]
    assert set(p_comps) == {"providers"}
    assert [p["name"] for p in p_comps["providers"]] == [
        "com.android.settings.prov.OpenSliceProvider"
    ]

    # 3. Explicit exported_only=False + offset/limit reaches non-exported internal activities!
    page = _call_mcp_tool(
        "catdroid_recon",
        {
            "mode": "surface",
            "target_pkg": "com.android.settings",
            "kinds": ["activities"],
            "exported_only": False,
            "offset": 418,
            "limit": 5,
        },
    )
    page_names = [a["name"] for a in page["data"]["manifest_components"]["activities"]]
    assert page_names == [
        "com.android.settings.internal.InternalActivity418",
        "com.android.settings.internal.InternalActivity419",
        "com.android.settings.protected.ProtectedActivity0",
        "com.android.settings.protected.ProtectedActivity1",
        "com.android.settings.protected.ProtectedActivity2",
    ]
    assert page["data"]["compaction"]["has_more"]["activities"] is True

    # 4. vis_package also auto-compacts & filters by filter_str
    vis_auto = _call_mcp_tool(
        "catdroid_recon",
        {"mode": "vis_package", "target_pkg": "com.android.settings"},
    )
    assert "_truncated" not in vis_auto
    assert vis_auto["data"]["activities"][0]["name"] == "com.android.settings.open.OpenActivity0"

    vis_filtered = _call_mcp_tool(
        "catdroid_recon",
        {
            "mode": "vis_package",
            "target_pkg": "com.android.settings",
            "kinds": ["providers"],
            "filter_str": "slices",
        },
    )
    assert [p["name"] for p in vis_filtered["data"]["providers"]] == [
        "com.android.settings.prov.OpenSliceProvider"
    ]
    assert "activities" not in vis_filtered["data"]

    # 5. Invalid offset/limit/kinds fail fast offline before opening a session
    monkeypatch.setattr(
        mcp_srv,
        "_session",
        lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should fail before session")),
    )
    assert _call_mcp_tool(
        "catdroid_recon", {"mode": "surface", "target_pkg": "com.x", "offset": -1}
    )["ok"] is False
    assert _call_mcp_tool(
        "catdroid_recon", {"mode": "surface", "target_pkg": "com.x", "limit": 0}
    )["ok"] is False
    assert _call_mcp_tool(
        "catdroid_recon", {"mode": "surface", "target_pkg": "com.x", "kinds": ["not_a_kind"]}
    )["ok"] is False


# ---------------------------------------------------------------------------
# 4. P1-2: 4 Schema / Implementation mismatches
# ---------------------------------------------------------------------------


def test_sink_bait_accepts_object_rows_over_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, Any]] = []

    class _FakeBaitSession:
        def bait_set_provider(self, **kwargs: Any) -> dict[str, Any]:
            seen.append(kwargs)
            return {"ok": True, "outcome": "allowed", "data": kwargs}

    monkeypatch.setattr(mcp_srv, "_session", lambda *a, **k: _FakeBaitSession())

    res = _call_mcp_tool(
        "catdroid_sink_bait",
        {
            "operation": "bait_provider",
            "rows": [{"_id": "1", "name": "alice"}, {"_id": "2", "name": "bob"}],
            "mime_type": "text/plain",
        },
    )
    assert res["ok"] is True
    assert seen[-1]["rows"] == [{"_id": "1", "name": "alice"}, {"_id": "2", "name": "bob"}]


def test_demo_accepts_dict_variables_over_mcp(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_vars: list[list[str]] = []

    def _fake_validate(scenario: Any, *, var_overrides: list[str] | None = None) -> dict[str, Any]:
        seen_vars.append(list(var_overrides or []))
        return {"ok": True, "outcome": "allowed", "data": {"valid": True}}

    class _FakeDemoSession:
        def demo_run(self, scenario: Any, **kwargs: Any) -> dict[str, Any]:
            seen_vars.append(list(kwargs.get("var_overrides") or []))
            return {"ok": True, "outcome": "allowed", "data": {"ran": True}}

    monkeypatch.setattr(mcp_srv.CatDroidSession, "demo_validate", staticmethod(_fake_validate))
    monkeypatch.setattr(mcp_srv, "_session", lambda *a, **k: _FakeDemoSession())

    r1 = _call_mcp_tool(
        "catdroid_demo",
        {
            "action": "validate",
            "scenario": {"steps": [{"op": "sleep", "seconds": 0}]},
            "variables": {"TARGET_PKG": "com.example.app", "USER_NAME": "alice"},
        },
    )
    assert r1["ok"] is True
    assert seen_vars[-1] == ["TARGET_PKG=com.example.app", "USER_NAME=alice"]

    r2 = _call_mcp_tool(
        "catdroid_demo",
        {
            "action": "run",
            "scenario": "/tmp/demo.json",
            "variables": {"PIN": "1234"},
            "dry_run": True,
        },
    )
    assert r2["ok"] is True
    assert seen_vars[-1] == ["PIN=1234"]


def test_binder_observe_pkg_wired_through_mcp_and_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    observed_pkgs: list[str | None] = []

    class _FakeAgent:
        def request(self, op: str, params: dict[str, Any] | None, *, timeout_s: float) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"op": op}}

    class _FakeObs:
        def __init__(self, _adb: Any, *, observe_pkg: str | None = None, **_: Any) -> None:
            observed_pkgs.append(observe_pkg)

        def __enter__(self) -> _FakeObs:
            return self

        def __exit__(self, *_: Any) -> None:
            pass

        def collect(self) -> dict[str, Any]:
            return {"pkg": observed_pkgs[-1], "lines": []}

    sess = object.__new__(CatDroidSession)
    sess.agent = _FakeAgent()  # type: ignore[assignment]
    sess.adb = object()  # type: ignore[assignment]
    sess.serial = "S"
    sess.pkg = "dev.catdroid.agent"
    sess.alias = "default"
    sess.timeout_s = 5.0
    sess.observe_delay_ms = 0
    sess.observe_filters = []
    sess._pkg_explicit = True
    sess._reconciled_default = True

    monkeypatch.setattr("catdroid.sdk.session.ObservationSession", _FakeObs)
    monkeypatch.setattr(mcp_srv, "_session", lambda *a, **k: sess)

    calls = [
        {"operation": "list", "observe": True, "observe_pkg": "com.target.one"},
        {"operation": "ping", "service": "activity", "observe": True, "observe_pkg": "com.target.two"},
        {"operation": "inspect", "service": "activity", "observe": True, "observe_pkg": "com.target.three"},
        {
            "operation": "invoke",
            "service": "activity",
            "method": "isUserAMonkey",
            "observe": True,
            "observe_pkg": "com.target.four",
        },
        {
            "operation": "transact",
            "service": "activity",
            "code": "PING",
            "observe": True,
            "observe_pkg": "com.target.five",
        },
    ]
    for args in calls:
        out = _call_mcp_tool("catdroid_binder", args)
        assert out["ok"] is True
        assert out["observation"]["pkg"] == args["observe_pkg"]

    assert observed_pkgs == [
        "com.target.one",
        "com.target.two",
        "com.target.three",
        "com.target.four",
        "com.target.five",
    ]


def test_spawn_accepts_structured_dicts_and_string_dsl(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class _FakeSpawnSession:
        def __init__(self, **_: Any) -> None:
            pass

        def spawn(self, spec: Any, **kwargs: Any) -> dict[str, Any]:
            captured["spec"] = spec
            captured["kwargs"] = kwargs
            return {"ok": True, "outcome": "allowed", "data": {"package_name": spec.package_name}}

    monkeypatch.setattr(mcp_srv, "CatDroidSession", _FakeSpawnSession)

    res = _call_mcp_tool(
        "catdroid_spawn",
        {
            "action": "spawn",
            "alias": "structured",
            "custom_permissions": [
                {"name": "com.example.CUSTOM_A", "protectionLevel": "signature"},
                "com.example.CUSTOM_B:dangerous",
            ],
            "meta_data": [
                {"name": "com.example.API_KEY", "value": "secret"},
                "com.example.MODE=debug",
            ],
            "activity_filters": [
                {
                    "action": "android.intent.action.VIEW",
                    "scheme": "https",
                    "host": "catdroid.dev",
                    "pathPrefix": "/open",
                    "autoVerify": True,
                }
            ],
            "receiver_filters": [
                {
                    "actions": ["com.example.PING", "com.example.PONG"],
                    "data": [{"scheme": "catdroid", "mimeType": "text/plain"}],
                    "priority": 50,
                }
            ],
            "service_filters": ["action=com.example.SVC"],
            "build_only": True,
        },
    )
    assert res["ok"] is True
    spec = captured["spec"]
    assert [(p.name, p.protection_level) for p in spec.custom_permissions] == [
        ("com.example.CUSTOM_A", "signature"),
        ("com.example.CUSTOM_B", "dangerous"),
    ]
    assert [(m.name, m.value) for m in spec.meta_data] == [
        ("com.example.API_KEY", "secret"),
        ("com.example.MODE", "debug"),
    ]
    act_f = spec.activity_filters[0]
    assert act_f.actions == ["android.intent.action.VIEW"]
    assert act_f.categories == ["android.intent.category.DEFAULT"]
    assert act_f.auto_verify is True
    assert act_f.data[0].scheme == "https"
    assert act_f.data[0].path_prefix == "/open"

    rcv_f = spec.receiver_filters[0]
    assert rcv_f.actions == ["com.example.PING", "com.example.PONG"]
    assert rcv_f.categories == []
    assert rcv_f.priority == 50
    assert rcv_f.data[0].mime_type == "text/plain"

    # Typos inside structured filter dicts also fail cleanly rather than silently dropping keys!
    bad_filter = _call_mcp_tool(
        "catdroid_spawn",
        {
            "alias": "bad_flt",
            "activity_filters": [{"action": "a.B", "unknownKey": "oops"}],
            "build_only": True,
        },
    )
    assert bad_filter["ok"] is False
    assert "unknownKey" in bad_filter["error"]["message"]


# ---------------------------------------------------------------------------
# 5. P1-3: Permission compaction across reconcile, perm(request), and campaign(batch|diff)
# ---------------------------------------------------------------------------


def test_permission_compaction_across_reconcile_perm_request_and_campaign(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    big_perms = [f"android.permission.P_{i}" for i in range(166)]

    class _FakePermSession(CatDroidSession):
        def __init__(self, **_: Any) -> None:
            self.serial = "S"
            self.pkg = "dev.catdroid.agent.universal"
            self.alias = "universal"
            self.user_id = None
            self.seen_ops: list[str] = []

        def close(self) -> None:
            pass

        def reconcile_probes(self, *, persist: bool = True) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "serial": "S",
                "data": {
                    "default_package": "dev.catdroid.agent",
                    "count": 1,
                    "probes": [
                        {
                            "alias": "universal",
                            "package_name": "dev.catdroid.agent.universal",
                            "permissions": list(big_perms),
                            "manifest_spec": {"permissions": list(big_perms)},
                        }
                    ],
                },
                "error": None,
            }

        def perm_request(self, **_: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {
                    "launch_id": "l_1",
                    "permissions": list(big_perms),
                    "granted": list(big_perms[:80]),
                    "denied": list(big_perms[80:]),
                    "results": {p: {"granted_after": True} for p in big_perms},
                },
                "error": None,
            }

        def _call(self, op: str, params: dict[str, Any] | None = None, **_: Any) -> dict[str, Any]:
            self.seen_ops.append(op)
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {
                    "op": op,
                    "requested_permissions": list(big_perms),
                    "granted_permissions": list(big_perms[:60]),
                },
                "error": None,
            }

        def diff_with(self, other: Any, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
            self.seen_ops.append(str(kwargs.get("op") or ""))
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {
                    "mode": "op",
                    "target_pkg": target_pkg,
                    "op": kwargs.get("op"),
                    "outcome_diffs": [
                        {
                            "kind": "op",
                            "field": "data.requested_permissions",
                            "left": [],
                            "right": list(big_perms),
                        }
                    ],
                    "left_result": {"ok": True, "data": {"requested_permissions": []}},
                    "right_result": {
                        "ok": True,
                        "data": {
                            "requested_permissions": list(big_perms),
                            "granted_permissions": list(big_perms[:60]),
                        },
                    },
                    "summary": {"outcome_diffs": 1, "identical": False},
                },
                "error": None,
            }

    last_sess: list[_FakePermSession] = []

    def _make_sess(**kw: Any) -> _FakePermSession:
        s = _FakePermSession(**kw)
        last_sess.append(s)
        return s

    monkeypatch.setattr(mcp_srv, "CatDroidSession", _make_sess)

    # 1. catdroid_spawn(action="reconcile") compacts both probe.permissions and manifest_spec.permissions
    rec = _call_mcp_tool("catdroid_spawn", {"action": "reconcile"})
    probe_rec = rec["data"]["probes"][0]
    assert probe_rec["permissions_count"] == 166
    assert "permissions" not in probe_rec
    assert probe_rec["manifest_spec"]["permissions_count"] == 166
    assert "permissions" not in probe_rec["manifest_spec"]

    rec_full = _call_mcp_tool(
        "catdroid_spawn", {"action": "reconcile", "include_permissions": True}
    )
    assert len(rec_full["data"]["probes"][0]["permissions"]) == 166

    # 2. catdroid_perm(action="request") compacts >25 lists and results dict
    preq = _call_mcp_tool("catdroid_perm", {"action": "request", "permissions": ["CAMERA"]})
    assert preq["data"]["permissions_compacted"] is True
    assert preq["data"]["permissions_count"] == 166
    assert preq["data"]["granted_count"] == 80
    assert preq["data"]["denied_count"] == 86
    assert preq["data"]["results_count"] == 166
    assert "permissions" not in preq["data"]
    assert "results" not in preq["data"]

    preq_full = _call_mcp_tool(
        "catdroid_perm",
        {"action": "request", "permissions": ["CAMERA"], "include_permissions": True},
    )
    assert len(preq_full["data"]["permissions"]) == 166
    assert len(preq_full["data"]["results"]) == 166

    # 3. catdroid_campaign(action="batch") maps 'env' -> 'env.info' & 'filter_str' -> 'filter' & compacts
    batch_res = _call_mcp_tool(
        "catdroid_campaign",
        {
            "action": "batch",
            "ops": [
                {"op": "env"},
                {"op": "vis_packages", "params": {"filter_str": "settings"}},
            ],
        },
    )
    assert last_sess[-1].seen_ops == ["env.info", "vis.packages"]
    assert batch_res["failed_count"] == 0
    b_item = batch_res["results"][0]["data"]
    assert b_item["permissions_compacted"] is True
    assert b_item["requested_permissions_count"] == 166
    assert b_item["granted_permissions_count"] == 60
    assert "requested_permissions" not in b_item

    batch_full = _call_mcp_tool(
        "catdroid_campaign",
        {"action": "batch", "ops": [{"op": "env.info"}], "include_permissions": True},
    )
    assert len(batch_full["results"][0]["data"]["requested_permissions"]) == 166

    # 4. catdroid_campaign(action="diff") maps diff_op='env' -> 'env.info' & compacts right_result + outcome_diffs
    diff_res = _call_mcp_tool(
        "catdroid_campaign",
        {
            "action": "diff",
            "target_pkg": "com.example.app",
            "diff_mode": "op",
            "diff_op": "env",
        },
    )
    assert last_sess[-2].seen_ops == ["env.info"]
    dd = diff_res["data"]
    assert dd["permissions_compacted"] is True
    assert dd["right_result"]["data"]["requested_permissions_count"] == 166
    assert dd["outcome_diffs"][0]["right"]["count"] == 166
    assert len(dd["outcome_diffs"][0]["right"]["sample"]) == 5

    diff_full = _call_mcp_tool(
        "catdroid_campaign",
        {
            "action": "diff",
            "target_pkg": "com.example.app",
            "diff_mode": "op",
            "diff_op": "env.info",
            "include_permissions": True,
        },
    )
    assert len(diff_full["data"]["outcome_diffs"][0]["right"]) == 166
