"""Round-2 MCP 2.0 regression suite for adversarial re-test findings (R2-M1 .. R2-M4).

Covers:
1. R2-M1: ``catdroid_campaign`` delegates ``batch`` to ``CatDroidSession.batch`` /
   ``normalize_agent_op`` (all 42 aliases, ``failed_count``, ``ok=False`` when all fail),
   defaults ``report`` target to ``session.pkg`` when ``target_pkg`` is omitted, and forwards
   ``include_raw`` to ``diff``.
2. R2-M2: ``catdroid_recon`` (``surface`` / ``vis_package``) keeps ``exported_only`` and
   unprotected-first ordering invariant across pagination (``kinds``, ``offset``, ``limit``),
   trims unselected provider/activity auxiliary tables, and reports ``requested_limit`` +
   ``effective_limit`` + ``budget_narrowed``.
3. R2-M3: Deterministic alias hints (``package`` -> ``target_pkg`` instead of ``pkg``) and
   removal of the ``target_pkg or pkg`` fallback trap on ``catdroid_recon``.
4. R2-M4: Offline static ``catdroid_spawn(build_only=True)`` without ADB/devices, scalar
   JSON values in ``catdroid_demo.variables``, and ``catdroid_sink_bait`` ``apply_updates``
   scope clarity.
"""

from __future__ import annotations

import asyncio
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from catdroid.adb import AdbError
from catdroid.mcp import server as mcp_srv
from catdroid.mcp import tools_campaign
from catdroid.mcp.server import mcp_server
from catdroid.sdk import CatDroidSession


def _call_mcp_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    res = asyncio.run(mcp_server.call_tool(name, arguments))
    blocks = res if isinstance(res, list) else res.content
    assert len(blocks) == 1
    raw_text = blocks[0].text
    assert "\n" not in raw_text
    return json.loads(raw_text)


# ---------------------------------------------------------------------------
# 1. R2-M1: Unified campaign batch / normalize_agent_op / report / include_raw
# ---------------------------------------------------------------------------


def test_r2_m1_campaign_batch_delegates_to_sdk_all_aliases_and_all_failed_envelope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Duplicate _PUBLIC_OP_ALIASES table must stay deleted (single source of truth in campaign.diff).
    assert not hasattr(tools_campaign, "_PUBLIC_OP_ALIASES")

    big_perms = [f"android.permission.P_{i}" for i in range(60)]
    recorded_ops: list[tuple[str, dict[str, Any]]] = []

    class _FakeRealBatchSession(CatDroidSession):
        def __init__(self, **_: Any) -> None:
            self.serial = "S"
            self.pkg = "dev.catdroid.agent"
            self.alias = "default"
            self.user_id = None

        def close(self) -> None:
            pass

        def _call(self, op: str, params: dict[str, Any] | None = None, **_: Any) -> dict[str, Any]:
            recorded_ops.append((op, dict(params or {})))
            if op == "fail.now":
                return {
                    "ok": False,
                    "outcome": "error",
                    "data": None,
                    "error": {"code": "ERR_TEST", "message": "boom"},
                }
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {"op": op, "requested_permissions": list(big_perms)},
                "error": None,
            }

    monkeypatch.setattr(mcp_srv, "CatDroidSession", _FakeRealBatchSession)

    # provider_query, binder_invoke, and vis_packages(filter_str=...) all resolve via SDK batch()
    res = _call_mcp_tool(
        "catdroid_campaign",
        {
            "action": "batch",
            "ops": [
                {"op": "provider_query", "params": {"uri": "content://settings/system", "limit": 2}},
                {"op": "binder_invoke", "params": {"service": "activity", "method": "isUserAMonkey"}},
                {"op": "vis_packages", "params": {"filter_str": "settings"}},
            ],
        },
    )
    assert res["ok"] is True
    assert res["failed_count"] == 0
    assert res["data"]["succeeded_count"] == 3
    assert [op for op, _ in recorded_ops] == [
        "provider.query",
        "binder.invoke",
        "vis.packages",
    ]
    assert recorded_ops[2][1] == {"filter": "settings"}
    # Both top-level results and data.results compact >25 permissions
    assert res["results"][0]["data"]["requested_permissions_count"] == 60
    assert res["data"]["results"][0]["data"]["requested_permissions_count"] == 60
    assert "requested_permissions" not in res["results"][0]["data"]

    # When all items fail, top-level ok MUST be False with ERR_BATCH_FAILED!
    all_fail = _call_mcp_tool(
        "catdroid_campaign",
        {"action": "batch", "ops": [{"op": "fail.now"}, {"op": "fail.now"}]},
    )
    assert all_fail["ok"] is False
    assert all_fail["outcome"] == "error"
    assert all_fail["failed_count"] == 2
    assert all_fail["error"]["code"] == "ERR_BATCH_FAILED"


def test_r2_m1_campaign_report_defaults_to_session_pkg_and_diff_forwards_include_raw(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen_surface_targets: list[str] = []
    seen_diff_kwargs: list[dict[str, Any]] = []

    class _FakeReportDiffSession(CatDroidSession):
        def __init__(self, **kw: Any) -> None:
            self.serial = "S"
            self.alias = kw.get("alias") or "default"
            self.pkg = kw.get("pkg") or "dev.catdroid.agent"
            self.user_id = kw.get("user_id")

        def close(self) -> None:
            pass

        def env(self, **_: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"uid": 10111}}

        def surface(self, target_pkg: str, **_: Any) -> dict[str, Any]:
            seen_surface_targets.append(target_pkg)
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {
                    "exists_on_device": True,
                    "package_name": target_pkg,
                    "manifest_components": {
                        "activities": [{"name": ".ProbeAct", "exported": True}],
                        "services": [],
                        "receivers": [],
                        "providers": [],
                    },
                },
            }

        def vis_resolve(self, **_: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"count": 1, "matches": [{"name": ".ProbeAct"}]}}

        def sink_events(self) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"events": []}}

        def diff_with(self, other: Any, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
            seen_diff_kwargs.append(kwargs)
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {"target_pkg": target_pkg, "summary": {"identical": True}},
            }

    monkeypatch.setattr(mcp_srv, "CatDroidSession", _FakeReportDiffSession)

    # Omitting target_pkg (with only alias='default') defaults audit target to session.pkg
    out_dir = tmp_path / "r2_rep"
    rep = _call_mcp_tool(
        "catdroid_campaign",
        {
            "action": "report",
            "alias": "default",
            "include_sweep": True,
            "out_dir": str(out_dir),
        },
    )
    assert rep["ok"] is True
    assert seen_surface_targets == ["dev.catdroid.agent"]
    evidence = json.loads((out_dir / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["target"] == "dev.catdroid.agent"
    assert evidence["surface"]["ok"] is True
    assert evidence["sweep"]["ok"] is True

    # diff forwards include_raw=True when requested
    d_default = _call_mcp_tool(
        "catdroid_campaign",
        {"action": "diff", "target_pkg": "com.example.app"},
    )
    assert d_default["ok"] is True
    assert "include_raw" not in seen_diff_kwargs[-1]

    d_raw = _call_mcp_tool(
        "catdroid_campaign",
        {"action": "diff", "target_pkg": "com.example.app", "include_raw": True},
    )
    assert d_raw["ok"] is True
    assert seen_diff_kwargs[-1]["include_raw"] is True


# ---------------------------------------------------------------------------
# 2. R2-M2: Consistent pagination cursor & requested/effective limit reporting
# ---------------------------------------------------------------------------


def _make_large_surface_for_cursor_test() -> dict[str, Any]:
    """Build a >100KB surface where non-exported/protected items sit ahead of unprotected ones."""
    activities: list[dict[str, Any]] = []
    # Mix internal, protected-exported, and unprotected-exported in interleaved manifest order
    # so changing sort or filter between Page 1 and Page 2 immediately scrambles the cursor!
    for i in range(120):
        activities.append(
            {
                "name": f"com.big.app.InternalAct{i}",
                "exported": False,
                "permission": None,
                "intent_filters": [],
            }
        )
        if i < 40:
            activities.append(
                {
                    "name": f"com.big.app.ProtectedAct{i}",
                    "exported": True,
                    "permission": "android.permission.MANAGE_USERS",
                    "intent_filters": [
                        {
                            "actions": [f"com.big.PROTECTED_{i}_{j}"],
                            "categories": ["android.intent.category.DEFAULT"],
                            "data": [{"scheme": "https", "host": f"p{j}.big.example.com"}],
                        }
                        for j in range(5)
                    ],
                }
            )
        if i < 20:
            activities.append(
                {
                    "name": f"com.big.app.OpenAct{i}",
                    "exported": True,
                    "permission": None,
                    "intent_filters": [
                        {
                            "actions": [f"com.big.OPEN_{i}"],
                            "categories": ["android.intent.category.DEFAULT"],
                            "data": [],
                        }
                    ],
                }
            )
    providers = [
        {
            "name": "com.big.app.OpenProvider",
            "exported": True,
            "authorities": ["com.big.app.files"],
            "permission": None,
            "read_permission": None,
            "write_permission": None,
        }
    ]
    return {
        "ok": True,
        "outcome": "allowed",
        "serial": "S",
        "data": {
            "package_name": "com.big.app",
            "exists_on_device": True,
            "metadata": {"target_sdk": 36},
            "requested_permissions": [f"android.permission.P_{i}" for i in range(50)],
            "content_provider_authorities": [
                {"authority": "com.big.app.files", "provider": "com.big.app/.OpenProvider"}
            ],
            "path_permissions": [{"component": "com.big.app.OpenProvider", "path": "/shared"}],
            "file_provider_paths": [{"tag": "files-path", "name": "shared", "path": "docs/"}],
            "deeplinks": [
                {"component": f"com.big.app.OpenAct{i % 20}", "scheme": "https", "host": "big.app", "path": f"/p/{i}"}
                for i in range(40)
            ],
            "resolver_components": {"activities": [], "services": [], "receivers": [], "providers": []},
            "sandbox_comparison": {
                "visible_from_sandbox": True,
                "exported_components_sandbox": {
                    "activities": [],
                    "services": [],
                    "receivers": [],
                    "providers": [],
                },
            },
            "manifest_components": {
                "activities": activities,
                "activity_aliases": [],
                "services": [],
                "receivers": [],
                "providers": providers,
            },
        },
        "error": None,
    }


def test_r2_m2_recon_pagination_cursor_stability_and_limit_reporting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    large_surface = _make_large_surface_for_cursor_test()

    class _FakeSurfaceSession:
        def surface(self, target_pkg: str, **_: Any) -> dict[str, Any]:
            assert target_pkg == "com.big.app"
            return large_surface

    monkeypatch.setattr(mcp_srv, "_session", lambda *a, **k: _FakeSurfaceSession())

    # Expected stable exported-only + unprotected-first ordering across ALL pages:
    # 20 OpenAct0..19 followed by 40 ProtectedAct0..39 = 60 exported activities total.
    expected_order = [f"com.big.app.OpenAct{i}" for i in range(20)] + [
        f"com.big.app.ProtectedAct{i}" for i in range(40)
    ]

    # Page 1: default call (no kinds, offset=0, exported_only=None)
    p1 = _call_mcp_tool("catdroid_recon", {"mode": "surface", "target_pkg": "com.big.app"})
    c1 = p1["data"]["compaction"]
    assert c1["auto_compacted"] is True
    assert c1["exported_only_applied"] is True
    assert c1["prioritized_unprotected"] is True
    assert c1["matched_counts"]["activities"] == 60
    p1_names = [a["name"] for a in p1["data"]["manifest_components"]["activities"]]
    n1 = len(p1_names)
    assert n1 == c1["returned_counts"]["activities"]
    assert p1_names == expected_order[:n1]

    # Page 2: follow drill_down_hint with kinds=["activities"], offset=n1, limit=12 (NO exported_only!)
    p2 = _call_mcp_tool(
        "catdroid_recon",
        {
            "mode": "surface",
            "target_pkg": "com.big.app",
            "kinds": ["activities"],
            "offset": n1,
            "limit": 12,
        },
    )
    c2 = p2["data"]["compaction"]
    assert c2["exported_only_applied"] is True
    assert c2["prioritized_unprotected"] is True
    assert c2["matched_counts"]["activities"] == 60
    p2_names = [a["name"] for a in p2["data"]["manifest_components"]["activities"]]
    n2 = len(p2_names)
    assert n2 > 0
    # Zero overlap with Page 1 and exact contiguous slice from expected_order!
    assert set(p1_names).isdisjoint(p2_names)
    assert p1_names + p2_names == expected_order[: n1 + n2]

    # Provider-only auxiliary tables are trimmed when kinds=["activities"], while summary_counts stays intact.
    assert "file_provider_paths" not in p2["data"]
    assert "path_permissions" not in p2["data"]
    assert "content_provider_authorities" not in p2["data"]
    assert p2["data"]["summary_counts"]["file_provider_paths"] == 1
    assert p2["data"]["summary_counts"]["providers"]["exported"] == 1

    # Requesting a huge limit (e.g. limit=60) reports requested_limit vs effective_limit & budget_narrowed
    p_big_lim = _call_mcp_tool(
        "catdroid_recon",
        {
            "mode": "surface",
            "target_pkg": "com.big.app",
            "kinds": ["activities"],
            "exported_only": True,
            "limit": 60,
        },
    )
    cb = p_big_lim["data"]["compaction"]
    assert cb["requested_limit"] == 60
    assert cb["effective_limit"] <= 60
    assert cb["budget_narrowed"] is (cb["effective_limit"] < 60)


# ---------------------------------------------------------------------------
# 3. R2-M3: Smart parameter hints & strict target_pkg vs pkg separation
# ---------------------------------------------------------------------------


def test_r2_m3_recon_target_pkg_strictness_and_smart_param_hints(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_session(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("Session must not open on invalid recon arguments")

    monkeypatch.setattr(mcp_srv, "_session", _no_session)

    # 1. Passing unknown 'package' on catdroid_recon suggests 'target_pkg' (never 'pkg'!)
    err_pkg = _call_mcp_tool(
        "catdroid_recon",
        {"mode": "surface", "package": "com.android.settings"},
    )
    assert err_pkg["ok"] is False
    assert err_pkg["error"]["code"] == "ERR_INVALID_ARGS"
    assert "did you mean 'target_pkg'?" in err_pkg["error"]["message"]
    assert err_pkg["error"]["details"]["errors"][0]["did_you_mean"] == "target_pkg"

    # Context-sensitive hints on other tools
    err_ui = _call_mcp_tool("catdroid_ui", {"action": "dump", "package": "com.android.settings"})
    assert err_ui["error"]["details"]["errors"][0]["did_you_mean"] == "ui_package"

    err_dev = _call_mcp_tool(
        "catdroid_device", {"action": "uninstall_apk", "package": "com.example.app"}
    )
    assert err_dev["error"]["details"]["errors"][0]["did_you_mean"] == "pkg"

    err_perm = _call_mcp_tool("catdroid_perm", {"action": "grant", "preset": ["camera"]})
    assert err_perm["error"]["details"]["errors"][0]["did_you_mean"] == "presets"

    err_flt = _call_mcp_tool("catdroid_recon", {"mode": "vis_packages", "filter": "settings"})
    assert err_flt["error"]["details"]["errors"][0]["did_you_mean"] == "filter_str"

    # 2. Passing pkg='com.android.settings' without target_pkg on surface/vis_package fails offline
    # with an explicit explanation instead of trying to wake Settings as a CatDroid probe!
    for mode_name in ("surface", "vis_package"):
        trap = _call_mcp_tool(
            "catdroid_recon",
            {"mode": mode_name, "pkg": "com.android.settings"},
        )
        assert trap["ok"] is False
        assert trap["error"]["code"] == "ERR_INVALID_ARGS"
        assert "requires target_pkg" in trap["error"]["message"]
        assert "'pkg' selects the CatDroid probe" in trap["error"]["message"]

    # 3. vis_resolve uses pkg ONLY for session selection and does not leak pkg into target_pkg!
    seen_resolve: list[dict[str, Any]] = []
    seen_sess_pkg: list[str | None] = []

    class _FakeResolveSession:
        def vis_resolve(self, **kw: Any) -> dict[str, Any]:
            seen_resolve.append(kw)
            return {"ok": True, "outcome": "allowed", "data": {"matches": []}}

    def _capture_session(_serial: Any, _alias: Any, pkg: str | None = None, **_: Any) -> Any:
        seen_sess_pkg.append(pkg)
        return _FakeResolveSession()

    monkeypatch.setattr(mcp_srv, "_session", _capture_session)
    vr = _call_mcp_tool(
        "catdroid_recon",
        {
            "mode": "vis_resolve",
            "pkg": "dev.catdroid.agent.slot",
            "action": "android.intent.action.VIEW",
            "data_uri": "https://example.com",
        },
    )
    assert vr["ok"] is True
    assert seen_sess_pkg == ["dev.catdroid.agent.slot"]
    assert seen_resolve[-1]["target_pkg"] == ""


# ---------------------------------------------------------------------------
# 4. R2-M4: Offline static build_only, scalar demo variables, sink_bait doc
# ---------------------------------------------------------------------------


def test_r2_m4_offline_static_build_only_scalar_demo_vars_and_sink_bait_doc(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1. Even when AdbClient blows up (no adb / no devices / multiple devices without CATDROID_SERIAL),
    # static catdroid_spawn(build_only=True) builds and writes a signed APK offline!
    def _adb_offline(*_a: Any, **_k: Any) -> Any:
        raise AdbError("ERR_ADB_FAILED", "adb server not running / no devices attached")

    monkeypatch.setattr("catdroid.sdk.session.AdbClient", _adb_offline)
    monkeypatch.delenv("CATDROID_SERIAL", raising=False)

    apk_out = tmp_path / "offline_permbox.apk"
    built = _call_mcp_tool(
        "catdroid_spawn",
        {
            "alias": "offline_build",
            "perm_presets": ["permbox"],
            "build_only": True,
            "output_path": str(apk_out),
        },
    )
    assert built["ok"] is True
    assert built["built_only"] is True
    assert built["apk_path"] == str(apk_out)
    assert apk_out.is_file() and apk_out.stat().st_size > 1_000
    assert built["apk"]["permissions_compacted"] is True
    assert built["apk"]["permissions_count"] > 25
    with zipfile.ZipFile(apk_out) as zf:
        assert "AndroidManifest.xml" in zf.namelist()
        assert "classes.dex" in zf.namelist()

    # 2. catdroid_demo.variables accepts int/float/bool/str scalars in JSON object form
    seen_demo_vars: list[list[str]] = []

    def _fake_validate(_scenario: Any, *, var_overrides: list[str] | None = None) -> dict[str, Any]:
        seen_demo_vars.append(list(var_overrides or []))
        return {"ok": True, "outcome": "allowed", "data": {"valid": True}}

    monkeypatch.setattr(mcp_srv.CatDroidSession, "demo_validate", staticmethod(_fake_validate))
    d_res = _call_mcp_tool(
        "catdroid_demo",
        {
            "action": "validate",
            "scenario": {"steps": [{"op": "sleep", "seconds": 0}]},
            "variables": {"MS": 500, "RATIO": 1.5, "STRICT": True, "TAG": "demo"},
        },
    )
    assert d_res["ok"] is True
    assert seen_demo_vars[-1] == ["MS=500", "RATIO=1.5", "STRICT=True", "TAG=demo"]

    # 3. catdroid_sink_bait tool description documents apply_updates scope
    tools = {t.name: t for t in asyncio.run(mcp_server.list_tools())}
    assert len(tools) == 16
    assert len(asyncio.run(mcp_server.list_resources())) == 3
    sb_desc = tools["catdroid_sink_bait"].description or ""
    assert "apply_updates" in sb_desc
    assert "update/delete" in sb_desc
