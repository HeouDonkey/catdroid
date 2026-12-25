"""Regression tests for Wave 2 surface, campaign, budget, demo, IPC, and docs fixes."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.campaign.report import render_report
from catdroid.campaign.sweeper import probe_component, sweep_surface
from catdroid.cli import cmd_demo
from catdroid.cli import main as cli_main
from catdroid.core.errors import CatDroidError, format_tool_error
from catdroid.dex.compiler import DexCompileError
from catdroid.mcp import server as mcp_srv
from catdroid.mcp.budget import truncate_for_llm
from catdroid.sdk import CatDroidSession
from catdroid.spawn.permissions import resolve_permissions


def test_demo_emit_result_handles_integer_steps_without_crashing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    import typer

    with pytest.raises(typer.Exit) as exc:
        cmd_demo._emit_result(
            {"ok": True, "outcome": "allowed", "data": {"status": "passed", "steps": 4}},
            json_out=False,
            success=True,
        )
    assert exc.value.exit_code == 0
    assert "steps=4" in capsys.readouterr().out


def test_truncate_for_llm_protects_envelope_and_lease_keys() -> None:
    wide = {f"noise_{i}": "x" * 200 for i in range(40)}
    wide.update(
        {
            "ok": True,
            "outcome": "denied",
            "error": {"code": "ERR_TEST", "message": "denied by policy"},
            "data": {
                **{f"extra_{i}": "y" * 200 for i in range(30)},
                "lease_id": "lease_123",
                "environment_clean": False,
                "residual_permissions": ["android.permission.CAMERA"],
            },
        }
    )
    pruned = truncate_for_llm(wide, max_chars=2500)
    assert pruned["_truncated"] is True
    assert pruned["ok"] is True
    assert pruned["outcome"] == "denied"
    assert pruned["error"]["code"] == "ERR_TEST"
    assert pruned["data"]["lease_id"] == "lease_123"
    assert pruned["data"]["environment_clean"] is False
    assert pruned["data"]["residual_permissions"] == ["android.permission.CAMERA"]

    # Last-resort fallback preserves ok, outcome, and error
    tiny = truncate_for_llm(
        {"ok": False, "outcome": "error", "error": {"code": "ERR_BIG", "message": "z" * 5000}},
        max_chars=120,
    )
    assert tiny["_truncated"] is True
    assert tiny["ok"] is False
    assert tiny["outcome"] == "error"
    assert tiny["error"]["code"] == "ERR_BIG"


def test_sweeper_marks_empty_vis_resolve_as_not_found_and_reuses_surface_data() -> None:
    calls: list[str] = []

    class _FakeSess:
        serial = "S"
        pkg = "dev.catdroid.agent.p35"

        def surface(self, *a: Any, **k: Any) -> dict[str, Any]:
            calls.append("surface")
            raise AssertionError("surface should not be called when surface_data is provided")

        def vis_resolve(self, **k: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"count": 0, "matches": []}}

    res = probe_component(
        _FakeSess(),
        "com.target.app",
        "activities",
        {"component": "com.target.app/.HiddenActivity"},
    )
    assert res["outcome"] == "not_found"

    sw = sweep_surface(
        _FakeSess(),
        "com.target.app",
        kinds=["activities"],
        limit=2,
        surface_data={
            "exists_on_device": True,
            "manifest_components": {"activities": [{"name": ".HiddenActivity", "exported": True}]},
        },
    )
    assert calls == []
    assert sw["data"]["summary"]["not_found"]["count"] == 1
    assert sw["data"]["summary"]["accessible"]["count"] == 0


def test_report_forwards_sweep_opts_avoids_duplicate_surface_and_uses_dynamic_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    surface_calls = 0

    class _FakeReportSession(CatDroidSession):
        def __init__(self, **_: Any) -> None:
            self.serial = "S"
            self.pkg = "dev.catdroid.agent.universal"
            self.alias = "universal"
            self.user_id = None

        def env(self, **_: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {"uid": 10123, "requested_permissions_count": 168, "granted_permissions_count": 80},
            }

        def surface(self, target_pkg: str, **_: Any) -> dict[str, Any]:
            nonlocal surface_calls
            surface_calls += 1
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {
                    "exists_on_device": True,
                    "package_name": target_pkg,
                    "manifest_components": {
                        "activities": [
                            {"name": ".A1", "exported": True},
                            {"name": ".A2", "exported": True},
                        ],
                        "services": [{"name": ".S1", "exported": True}],
                    },
                },
            }

        def vis_resolve(self, **_: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"count": 1, "matches": [{"name": ".A1"}]}}

        def sink_events(self) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"events": []}}

    monkeypatch.setattr(mcp_srv, "CatDroidSession", _FakeReportSession)
    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeReportSession)

    mcp_out = tmp_path / "mcp_rep"
    r_mcp = mcp_srv.catdroid_campaign(
        action="report",
        target_pkg="com.example.target",
        include_sweep=True,
        kinds=["activities"],
        limit=1,
        active=True,
        out_dir=str(mcp_out),
    )
    assert r_mcp["ok"] is True
    assert surface_calls == 1
    md = (mcp_out / "report.md").read_text(encoding="utf-8")
    assert "168 declared / 80 granted permissions" in md
    assert "Active probing (bind/broadcast)" in md
    assert "zero-permission" not in md

    cli_out = tmp_path / "cli_rep"
    r_cli = CliRunner().invoke(
        cli_main.app,
        [
            "report",
            "--target",
            "com.example.target",
            "--include-sweep",
            "--kinds",
            "activities",
            "--limit",
            "1",
            "--out",
            str(cli_out),
            "--json",
        ],
    )
    assert r_cli.exit_code == 0, r_cli.output
    assert surface_calls == 2  # exactly +1, never double-pulled


def test_activity_start_validates_intent_and_fills_duration_ms() -> None:
    class _FakeAgent:
        def request(self, op: str, params: dict[str, Any], *, timeout_s: float = 10.0) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "duration_ms": 0, "data": {}}

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.serial = "S"
    sess.pkg = "dev.catdroid.agent"
    sess.alias = "default"
    sess.timeout_s = 5.0
    sess.agent = _FakeAgent()  # type: ignore[assignment]

    with pytest.raises(ValueError, match="activity_start requires at least one"):
        sess.activity_start({})

    res = sess.activity_start({"action": "android.settings.SETTINGS"}, mode="direct")
    assert res["ok"] is True
    assert isinstance(res["duration_ms"], int)


def test_resolve_permissions_mentions_dynamic_presets_and_dex_compile_error_hierarchy() -> None:
    with pytest.raises(ValueError, match="universal"):
        resolve_permissions([], ["no_such_preset"])
    with pytest.raises(ValueError, match="normal-all"):
        resolve_permissions([], ["no_such_preset"])

    err = DexCompileError("javac failed", stage="javac", diagnostics="bad syntax")
    assert isinstance(err, CatDroidError)
    assert isinstance(err, ValueError)
    payload = format_tool_error(err)
    assert payload["error"]["code"] == "ERR_DEX_COMPILE"
    assert payload["error"]["type"] == "DexCompileError"
    assert payload["error"]["details"]["stage"] == "javac"

    # Also verify MCP server still has strictly 16 tools + 3 resources
    assert len(asyncio.run(mcp_srv.mcp_server.list_tools())) == 16
    assert len(asyncio.run(mcp_srv.mcp_server.list_resources())) == 3
    # Confirm zero-permission wording still appears when declared=0
    md_zero = render_report({"env": {"data": {"requested_permissions": []}}})
    assert "zero-permission probe" in md_zero
