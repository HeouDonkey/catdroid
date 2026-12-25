"""Regression tests for MCP/CLI polish, compaction, Literal enums, socket cleanup, and docs parity."""

from __future__ import annotations

import asyncio
import json
import re
import shlex
from pathlib import Path
from typing import Any

import pytest
import typer.main
from typer.testing import CliRunner

from catdroid.cli import main as cli_main
from catdroid.cli._common import _handle_result
from catdroid.mcp import _core as mcp_core
from catdroid.mcp import server as mcp_srv

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _tool_map() -> dict[str, Any]:
    return {t.name: t for t in asyncio.run(mcp_srv.mcp_server.list_tools())}


def _tool_schema(tool: Any) -> dict[str, Any]:
    return getattr(tool, "input_schema", None) or getattr(tool, "inputSchema")


def test_mcp_tool_count_instructions_and_literal_enums() -> None:
    tools = _tool_map()
    resources = {str(r.uri) for r in asyncio.run(mcp_srv.mcp_server.list_resources())}
    assert len(tools) == 16
    assert resources == {"catdroid://devices", "catdroid://presets", "catdroid://probes"}

    instr = mcp_srv.mcp_server.instructions or ""
    assert "reconcile" in instr
    assert "lease" in instr.lower()

    expected_enums = {
        ("catdroid_device", "action"): {"install_apk", "uninstall_apk", "unlock", "lock_state"},
        ("catdroid_spawn", "action"): {"spawn", "reconcile", "despawn"},
        ("catdroid_perm", "action"): {
            "presets",
            "scan_normal",
            "scan_dangerous",
            "reset",
            "status",
            "grant",
            "revoke",
            "set",
            "request",
            "lease_acquire",
            "lease_release",
            "lease_renew",
            "lease_list",
            "lease_reap",
        },
        ("catdroid_recon", "mode"): {
            "env",
            "vis_packages",
            "vis_package",
            "vis_resolve",
            "fs",
            "surface",
        },
        ("catdroid_recon", "resolve_kind"): {"activity", "service", "receiver", "provider"},
        ("catdroid_activity", "mode"): {"trampoline", "direct"},
        ("catdroid_broadcast", "operation"): {"send", "listen"},
        ("catdroid_provider", "operation"): {
            "query",
            "insert",
            "update",
            "delete",
            "call",
            "read",
            "write",
        },
        ("catdroid_service", "operation"): {
            "start",
            "stop",
            "bind",
            "msg",
            "handle_list",
            "handle_release",
        },
        ("catdroid_sink_bait", "operation"): {
            "sink_events",
            "sink_clear",
            "sink_pending_intents",
            "sink_fire_pending_intent",
            "bait_provider",
            "bait_activity",
            "bait_get",
            "bait_clear",
        },
        ("catdroid_sink_bait", "target"): {"all", "provider", "activity"},
        ("catdroid_binder", "operation"): {"list", "ping", "inspect", "invoke", "transact"},
        ("catdroid_socket", "namespace"): {"", "abstract", "filesystem", "reserved"},
        ("catdroid_socket", "sock_type"): {"stream", "dgram", "seqpacket"},
        ("catdroid_dex_run", "operation"): {"run", "status", "reset"},
        ("catdroid_ui", "action"): {
            "confirm",
            "dump",
            "tap",
            "wait",
            "swipe",
            "key",
            "text",
            "screenshot",
        },
        ("catdroid_ui", "kind"): {"auto", "install", "permission"},
        ("catdroid_demo", "action"): {"schema", "validate", "run"},
        ("catdroid_campaign", "action"): {
            "sweep",
            "diff",
            "deeplinks",
            "provider_audit",
            "batch",
            "report",
        },
        ("catdroid_campaign", "diff_mode"): {"surface", "sweep", "op"},
    }
    for (tool_name, param_name), expected_values in expected_enums.items():
        prop = _tool_schema(tools[tool_name])["properties"][param_name]
        assert set(prop["enum"]) == expected_values, (tool_name, param_name, prop)

    # All 14 session-scoped tools expose user_id
    for tool_name in set(tools) - {"catdroid_devices", "catdroid_ui"}:
        assert "user_id" in _tool_schema(tools[tool_name])["properties"], tool_name

    # catdroid_spawn mentions universal preset
    assert "universal" in tools["catdroid_spawn"].description


def test_mcp_guard_closes_tracked_sessions_on_success_and_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[str] = []

    class _ClosableSession:
        def __init__(self, label: str = "ok") -> None:
            self.label = label

        def close(self) -> None:
            closed.append(self.label)

    @mcp_core._guard
    def _ok_tool() -> dict[str, Any]:
        mcp_core._track_session(_ClosableSession("s1"))
        return {"ok": True, "outcome": "allowed"}

    @mcp_core._guard
    def _fail_tool() -> dict[str, Any]:
        mcp_core._track_session(_ClosableSession("s2"))
        raise ValueError("boom")

    assert _ok_tool()["ok"] is True
    assert _fail_tool()["ok"] is False
    assert closed == ["s1", "s2"]


def test_mcp_compaction_resources_user_id_campaign_and_bait_activity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    big_perms = [f"android.permission.FAKE_{i}" for i in range(40)]
    small_perms = ["android.permission.CAMERA"]
    seen_session_kwargs: list[dict[str, Any]] = []

    class _FakeSession:
        def __init__(self, **kw: Any) -> None:
            seen_session_kwargs.append(kw)
            self.closed = False

        def close(self) -> None:
            self.closed = True

        @staticmethod
        def perm_presets() -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"presets": {"zero": []}, "count": 1}, "error": None}

        def perm_reset(self) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {
                    "environment_clean": True,
                    "revoked": ["android.permission.CAMERA"],
                    "kept_normal_permissions": big_perms,
                    "declared": big_perms,
                    "granted": big_perms,
                    "denied": big_perms,
                },
                "error": None,
            }

        def perm_status(self) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {"declared": small_perms, "granted": small_perms, "denied": []},
                "error": None,
            }

        def env(self, **_: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {
                    "uid": 10123,
                    "requested_permissions": big_perms,
                    "granted_permissions": big_perms,
                },
                "error": None,
            }

        def spawn(self, spec: Any, **_: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "apk": {"package_name": spec.package_name, "permissions": big_perms, "manifest_spec": {"permissions": big_perms, "label": ""}},
                "state": {"package_name": spec.package_name, "permissions": big_perms, "manifest_spec": {"permissions": big_perms}},
            }

        def despawn(self, **_: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "removed_state": {"permissions": big_perms, "manifest_spec": {"permissions": big_perms}},
            }

        def bait_set_activity(self, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": kw}

        def sweep(self, target_pkg: str, **_: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"target": target_pkg}}

    monkeypatch.setattr(mcp_srv, "CatDroidSession", _FakeSession)

    # perm_reset compacted by default, full when include_permissions=True
    r_compact = mcp_srv.catdroid_perm(action="reset", user_id=10)
    assert seen_session_kwargs[-1]["user_id"] == 10
    assert r_compact["data"]["permissions_compacted"] is True
    assert r_compact["data"]["declared_count"] == 40
    assert r_compact["data"]["kept_normal_permissions_count"] == 40
    assert "declared" not in r_compact["data"]
    assert r_compact["data"]["revoked"] == ["android.permission.CAMERA"]

    r_full = mcp_srv.catdroid_perm(action="reset", include_permissions=True)
    assert len(r_full["data"]["declared"]) == 40

    # Small lists <= 25 are untouched
    r_small = mcp_srv.catdroid_perm(action="status")
    assert r_small["data"]["declared"] == small_perms

    # env compacted by default
    e_compact = mcp_srv.catdroid_recon(mode="env", user_id=10)
    assert e_compact["data"]["requested_permissions_count"] == 40
    assert "requested_permissions" not in e_compact["data"]
    e_full = mcp_srv.catdroid_recon(mode="env", include_permissions=True)
    assert len(e_full["data"]["requested_permissions"]) == 40

    # spawn & despawn compact permissions arrays > 25
    sp = mcp_srv.catdroid_spawn(action="spawn", alias="universal")
    assert sp["apk"]["permissions_count"] == 40
    assert sp["apk"]["manifest_spec"]["permissions_count"] == 40
    assert sp["state"]["permissions_count"] == 40
    ds = mcp_srv.catdroid_spawn(action="despawn", alias="universal")
    assert ds["removed_state"]["permissions_count"] == 40
    assert ds["removed_state"]["manifest_spec"]["permissions_count"] == 40

    # bait_activity preserves RESULT_OK (-1)
    bait = mcp_srv.catdroid_sink_bait(operation="bait_activity", result_code=-1)
    assert bait["data"]["result_code"] == -1

    # catdroid_campaign normalizes action case/whitespace
    sw = mcp_srv.catdroid_campaign(action="  SWEEP  ", target_pkg="com.example.app")
    assert sw["ok"] is True
    assert sw["data"]["target"] == "com.example.app"

    # catdroid://presets includes dynamic_presets
    presets_payload = json.loads(asyncio.run(mcp_srv.mcp_server.read_resource("catdroid://presets"))[0].content)
    assert presets_payload["data"]["dynamic_presets"] == ["normal-all", "universal"]

    # catdroid://probes compacts >25 permissions
    monkeypatch.setattr(
        "catdroid.state._load_raw",
        lambda: {"devices": {"SER": {"universal": {"permissions": big_perms, "manifest_spec": {"permissions": big_perms}}}}},
    )
    probes_payload = json.loads(asyncio.run(mcp_srv.mcp_server.read_resource("catdroid://probes"))[0].content)
    rec = probes_payload["devices"]["SER"]["universal"]
    assert rec["permissions_count"] == 40
    assert rec["manifest_spec"]["permissions_count"] == 40
    assert "permissions" not in rec


def test_cli_human_error_compaction_ttl_bounds_and_reconcile(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    big_perms = [f"android.permission.FAKE_{i}" for i in range(40)]

    # _handle_result shows error when ok=True & outcome=not_found and compacts >25 lists in human mode
    _handle_result(
        {
            "ok": True,
            "outcome": "not_found",
            "data": {"lease_id": "lease_missing", "declared": big_perms},
            "error": {"code": "ERR_LEASE_NOT_FOUND", "message": "lease missing"},
        },
        as_json=False,
        title="Permission Lease Release",
    )
    captured = capsys.readouterr()
    assert "ERR_LEASE_NOT_FOUND" in captured.err
    assert "lease missing" in captured.err
    assert "<40 items; pass --json for full list>" in captured.out

    # --ttl bounds enforced offline by Typer (RC=2)
    runner = CliRunner()
    assert runner.invoke(cli_main.app, ["perm", "lease", "acquire", "CAMERA", "--ttl", "0"]).exit_code == 2
    assert runner.invoke(cli_main.app, ["perm", "lease", "renew", "lease_1", "--ttl", "3601"]).exit_code == 2

    # reconcile & spawn --reconcile invoke reconcile_probes()
    calls: list[dict[str, Any]] = []

    class _FakeReconcileSess:
        def __init__(self, **_: Any) -> None:
            pass

        def reconcile_probes(self, *, persist: bool = True) -> dict[str, Any]:
            calls.append({"persist": persist})
            return {"ok": True, "outcome": "allowed", "data": {"count": 0, "probes": []}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeReconcileSess)
    r1 = runner.invoke(cli_main.app, ["reconcile", "--no-persist", "--json"])
    assert r1.exit_code == 0, r1.output
    r2 = runner.invoke(cli_main.app, ["spawn", "--reconcile", "--json"])
    assert r2.exit_code == 0, r2.output
    assert calls == [{"persist": False}, {"persist": True}]

    # spawn --help organizes options into panels and documents universal
    r_help = runner.invoke(cli_main.app, ["spawn", "--help"])
    assert r_help.exit_code == 0, r_help.output
    for panel in ("Identity & SDK", "Permissions", "Visibility & Manifest", "Install & Output"):
        assert panel in r_help.output
    assert "universal" in r_help.output
    assert "--reconcile" in r_help.output


def _collect_cli_flags(root_cmd: Any) -> dict[tuple[str, ...], set[str]]:
    table: dict[tuple[str, ...], set[str]] = {}

    def _walk(cmd: Any, path: tuple[str, ...]) -> None:
        flags: set[str] = set()
        for param in getattr(cmd, "params", ()) or ():
            opts = getattr(param, "opts", ()) or ()
            if opts:
                flags.update(opts)
                flags.update(getattr(param, "secondary_opts", ()) or ())
        table[path] = flags
        commands = getattr(cmd, "commands", None)
        if isinstance(commands, dict):
            for name, sub in commands.items():
                _walk(sub, (*path, name))

    _walk(root_cmd, ())
    return table


def test_docs_cli_flags_and_mcp_actions_match_implementation() -> None:
    root_cmd = typer.main.get_command(cli_main.app)
    cli_table = _collect_cli_flags(root_cmd)

    # Every `catdroid ... --flag` line in docs/QUICKSTART.md fenced blocks must resolve
    qs_text = (_REPO_ROOT / "docs" / "QUICKSTART.md").read_text(encoding="utf-8")
    in_block = False
    checked = 0
    buf = ""
    logical_lines: list[str] = []
    for raw_line in qs_text.splitlines():
        if raw_line.strip().startswith("```"):
            if buf:
                logical_lines.append(buf)
                buf = ""
            in_block = not in_block
            continue
        if not in_block:
            continue
        line_no_comment = raw_line.split(" #", 1)[0].strip() if " #" in raw_line else raw_line.strip()
        if line_no_comment.startswith("#"):
            continue
        if line_no_comment.endswith("\\"):
            buf = f"{buf} {line_no_comment[:-1].strip()}".strip()
        else:
            full = f"{buf} {line_no_comment}".strip()
            buf = ""
            if full:
                logical_lines.append(full)
    for stripped in logical_lines:
        if not stripped.startswith("catdroid "):
            continue
        tokens = shlex.split(stripped)[1:]
        path: list[str] = []
        i = 0
        while i < len(tokens) and not tokens[i].startswith("-") and (*path, tokens[i]) in cli_table:
            path.append(tokens[i])
            i += 1
        key = tuple(path)
        assert key in cli_table, f"Unknown CLI command in QUICKSTART: {stripped!r}"
        valid_flags = cli_table[key] | cli_table[()]
        for tok in tokens[i:]:
            if tok.startswith("--"):
                flag = tok.split("=", 1)[0]
                assert flag in valid_flags, f"Unknown flag {flag!r} for {key} in QUICKSTART: {stripped!r}"
                checked += 1
    assert checked >= 20

    # Every backticked action/op/mode in docs/MCP.md tool table must be in the tool's JSON Schema enum
    tools = _tool_map()
    mcp_doc = (_REPO_ROOT / "docs" / "MCP.md").read_text(encoding="utf-8")
    for line in mcp_doc.splitlines():
        m = re.match(r"^\|\s*`(catdroid_[a-z_]+)`\s*\|\s*([^|]+)\|", line)
        if not m:
            continue
        tool_name, ops_cell = m.group(1), m.group(2)
        if tool_name not in tools or ops_cell.strip() == "—":
            continue
        props = _tool_schema(tools[tool_name])["properties"]
        disc = next((k for k in ("action", "mode", "operation") if k in props and "enum" in props[k]), None)
        if disc is None:
            continue
        allowed = set(props[disc]["enum"])
        for tok in re.findall(r"`([a-z_]+)`", ops_cell):
            assert tok in allowed, f"docs/MCP.md lists {tok!r} for {tool_name}.{disc}, allowed={sorted(allowed)}"
