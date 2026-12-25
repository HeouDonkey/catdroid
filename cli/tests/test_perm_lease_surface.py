"""Surface tests for Permission Lease CLI subcommands, MCP actions, and tool-count invariants."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.cli import main as cli_main
from catdroid.mcp import server as mcp_srv


class _StubLeaseSession:
    """Record calls across perm_grant/revoke/set/request and all 5 perm_lease_* methods."""

    def __init__(self, **init_kwargs: Any) -> None:
        self.init_kwargs = init_kwargs
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _ok(self, name: str, kwargs: dict[str, Any], data: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append((name, kwargs))
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.init_kwargs.get("serial") or "SER_TEST",
            "alias": self.init_kwargs.get("alias") or "universal",
            "package_name": self.init_kwargs.get("pkg") or "dev.catdroid.agent.universal",
            "data": data or {"method": name, "kwargs": kwargs},
            "error": None,
        }

    def perm_grant(self, **kwargs: Any) -> dict[str, Any]:
        return self._ok("perm_grant", kwargs)

    def perm_revoke(self, **kwargs: Any) -> dict[str, Any]:
        return self._ok("perm_revoke", kwargs)

    def perm_set(self, **kwargs: Any) -> dict[str, Any]:
        return self._ok("perm_set", kwargs)

    def perm_request(self, **kwargs: Any) -> dict[str, Any]:
        return self._ok("perm_request", kwargs)

    def perm_lease_acquire(self, **kwargs: Any) -> dict[str, Any]:
        return self._ok(
            "perm_lease_acquire",
            kwargs,
            data={"lease_id": "lease_stub00000001", "ttl_s": kwargs.get("ttl_s")},
        )

    def perm_lease_release(self, lease_id: str | None = None, *, release_all: bool = False) -> dict[str, Any]:
        return self._ok(
            "perm_lease_release",
            {"lease_id": lease_id, "release_all": release_all},
            data={"lease_id": lease_id, "released": True, "environment_clean": True},
        )

    def perm_lease_renew(self, lease_id: str, *, ttl_s: float = 120.0) -> dict[str, Any]:
        return self._ok(
            "perm_lease_renew",
            {"lease_id": lease_id, "ttl_s": ttl_s},
            data={"lease_id": lease_id, "ttl_s": ttl_s},
        )

    def perm_lease_list(self, *, include_expired: bool = False, reap: bool = True) -> dict[str, Any]:
        return self._ok(
            "perm_lease_list",
            {"include_expired": include_expired, "reap": reap},
            data={"count": 0, "leases": [], "reaped_leases": []},
        )

    def perm_lease_reap(self) -> dict[str, Any]:
        return self._ok(
            "perm_lease_reap",
            {},
            data={"reaped_count": 0, "reaped_lease_ids": [], "environment_clean": True},
        )


def test_mcp_tool_and_resource_count_preserved() -> None:
    tools = {t.name for t in asyncio.run(mcp_srv.mcp_server.list_tools())}
    resources = {str(r.uri) for r in asyncio.run(mcp_srv.mcp_server.list_resources())}
    assert len(tools) == 16
    assert "catdroid_perm" in tools
    assert resources == {"catdroid://devices", "catdroid://presets", "catdroid://probes"}


def test_mcp_perm_lease_actions_and_auto_morph_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    stub = _StubLeaseSession(serial="SER_MCP", alias="universal")
    monkeypatch.setattr(mcp_srv, "_session", lambda *a, **k: stub)

    # 1. lease_acquire defaults to auto_morph=False, explicit True overrides
    res_acq_default = mcp_srv.catdroid_perm(
        action="lease_acquire",
        permissions=["CAMERA"],
        presets=["special"],
        ttl_s=90.0,
        owner="agent-a",
        reason="check camera",
        auto_confirm=False,
    )
    assert res_acq_default["ok"] is True
    assert res_acq_default["data"]["lease_id"] == "lease_stub00000001"
    name, kw = stub.calls[-1]
    assert name == "perm_lease_acquire"
    assert kw["perms"] == ["CAMERA"]
    assert kw["presets"] == ["special"]
    assert kw["ttl_s"] == 90.0
    assert kw["owner"] == "agent-a"
    assert kw["reason"] == "check camera"
    assert kw["auto_confirm"] is False
    assert kw["auto_morph"] is False

    res_acq_morph = mcp_srv.catdroid_perm(
        action="lease_acquire",
        permissions=["CAMERA"],
        auto_morph=True,
    )
    assert res_acq_morph["ok"] is True
    assert stub.calls[-1][1]["auto_morph"] is True

    # 2. grant/revoke/set/request default to auto_morph=True, explicit False overrides
    for action_name, expected_method in [
        ("grant", "perm_grant"),
        ("revoke", "perm_revoke"),
        ("set", "perm_set"),
        ("request", "perm_request"),
    ]:
        res = mcp_srv.catdroid_perm(action=action_name, permissions=["CAMERA"])
        assert res["ok"] is True
        assert stub.calls[-1][0] == expected_method
        assert stub.calls[-1][1]["auto_morph"] is True

        res_off = mcp_srv.catdroid_perm(action=action_name, permissions=["CAMERA"], auto_morph=False)
        assert res_off["ok"] is True
        assert stub.calls[-1][1]["auto_morph"] is False

    # 3. lease_release (single, --all, and validation error when missing both)
    assert mcp_srv.catdroid_perm(action="lease_release")["ok"] is False
    assert mcp_srv.catdroid_perm(action="lease_release", lease_id="lease_abc")["ok"] is True
    assert stub.calls[-1] == ("perm_lease_release", {"lease_id": "lease_abc", "release_all": False})

    assert mcp_srv.catdroid_perm(action="lease_release", release_all=True)["ok"] is True
    assert stub.calls[-1] == ("perm_lease_release", {"lease_id": None, "release_all": True})

    # 4. lease_renew (and validation error when missing lease_id)
    assert mcp_srv.catdroid_perm(action="lease_renew")["ok"] is False
    assert mcp_srv.catdroid_perm(action="lease_renew", lease_id="lease_abc", ttl_s=180.0)["ok"] is True
    assert stub.calls[-1] == ("perm_lease_renew", {"lease_id": "lease_abc", "ttl_s": 180.0})

    # 5. lease_list
    assert mcp_srv.catdroid_perm(action="lease_list")["ok"] is True
    assert stub.calls[-1] == ("perm_lease_list", {"include_expired": False, "reap": True})

    assert mcp_srv.catdroid_perm(action="lease_list", include_expired=True, reap=False)["ok"] is True
    assert stub.calls[-1] == ("perm_lease_list", {"include_expired": True, "reap": False})

    # 6. lease_reap
    assert mcp_srv.catdroid_perm(action="lease_reap")["ok"] is True
    assert stub.calls[-1] == ("perm_lease_reap", {})

    # 7. Unknown action lists lease_* actions
    bad = mcp_srv.catdroid_perm(action="invalid_op")
    assert bad["ok"] is False
    for expected in ("lease_acquire", "lease_release", "lease_renew", "lease_list", "lease_reap"):
        assert expected in bad["error"]["message"]


def test_cli_perm_lease_all_five_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[_StubLeaseSession] = []

    def _factory(**kwargs: Any) -> _StubLeaseSession:
        sess = _StubLeaseSession(**kwargs)
        created.append(sess)
        return sess

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _factory)
    runner = CliRunner()

    # Help exposes all 5 subcommands under `perm lease`
    r_help = runner.invoke(cli_main.app, ["perm", "lease", "--help"])
    assert r_help.exit_code == 0, r_help.output
    for sub in ("acquire", "release", "renew", "list", "reap"):
        assert sub in r_help.output

    # 1a. acquire defaults: auto_morph=False, auto_confirm=True, ttl=120.0
    r_acq = runner.invoke(
        cli_main.app,
        [
            "perm",
            "lease",
            "acquire",
            "CAMERA",
            "READ_CONTACTS",
            "--preset",
            "special",
            "--serial",
            "SER_CLI",
            "--alias",
            "universal",
            "--pkg",
            "dev.catdroid.agent.universal",
            "--json",
        ],
    )
    assert r_acq.exit_code == 0, r_acq.output
    assert json.loads(r_acq.output)["data"]["lease_id"] == "lease_stub00000001"
    sess = created[-1]
    assert sess.init_kwargs["serial"] == "SER_CLI"
    assert sess.init_kwargs["alias"] == "universal"
    assert sess.init_kwargs["pkg"] == "dev.catdroid.agent.universal"
    name, kw = sess.calls[-1]
    assert name == "perm_lease_acquire"
    assert kw["perms"] == ["CAMERA", "READ_CONTACTS"]
    assert kw["presets"] == ["special"]
    assert kw["ttl_s"] == 120.0
    assert kw["auto_confirm"] is True
    assert kw["auto_morph"] is False

    # 1b. acquire with explicit flags
    r_acq2 = runner.invoke(
        cli_main.app,
        [
            "perm",
            "lease",
            "acquire",
            "CAMERA",
            "--ttl",
            "45.5",
            "--owner",
            "worker-1",
            "--reason",
            "smoke",
            "--no-auto-confirm",
            "--auto-morph",
            "--json",
        ],
    )
    assert r_acq2.exit_code == 0, r_acq2.output
    kw2 = created[-1].calls[-1][1]
    assert kw2["ttl_s"] == 45.5
    assert kw2["owner"] == "worker-1"
    assert kw2["reason"] == "smoke"
    assert kw2["auto_confirm"] is False
    assert kw2["auto_morph"] is True

    # 2. release (validation error, single id, and --all)
    r_rel_err = runner.invoke(cli_main.app, ["perm", "lease", "release", "--json"])
    assert r_rel_err.exit_code != 0
    assert json.loads(r_rel_err.output)["ok"] is False

    r_rel = runner.invoke(cli_main.app, ["perm", "lease", "release", "lease_123", "--json"])
    assert r_rel.exit_code == 0, r_rel.output
    assert created[-1].calls[-1] == ("perm_lease_release", {"lease_id": "lease_123", "release_all": False})

    r_rel_all = runner.invoke(cli_main.app, ["perm", "lease", "release", "--all", "--json"])
    assert r_rel_all.exit_code == 0, r_rel_all.output
    assert created[-1].calls[-1] == ("perm_lease_release", {"lease_id": None, "release_all": True})

    # 3. renew
    r_ren = runner.invoke(cli_main.app, ["perm", "lease", "renew", "lease_123", "--ttl", "240", "--json"])
    assert r_ren.exit_code == 0, r_ren.output
    assert created[-1].calls[-1] == ("perm_lease_renew", {"lease_id": "lease_123", "ttl_s": 240.0})

    # 4. list (default and flags)
    r_list = runner.invoke(cli_main.app, ["perm", "lease", "list", "--json"])
    assert r_list.exit_code == 0, r_list.output
    assert created[-1].calls[-1] == ("perm_lease_list", {"include_expired": False, "reap": True})

    r_list2 = runner.invoke(
        cli_main.app,
        ["perm", "lease", "list", "--include-expired", "--no-reap", "--json"],
    )
    assert r_list2.exit_code == 0, r_list2.output
    assert created[-1].calls[-1] == ("perm_lease_list", {"include_expired": True, "reap": False})

    # 5. reap
    r_reap = runner.invoke(cli_main.app, ["perm", "lease", "reap", "--json"])
    assert r_reap.exit_code == 0, r_reap.output
    assert created[-1].calls[-1] == ("perm_lease_reap", {})
