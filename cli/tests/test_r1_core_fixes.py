"""Regression tests for Round-1 core root-cause fixes (P0-1..P0-4 & P1)."""

from __future__ import annotations

import io
import json
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest
import typer.main
from pydantic import ValidationError
from typer.testing import CliRunner

from catdroid import state
from catdroid.adb import AdbClient, AdbError
from catdroid.adb.inventory import clear_manifest_cache
from catdroid.adb.surface import parse_dumpsys_package
from catdroid.adb.transport import AdbTransport
from catdroid.campaign import normalize_agent_op, run_diff, sweep_surface
from catdroid.cli import main as cli_main
from catdroid.cli.cmd_m3 import parse_dex_args
from catdroid.core.errors import format_tool_error as core_format_tool_error
from catdroid.dex import DexResult
from catdroid.protocol.client import format_tool_error as proto_format_tool_error
from catdroid.sdk import CatDroidSession
from catdroid.spawn import ManifestSpec, build_probe_apk, evaluate_probe_reuse, parse_manifest_axml
from catdroid.spawn.axml import compile_manifest


# ---------------------------------------------------------------------------
# P0-1: Mutable slot anchor preservation across in-place replace & despawn
# ---------------------------------------------------------------------------


def test_p0_1_mutable_slot_anchor_preserved_synced_and_protected_on_despawn(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    serial = "R1_SLOT_ANCHOR"

    installed_pkgs: list[str] = []
    uninstalled_pkgs: list[str] = []
    live_proc_by_pkg: dict[str, str] = {}

    class _FakeAdb:
        def __init__(self) -> None:
            self.serial = serial
            self.user_id = None

        def reconcile_probes(self, *, persist: bool = True) -> list[dict[str, Any]]:
            probes = state.list_probes(serial)
            for p in probes:
                p["installed"] = True
            return probes

        def install_apk(self, apk_bytes: bytes, **kwargs: Any) -> dict[str, Any]:
            pkg = kwargs["package_name"]
            installed_pkgs.append(pkg)
            with zipfile.ZipFile(io.BytesIO(apk_bytes)) as zf:
                parsed = parse_manifest_axml(zf.read("AndroidManifest.xml"))
            live_proc_by_pkg[pkg] = parsed["process_name"] or pkg
            return {"installed": True, "package_name": pkg, "adb_output": "Success"}

        def inspect_installed_probe(self, pkg: str) -> dict[str, Any]:
            return {
                "package_name": pkg,
                "last_update_time": f"2027-01-02 00:00:0{len(installed_pkgs)}",
            }

        def remove_forward_for_socket(self, socket_name: str) -> int:
            return 0

        def uninstall(self, pkg: str) -> dict[str, Any]:
            uninstalled_pkgs.append(pkg)
            return {"package_name": pkg, "uninstalled": True, "adb_output": "Success"}

    class _FakeAgent:
        def __init__(self, adb: Any, pkg: str) -> None:
            self.pkg = pkg

        def request(self, op: str, params: dict[str, Any], timeout_s: float = 10.0) -> dict[str, Any]:
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {"package": self.pkg, "process_name": live_proc_by_pkg.get(self.pkg, self.pkg)},
            }

        def close(self) -> None:
            pass

    monkeypatch.setattr("catdroid.sdk.session.AdbClient", lambda **kw: _FakeAdb())
    monkeypatch.setattr("catdroid.sdk.session.AgentClient", _FakeAgent)

    sess = CatDroidSession(serial=serial)

    # 1. Create persistent mutable slot anchor
    r_slot = sess.spawn(
        ManifestSpec(package_name="dev.catdroid.agent.slot"),
        alias="slot",
        mutable_slot=True,
    )
    assert r_slot["ok"] is True
    assert r_slot["package_name"] == "dev.catdroid.agent.slot"
    slot_rec = state.get_probe_record(serial, alias="slot")
    assert slot_rec is not None
    assert slot_rec["slot_anchor"] is True
    assert slot_rec["mutable_slot"] is True

    # 2. Borrow slot in-place with custom process & permission
    r_proc = sess.spawn(
        ManifestSpec(
            package_name="dev.catdroid.agent.r1proc",
            target_sdk=33,
            permissions=["INTERNET"],
            process_name="com.catdroid.r1proc",
        ),
        alias="r1proc",
        package_pinned=False,
    )
    assert r_proc["ok"] is True
    assert r_proc["replaced_slot"] is True
    assert r_proc["package_name"] == "dev.catdroid.agent.slot"

    # Anchor alias `slot` MUST still exist and be synchronized with the new metadata!
    slot_after = state.get_probe_record(serial, alias="slot")
    r1_after = state.get_probe_record(serial, alias="r1proc")
    assert slot_after is not None and r1_after is not None
    assert slot_after["package_name"] == "dev.catdroid.agent.slot"
    assert slot_after["process_name"] == "com.catdroid.r1proc"
    assert slot_after["target_sdk"] == 33
    assert slot_after["permissions"] == ["android.permission.INTERNET"]
    assert slot_after["manifest_spec"]["process_name"] == "com.catdroid.r1proc"
    assert slot_after["last_update_time"] == r1_after["last_update_time"]
    assert slot_after["mutable_slot"] is True
    assert slot_after["slot_anchor"] is True
    assert r1_after.get("slot_anchor") is None
    assert sorted(state.aliases_for_package(serial, "dev.catdroid.agent.slot")) == ["r1proc", "slot"]

    # 3. Despawning the borrowing alias MUST NOT uninstall the persistent slot package
    r_desp_borrower = sess.despawn(alias="r1proc")
    assert r_desp_borrower["ok"] is True
    assert r_desp_borrower["data"]["uninstalled"] is False
    assert r_desp_borrower["data"]["skipped_shared_probe"] is True
    assert r_desp_borrower["data"]["remaining_aliases"] == ["slot"]
    assert uninstalled_pkgs == []
    assert state.get_probe_record(serial, alias="r1proc") is None
    assert state.get_probe_record(serial, alias="slot") is not None

    # 4. Borrow again (reverting process_name back to default None), verify stale process_name cleared on anchor
    r_proc2 = sess.spawn(
        ManifestSpec(package_name="dev.catdroid.agent.r1plain", target_sdk=30),
        alias="r1plain",
        package_pinned=False,
    )
    assert r_proc2["replaced_slot"] is True
    slot_reverted = state.get_probe_record(serial, alias="slot")
    assert slot_reverted is not None
    assert slot_reverted["target_sdk"] == 30
    assert slot_reverted.get("process_name") is None
    assert slot_reverted["manifest_spec"].get("process_name") is None

    # 5. Third borrow prunes stale non-anchor `r1plain` while keeping `slot`
    r_proc3 = sess.spawn(
        ManifestSpec(package_name="dev.catdroid.agent.r1worker", process_name=":worker"),
        alias="r1worker",
        package_pinned=False,
    )
    assert r_proc3["replaced_slot"] is True
    assert state.get_probe_record(serial, alias="r1plain") is None
    assert state.get_probe_record(serial, alias="slot") is not None
    assert state.get_probe_record(serial, alias="slot")["process_name"] == ":worker"

    # 6. Explicit despawn of the anchor alias `slot` uninstalls the slot package & cleans up ALL aliases
    r_desp_slot = sess.despawn(alias="slot")
    assert r_desp_slot["data"]["uninstalled"] is True
    assert r_desp_slot["data"]["skipped_shared_probe"] is False
    assert uninstalled_pkgs == ["dev.catdroid.agent.slot"]
    assert state.aliases_for_package(serial, "dev.catdroid.agent.slot") == []


def test_p0_1_custom_named_mutable_slot_anchor_and_despawn_by_pkg(tmp_path: Path) -> None:
    st = tmp_path / "state.json"
    state.record_spawn(
        "SER_CUSTOM_SLOT",
        "mybox",
        {
            "package_name": "dev.catdroid.agent.mybox",
            "target_sdk": 29,
            "permissions": [],
            "mutable_slot": True,
            "slot_anchor": True,
        },
        path=st,
    )
    state.record_spawn(
        "SER_CUSTOM_SLOT",
        "temp1",
        {
            "package_name": "dev.catdroid.agent.mybox",
            "target_sdk": 34,
            "permissions": ["android.permission.INTERNET"],
            "process_name": ":bg",
            "mutable_slot": True,
        },
        path=st,
    )
    assert sorted(state.aliases_for_package("SER_CUSTOM_SLOT", "dev.catdroid.agent.mybox", path=st)) == [
        "mybox",
        "temp1",
    ]
    mybox = state.get_probe_record("SER_CUSTOM_SLOT", alias="mybox", path=st)
    assert mybox is not None and mybox["process_name"] == ":bg" and mybox["target_sdk"] == 34

    # Removing by pkg (alias=None) clears every alias bound to that package
    state.remove_probe("SER_CUSTOM_SLOT", pkg="dev.catdroid.agent.mybox", path=st)
    assert state.aliases_for_package("SER_CUSTOM_SLOT", "dev.catdroid.agent.mybox", path=st) == []


# ---------------------------------------------------------------------------
# P0-2: `dex run --arg` native JSON typed values (no Intent {"t","v"} wrappers)
# ---------------------------------------------------------------------------


def test_p0_2_parse_dex_args_native_json_values() -> None:
    parsed = parse_dex_args(
        [
            "msg=s:hi",
            "numstr=s:42",
            "count=i:42",
            "big=l:9000000000",
            "ratio=f:1.5",
            "precise=d:2.25",
            "flag=z:true",
            "flag_off=z:false",
            "plain=hello",
            "untyped_num=7",
            "url=https://example.com:8080/a",
            'cfg=json:{"a":1,"b":[true,2]}',
            "nothing=null:",
        ]
    )
    assert parsed == {
        "msg": "hi",
        "numstr": "42",
        "count": 42,
        "big": 9000000000,
        "ratio": 1.5,
        "precise": 2.25,
        "flag": True,
        "flag_off": False,
        "plain": "hello",
        "untyped_num": 7,
        "url": "https://example.com:8080/a",
        "cfg": {"a": 1, "b": [True, 2]},
        "nothing": None,
    }
    assert isinstance(parsed["count"], int) and not isinstance(parsed["count"], bool)
    assert isinstance(parsed["flag"], bool)
    assert isinstance(parsed["numstr"], str)

    for bad in ("no_equals", "=empty_key", "n=i:abc", "f=z:maybe", "x=f:nan"):
        with pytest.raises(ValueError):
            parse_dex_args([bad])


def test_p0_2_cli_dex_run_sends_native_json_args(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class _DexStubSession:
        def dex_run(self, **kwargs: Any) -> dict[str, Any]:
            captured.append(kwargs)
            return {"ok": True, "outcome": "allowed", "data": {"result": kwargs["args"]}}

        dex_run_java = CatDroidSession.dex_run_java

    compiled = DexResult(
        class_name="dev.catdroid.r1.ArgCheck",
        dex_bytes=b"dex\n035\x00test",
        cached=False,
        sha256="deadbeef",
        source_sha256="cafebabe",
        cache_path=None,
        javac="/usr/bin/javac",
        d8="/usr/bin/d8",
        android_jar="/sdk/android.jar",
    )
    monkeypatch.setattr(cli_main, "_session_from", lambda opts: _DexStubSession())
    monkeypatch.setattr("catdroid.sdk.session.compile_java", lambda *a, **k: compiled)

    res = CliRunner().invoke(
        cli_main.app,
        [
            "dex",
            "run",
            "--code",
            "public class ArgCheck {}",
            "--class",
            "dev.catdroid.r1.ArgCheck",
            "--arg",
            "msg=s:hi",
            "--arg",
            "count=i:42",
            "--arg",
            "flag=z:true",
            "--arg",
            "ratio=f:1.5",
            "--arg",
            "plain=hello",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    assert captured[-1]["args"] == {
        "msg": "hi",
        "count": 42,
        "flag": True,
        "ratio": 1.5,
        "plain": "hello",
    }


# ---------------------------------------------------------------------------
# P0-3: `reconcile` recovers `android:process` without `state.json`
# ---------------------------------------------------------------------------


def test_p0_3_parse_dumpsys_package_extracts_process_name() -> None:
    raw = (
        "Packages:\n"
        "  Package [dev.catdroid.agent.slot] (abcd):\n"
        "    versionCode=1 minSdk=29 targetSdk=29\n"
        "    processName=dev.catdroid.agent.slot:worker\n"
        "    lastUpdateTime=2027-01-02 10:00:00\n"
        "Hidden system packages:\n"
        "  Package [dev.catdroid.agent.slot] (9999):\n"
        "    processName=should.not.bleed\n"
    )
    parsed = parse_dumpsys_package(raw, "dev.catdroid.agent.slot")
    assert parsed["exists_on_device"] is True
    assert parsed["metadata"]["process_name"] == "dev.catdroid.agent.slot:worker"


def test_p0_3_reconcile_recovers_process_from_dumpsys_and_cached_axml_for_reuse_first(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    clear_manifest_cache()
    st_path = tmp_path / "state.json"
    pkg_worker = "dev.catdroid.agent.slot"
    pkg_global = "dev.catdroid.agent.slot2"
    pkg_default = "dev.catdroid.agent"

    axml_worker = compile_manifest(ManifestSpec(package_name=pkg_worker, process_name=":worker"))
    axml_default = compile_manifest(ManifestSpec(package_name=pkg_default))

    dumpsys_by_pkg = {
        # Modern Android dumpsys omitting `processName=` -> must recover from cached AXML!
        pkg_worker: (
            "ContentProvider Authorities:\n"
            f"  [{pkg_worker}.catdroid.bootstrap]:\n"
            f"    Provider{{111 {pkg_worker}/dev.catdroid.agent.BootstrapProvider}}\n"
            "Packages:\n"
            f"  Package [{pkg_worker}] (aaaa):\n"
            "    versionCode=1 minSdk=29 targetSdk=29\n"
            "    lastUpdateTime=2027-01-02 10:00:00\n"
        ),
        # Dumpsys containing `processName=` directly -> no APK pull needed!
        pkg_global: (
            "ContentProvider Authorities:\n"
            f"  [{pkg_global}.catdroid.bootstrap]:\n"
            f"    Provider{{222 {pkg_global}/dev.catdroid.agent.BootstrapProvider}}\n"
            "Packages:\n"
            f"  Package [{pkg_global}] (bbbb):\n"
            "    versionCode=1 minSdk=29 targetSdk=29\n"
            "    processName=com.catdroid.r1proc\n"
            "    lastUpdateTime=2027-01-02 10:00:00\n"
        ),
        # Default probe where processName equals pkg -> normalizes to None
        pkg_default: (
            "ContentProvider Authorities:\n"
            f"  [{pkg_default}.catdroid.bootstrap]:\n"
            f"    Provider{{333 {pkg_default}/dev.catdroid.agent.BootstrapProvider}}\n"
            "Packages:\n"
            f"  Package [{pkg_default}] (cccc):\n"
            "    versionCode=1 minSdk=29 targetSdk=29\n"
            f"    processName={pkg_default}\n"
        ),
    }

    pull_calls: list[str] = []

    def _fake_run(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        if args[:4] == ["shell", "pm", "list", "packages"]:
            out = "\n".join(f"package:{p}" for p in (pkg_default, pkg_worker, pkg_global)) + "\n"
            return subprocess.CompletedProcess(args, 0, out, "")
        if args[:3] == ["shell", "dumpsys", "package"]:
            return subprocess.CompletedProcess(args, 0, dumpsys_by_pkg.get(args[3], ""), "")
        if args[:3] == ["shell", "pm", "path"]:
            p = args[-1]
            return subprocess.CompletedProcess(args, 0, f"package:/data/app/~~x/{p}/base.apk\n", "")
        if args[:1] == ["pull"]:
            src, dst = args[1], Path(args[2])
            pull_calls.append(src)
            axml = axml_worker if pkg_worker in src else axml_default
            with zipfile.ZipFile(dst, "w") as zf:
                zf.writestr("AndroidManifest.xml", axml)
            return subprocess.CompletedProcess(args, 0, "1 file pulled\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    client = AdbClient(serial="SER_R1_PROC", adb_path="/usr/bin/adb")
    monkeypatch.setattr(client.transport, "run", _fake_run)

    # First reconcile with NO state.json on disk!
    assert not st_path.exists()
    probes = client.reconcile_probes(persist=True, state_path=st_path)
    by_pkg = {p["package_name"]: p for p in probes}

    assert by_pkg[pkg_worker]["process_name"] == ":worker"
    assert by_pkg[pkg_worker]["install_signature"]["process_name"] == ":worker"
    assert by_pkg[pkg_global]["process_name"] == "com.catdroid.r1proc"
    assert by_pkg[pkg_global]["install_signature"]["process_name"] == "com.catdroid.r1proc"
    assert by_pkg[pkg_default].get("process_name") is None
    assert by_pkg[pkg_default]["install_signature"]["process_name"] is None
    # Only pkg_worker lacked processName= in dumpsys -> exactly 1 APK pull!
    assert len(pull_calls) == 1

    # Repeat reconcile hits _MANIFEST_CACHE with 0 extra pulls!
    probes_again = client.reconcile_probes(persist=False, state_path=st_path)
    assert len(pull_calls) == 1
    assert {p["package_name"]: p.get("process_name") for p in probes_again}[pkg_worker] == ":worker"

    # Reuse-First MUST now hit the reconciled `:worker` and `com.catdroid.r1proc` probes!
    matches_worker = evaluate_probe_reuse(
        ManifestSpec(package_name="dev.catdroid.agent.r1w2", process_name=":worker"),
        probes,
    )
    assert [c["package_name"] for c, _ in matches_worker] == [pkg_worker]

    matches_global = evaluate_probe_reuse(
        ManifestSpec(package_name="dev.catdroid.agent.r1g2", process_name="com.catdroid.r1proc"),
        probes,
    )
    assert [c["package_name"] for c, _ in matches_global] == [pkg_global]

    clear_manifest_cache()


# ---------------------------------------------------------------------------
# P0-4: `diff` error false negative + include_raw bloat + public op aliases + batch
# ---------------------------------------------------------------------------


def test_p0_4_diff_error_propagation_include_raw_and_public_op_aliases() -> None:
    class _OpSession:
        def __init__(self, alias: str, responses: dict[str, dict[str, Any]]) -> None:
            self.serial = "SER_DIFF"
            self.alias = alias
            self.pkg = f"dev.catdroid.agent.{alias}"
            self.user_id = None
            self.responses = responses
            self.calls: list[tuple[str, dict[str, Any]]] = []

        def _call(self, op: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
            self.calls.append((op, dict(params or {})))
            return self.responses[op]

    # 1. Both sides return ok=False -> NEVER ok=True or identical=True!
    err_reply = {
        "ok": False,
        "outcome": "error",
        "data": None,
        "error": {"code": "ERR_UNKNOWN_OP", "message": "Unknown operation: bogus"},
    }
    left_err = _OpSession("default", {"bogus": err_reply})
    right_err = _OpSession("universal", {"bogus": err_reply})
    res_both_err = run_diff(left_err, right_err, "com.target.app", mode="op", op="bogus")
    assert res_both_err["ok"] is False
    assert res_both_err["outcome"] == "error"
    assert res_both_err["data"]["summary"]["identical"] is False
    assert res_both_err["data"]["summary"]["left_ok"] is False
    assert res_both_err["data"]["summary"]["right_ok"] is False
    assert res_both_err["error"]["code"] == "ERR_DIFF_FAILED"
    assert "left" in res_both_err["error"]["details"]
    assert "right" in res_both_err["error"]["details"]
    assert "left_result" not in res_both_err["data"]
    assert "right_result" not in res_both_err["data"]

    # 2. Only one side returns ok=False -> top-level ok=False, identical=False
    ok_reply = {"ok": True, "outcome": "allowed", "data": {"uid": 10001}, "error": None}
    left_ok = _OpSession("default", {"env.info": ok_reply})
    right_bad = _OpSession("universal", {"env.info": err_reply})
    res_one_err = run_diff(left_ok, right_bad, "com.target.app", mode="op", op="env")
    assert res_one_err["ok"] is False
    assert res_one_err["outcome"] == "error"
    assert res_one_err["data"]["summary"]["identical"] is False
    assert left_ok.calls == [("env.info", {})]
    assert right_bad.calls == [("env.info", {})]

    # 3. Public op aliases map cleanly and include_raw=True restores raw payloads
    assert normalize_agent_op("env") == ("env.info", {})
    assert normalize_agent_op("vis_packages", {"filter_str": "cat"}) == ("vis.packages", {"filter": "cat"})
    assert normalize_agent_op("vis_package", {"target_pkg": "com.x"}) == ("vis.package", {"package": "com.x"})
    assert normalize_agent_op("vis_resolve", {"target_pkg": "com.x"}) == ("vis.resolve", {"package": "com.x"})
    assert normalize_agent_op("fs", {"paths": ["/etc/hosts"]}) == ("fs.check", {"paths": ["/etc/hosts"]})
    assert normalize_agent_op("binder_list", {"filter_str": "act"}) == ("binder.list", {"filter": "act"})
    assert normalize_agent_op("env.info") == ("env.info", {})

    left_ok2 = _OpSession("default", {"env.info": ok_reply})
    right_ok2 = _OpSession("universal", {"env.info": ok_reply})
    res_raw = run_diff(left_ok2, right_ok2, "com.target.app", mode="op", op="env", include_raw=True)
    assert res_raw["ok"] is True
    assert res_raw["data"]["op"] == "env.info"
    assert res_raw["data"]["summary"]["identical"] is True
    assert res_raw["data"]["left_result"] == ok_reply
    assert res_raw["data"]["right_result"] == ok_reply


def test_p0_4_sdk_batch_aliases_failed_count_and_all_failed_envelope() -> None:
    session = object.__new__(CatDroidSession)
    session.serial = "SER_BATCH"
    calls: list[tuple[str, dict[str, Any]]] = []

    def _fake_call(op: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        calls.append((op, dict(params or {})))
        if op == "fail.me":
            return {"ok": False, "outcome": "error", "data": None, "error": {"code": "ERR_FAIL", "message": "nope"}}
        return {"ok": True, "outcome": "allowed", "data": {"op": op, "params": params}, "error": None}

    session._call = _fake_call  # type: ignore[method-assign]

    # Mixed success & failure: public aliases mapped, failed_count reported, top-level ok=True
    mixed = session.batch(
        [
            {"op": "env"},
            {"op": "vis_packages", "params": {"filter_str": "settings"}},
            {"op": "fail.me"},
        ]
    )
    assert mixed["ok"] is True
    assert mixed["data"]["count"] == 3
    assert mixed["data"]["succeeded_count"] == 2
    assert mixed["data"]["failed_count"] == 1
    assert calls == [
        ("env.info", {}),
        ("vis.packages", {"filter": "settings"}),
        ("fail.me", {}),
    ]

    # All items fail -> top-level ok=False, outcome="error", failed_count=2
    all_bad = session.batch([{"op": "fail.me"}, {"op": "fail.me"}])
    assert all_bad["ok"] is False
    assert all_bad["outcome"] == "error"
    assert all_bad["data"]["failed_count"] == 2
    assert all_bad["error"]["code"] == "ERR_BATCH_FAILED"


# ---------------------------------------------------------------------------
# P1: Sweep fair round-robin budget, report default target, CLI options, clean errors
# ---------------------------------------------------------------------------


def test_p1_sweep_round_robin_fair_budget_and_truncated_by_kind() -> None:
    target = "com.android.settings"
    surface_data = {
        "package_name": target,
        "exists_on_device": True,
        "sandbox_comparison": {
            "visible_from_sandbox": True,
            "exported_components_sandbox": {
                "activities": [{"name": f"{target}/.Act{i}"} for i in range(50)],
                "services": [{"name": f"{target}/.Svc{i}"} for i in range(3)],
                "receivers": [{"name": f"{target}/.Rcv{i}"} for i in range(3)],
                "providers": [
                    {"name": f"{target}/.Prov{i}", "authority": f"com.android.settings.p{i}"}
                    for i in range(3)
                ],
            },
        },
        "manifest_components": {},
    }

    class _FakeSweepSess:
        serial = "SER_SWEEP"
        pkg = "dev.catdroid.agent"

        def surface(self, *a: Any, **k: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": surface_data}

        def vis_resolve(self, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"count": 1}}

        def provider_query(self, uri: str, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"rows": []}}

    res = sweep_surface(_FakeSweepSess(), target, limit=8)
    assert res["ok"] is True
    assert res["data"]["total_probed"] == 8
    kinds_order = [r["kind"] for r in res["data"]["results"]]
    # Round-robin prioritizing providers -> services -> receivers -> activities!
    assert kinds_order == [
        "providers",
        "services",
        "receivers",
        "activities",
        "providers",
        "services",
        "receivers",
        "activities",
    ]
    assert res["data"]["summary"]["truncated_by_kind"] == {
        "providers": 1,
        "services": 1,
        "receivers": 1,
        "activities": 48,
    }


def test_p1_cli_report_defaults_target_to_session_pkg_and_runs_surface_and_sweep(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[tuple[str, Any]] = []

    class _ReportSess:
        serial = "SER_REP"
        alias = "default"
        pkg = "dev.catdroid.agent"
        user_id = None

        def __init__(self, **kw: Any) -> None:
            self.init_kwargs = kw

        def env(self, **kw: Any) -> dict[str, Any]:
            calls.append(("env", kw))
            return {"ok": True, "outcome": "allowed", "data": {"package_name": self.pkg}}

        def surface(self, target_pkg: str, **kw: Any) -> dict[str, Any]:
            calls.append(("surface", target_pkg))
            return {"ok": True, "outcome": "allowed", "data": {"package_name": target_pkg, "exists_on_device": True}}

        def sink_events(self, **kw: Any) -> dict[str, Any]:
            calls.append(("sink_events", kw))
            return {"ok": True, "outcome": "allowed", "data": {"events": []}}

        def sweep(self, target_pkg: str, **kw: Any) -> dict[str, Any]:
            calls.append(("sweep", target_pkg))
            return {"ok": True, "outcome": "allowed", "data": {"target_pkg": target_pkg, "total_probed": 0, "summary": {}, "results": []}}

        def export_report(self, payload: dict[str, Any], out_dir: Path, *, title: str | None = None) -> dict[str, Any]:
            from catdroid.campaign import export_evidence_report

            return export_evidence_report(payload, out_dir, title=title)

    monkeypatch.setattr(cli_main, "CatDroidSession", _ReportSess)
    out_dir = tmp_path / "r1-report"
    res = CliRunner().invoke(
        cli_main.app,
        ["report", "--alias", "default", "--out", str(out_dir), "--include-sweep", "--limit", "5", "--json"],
    )
    assert res.exit_code == 0, res.output
    evidence = json.loads((out_dir / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["target"] == "dev.catdroid.agent"
    assert ("surface", "dev.catdroid.agent") in calls
    assert ("sweep", "dev.catdroid.agent") in calls


def _collect_leaf_flags() -> dict[tuple[str, ...], set[str]]:
    root = typer.main.get_command(cli_main.app)
    out: dict[tuple[str, ...], set[str]] = {}

    def _walk(cmd: Any, path: tuple[str, ...]) -> None:
        commands = getattr(cmd, "commands", None)
        if isinstance(commands, dict) and commands:
            for name, sub in commands.items():
                _walk(sub, (*path, name))
            return
        flags: set[str] = set()
        for param in getattr(cmd, "params", ()) or ():
            flags.update(getattr(param, "opts", ()) or ())
            flags.update(getattr(param, "secondary_opts", ()) or ())
        out[path] = flags

    _walk(root, ())
    return out


def test_p1_cli_session_options_consistent_across_all_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    leaves = _collect_leaf_flags()
    base_required = {"--serial", "--pkg", "--alias", "--user", "--timeout", "--json"}
    observe_required = base_required | {"--observe", "--observe-pkg", "--observe-delay-ms", "--observe-filter"}

    non_session_cmds = {
        ("doctor",),
        ("devices",),
        ("reconcile",),
        ("spawn",),
        ("install",),
        ("uninstall",),
        ("despawn",),
        ("unlock",),
        ("mcp",),
        ("diff",),
        ("perm", "presets"),
        ("ui", "confirm"),
        ("ui", "dump"),
        ("ui", "tap"),
        ("ui", "wait"),
        ("ui", "swipe"),
        ("ui", "key"),
        ("ui", "text"),
        ("ui", "screenshot"),
        ("demo", "schema"),
        ("demo", "init"),
        ("demo", "validate"),
        ("demo", "run"),
    }
    observable_cmds = {
        ("env",),
        ("fs",),
        ("vis", "packages"),
        ("vis", "package"),
        ("vis", "resolve"),
        ("vis", "deeplinks"),
        ("spike", "hidden-api"),
        ("activity", "start"),
        ("broadcast", "send"),
        ("broadcast", "listen"),
        ("provider", "query"),
        ("provider", "audit"),
        ("provider", "insert"),
        ("provider", "update"),
        ("provider", "delete"),
        ("provider", "call"),
        ("provider", "read"),
        ("provider", "write"),
        ("service", "start"),
        ("service", "stop"),
        ("service", "bind"),
        ("service", "msg"),
        ("sink", "pending-intents"),
        ("sink", "fire-pi"),
        ("perm", "request"),
        ("binder", "invoke"),
        ("binder", "transact"),
        ("socket", "probe"),
        ("dex", "run"),
        ("sweep",),
        ("report",),
    }

    session_cmds = set(leaves) - non_session_cmds
    assert len(session_cmds) >= 45
    for cmd_path in sorted(session_cmds):
        missing = base_required - leaves[cmd_path]
        assert not missing, f"Session command {' '.join(cmd_path)} missing {sorted(missing)}"
    for cmd_path in sorted(observable_cmds):
        missing = observe_required - leaves[cmd_path]
        assert not missing, f"Observable command {' '.join(cmd_path)} missing {sorted(missing)}"

    # diff and surface drop dead --observe flags; diff exposes --include-raw
    assert "--observe" not in leaves[("diff",)]
    assert "--include-raw" in leaves[("diff",)]
    assert "--observe" not in leaves[("surface",)]
    assert "--observe-pkg" not in leaves[("surface",)]

    # End-to-end CliRunner verification of trailing --user & --observe-filter
    captured_inits: list[dict[str, Any]] = []

    class _RecordingSession:
        def __init__(self, **kw: Any) -> None:
            captured_inits.append(kw)

        def fs_check(self, paths: list[str], **kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"paths": paths}}

        def perm_lease_acquire(self, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"leased": kw["perms"]}}

    monkeypatch.setattr(cli_main, "CatDroidSession", _RecordingSession)
    runner = CliRunner()

    r_fs = runner.invoke(
        cli_main.app,
        ["fs", "/etc/hosts", "--observe", "--observe-filter", "hosts", "--observe-delay-ms", "150", "--user", "10", "--timeout", "15", "--json"],
    )
    assert r_fs.exit_code == 0, r_fs.output
    assert captured_inits[-1]["user_id"] == 10
    assert captured_inits[-1]["observe_filters"] == ["hosts"]
    assert captured_inits[-1]["observe_delay_ms"] == 150
    assert captured_inits[-1]["timeout_s"] == 15.0

    r_lease = runner.invoke(
        cli_main.app,
        ["perm", "lease", "acquire", "CAMERA", "--alias", "universal", "--user", "10", "--json"],
    )
    assert r_lease.exit_code == 0, r_lease.output
    assert captured_inits[-1]["user_id"] == 10
    assert captured_inits[-1]["alias"] == "universal"

    # diff rejects dead --observe
    r_diff_bad = runner.invoke(cli_main.app, ["diff", "com.target.app", "--observe"])
    assert r_diff_bad.exit_code == 2


def test_p1_wakeup_provider_missing_raises_probe_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = AdbTransport(serial="SER_WAKE", adb_path="/bin/true")
    attempts = 0

    def _fake_run(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        nonlocal attempts
        attempts += 1
        return subprocess.CompletedProcess(
            args,
            0,
            "Error while accessing provider:dev.catdroid.missing.catdroid.bootstrap\n"
            "java.lang.IllegalArgumentException: Could not find provider: dev.catdroid.missing.catdroid.bootstrap\n"
            "\tat android.os.Parcel.createExceptionOrNull(Parcel.java:3011)\n",
            "",
        )

    monkeypatch.setattr(transport, "run", _fake_run)
    with pytest.raises(AdbError) as exc_info:
        transport.wakeup_provider("dev.catdroid.missing")
    assert exc_info.value.code == "ERR_PROBE_NOT_INSTALLED"
    assert attempts == 1  # No wasted sleep/retry on missing provider
    assert "Parcel.createExceptionOrNull" not in exc_info.value.message
    assert "catdroid spawn" in exc_info.value.message

    # Also handles "Unknown provider"
    monkeypatch.setattr(
        transport,
        "run",
        lambda args, *, timeout=20.0: subprocess.CompletedProcess(
            args, 1, "", "android.os.RemoteException: Unknown provider: dev.catdroid.missing.catdroid.bootstrap"
        ),
    )
    with pytest.raises(AdbError) as exc_info2:
        transport.wakeup_provider("dev.catdroid.missing")
    assert exc_info2.value.code == "ERR_PROBE_NOT_INSTALLED"


def test_p1_format_tool_error_cleans_pydantic_validation_error() -> None:
    with pytest.raises(ValidationError) as exc_info:
        ManifestSpec(process_name="invalid process name!")

    for fmt in (core_format_tool_error, proto_format_tool_error):
        payload = fmt(exc_info.value)
        assert payload["ok"] is False
        assert payload["outcome"] == "error"
        assert payload["error"]["code"] == "ERR_INVALID_ARGS"
        assert payload["error"]["type"] == "ValidationError"
        msg = payload["error"]["message"]
        assert "\n" not in msg
        assert "errors.pydantic.dev" not in msg
        assert "Value error," not in msg
        assert "process_name" in msg


def test_p1_perm_reset_skips_implicit_fixed_runtime_permissions_and_reports_clean(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CATDROID_PERM_LEASE_FILE", str(tmp_path / "leases.json"))

    revoked_calls: list[str] = []
    granted: set[str] = {
        "android.permission.INTERNET",
        "android.permission.CAMERA",
        "android.permission.ACCESS_LOCAL_NETWORK",
        "android.permission.FAKE_SYS_FIXED",
        "android.permission.FAKE_POLICY_FIXED",
        "android.permission.FAKE_DEFAULT_GRANT",
    }
    declared = sorted(granted)
    dangerous_catalog = [
        "android.permission.CAMERA",
        "android.permission.ACCESS_LOCAL_NETWORK",
        "android.permission.FAKE_SYS_FIXED",
        "android.permission.FAKE_POLICY_FIXED",
        "android.permission.FAKE_DEFAULT_GRANT",
    ]
    runtime_flags = {
        "android.permission.CAMERA": {"granted": True, "flags": ["USER_SET"]},
        "android.permission.ACCESS_LOCAL_NETWORK": {
            "granted": True,
            "flags": ["REVOKE_WHEN_REQUESTED", "USER_SENSITIVE_WHEN_GRANTED", "USER_SENSITIVE_WHEN_DENIED"],
        },
        "android.permission.FAKE_SYS_FIXED": {"granted": True, "flags": ["SYSTEM_FIXED"]},
        "android.permission.FAKE_POLICY_FIXED": {"granted": True, "flags": ["POLICY_FIXED"]},
        "android.permission.FAKE_DEFAULT_GRANT": {"granted": True, "flags": ["GRANTED_BY_DEFAULT"]},
    }

    class _FakeAdb:
        serial = "SER_API37_RESET"
        user_id = None

        def is_package_installed(self, pkg: str) -> bool:
            return True

        def list_dangerous_permissions(self) -> list[str]:
            return list(dangerous_catalog)

        def get_runtime_permissions(self, pkg: str) -> dict[str, dict[str, Any]]:
            return dict(runtime_flags)

        def pm_revoke(self, pkg: str, perm: str) -> dict[str, Any]:
            revoked_calls.append(perm)
            granted.discard(perm)
            return {"ok": True, "permission": perm, "status": "revoked"}

        def appops_get(self, pkg: str) -> dict[str, str]:
            return {}

        def sdk_int(self) -> int:
            return 37

    class _FakeAgent:
        def request(self, op: str, params: dict[str, Any], timeout_s: float = 10.0) -> dict[str, Any]:
            assert op == "env.info"
            return {
                "ok": True,
                "outcome": "allowed",
                "epoch": "ep1",
                "pid": 2001,
                "data": {
                    "requested_permissions": declared,
                    "granted_permissions": sorted(granted),
                    "sdk_int": 37,
                },
            }

    sess = object.__new__(CatDroidSession)
    sess.adb = _FakeAdb()  # type: ignore[assignment]
    sess.agent = _FakeAgent()  # type: ignore[assignment]
    sess.serial = "SER_API37_RESET"
    sess.alias = "permbox"
    sess.pkg = "dev.catdroid.agent.permbox"
    sess.user_id = None
    sess.timeout_s = 5.0
    sess._pkg_explicit = True

    res = sess.perm_reset()
    assert res["ok"] is True
    assert res["outcome"] == "allowed"
    assert res["data"]["environment_clean"] is True
    assert revoked_calls == ["android.permission.CAMERA"]
    assert res["data"]["revoked"] == ["android.permission.CAMERA"]
    assert res["data"]["residual_dangerous"] == []
    assert res["data"]["residual_appops"] == []
    assert res["data"]["kept_normal_permissions"] == ["android.permission.INTERNET"]
    assert res["data"]["kept_implicit_permissions"] == [
        "android.permission.ACCESS_LOCAL_NETWORK",
        "android.permission.FAKE_DEFAULT_GRANT",
        "android.permission.FAKE_POLICY_FIXED",
        "android.permission.FAKE_SYS_FIXED",
    ]

    # Graceful fallback when adb stub does not expose get_runtime_permissions
    class _MinimalAdb:
        serial = "SER_MINIMAL"
        user_id = None

        def is_package_installed(self, pkg: str) -> bool:
            return True

        def list_dangerous_permissions(self) -> list[str]:
            return ["android.permission.CAMERA"]

        def pm_revoke(self, pkg: str, perm: str) -> dict[str, Any]:
            return {"ok": True, "permission": perm, "status": "revoked"}

        def appops_get(self, pkg: str) -> dict[str, str]:
            return {}

    sess2 = object.__new__(CatDroidSession)
    sess2.adb = _MinimalAdb()  # type: ignore[assignment]
    sess2.agent = type(
        "_A",
        (),
        {
            "request": lambda self, op, params, timeout_s=10.0: {
                "ok": True,
                "outcome": "allowed",
                "epoch": "ep2",
                "pid": 2002,
                "data": {"requested_permissions": ["android.permission.INTERNET"], "granted_permissions": ["android.permission.INTERNET"]},
            }
        },
    )()  # type: ignore[assignment]
    sess2.serial = "SER_MINIMAL"
    sess2.alias = "default"
    sess2.pkg = "dev.catdroid.agent"
    sess2.user_id = None
    sess2.timeout_s = 5.0
    sess2._pkg_explicit = True
    res2 = sess2.perm_reset()
    assert res2["ok"] is True
    assert res2["data"]["environment_clean"] is True
    assert res2["data"]["kept_implicit_permissions"] == []
