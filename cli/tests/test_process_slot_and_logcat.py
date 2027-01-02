"""Tests for custom android:process, mutable-slot in-place adb install -r, and logcat UTF-8 safety."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid import state
from catdroid.adb import install_guard
from catdroid.adb.installer import ApkInstaller
from catdroid.adb.inventory import DeviceInventory
from catdroid.adb.lockscreen import LockscreenController
from catdroid.adb.observer import ObservationSession
from catdroid.adb.surface import merge_manifest_surface
from catdroid.adb.transport import AdbTransport
from catdroid.cli.main import app as cli_app
from catdroid.core.errors import AdbError
from catdroid.mcp.server import mcp_server
from catdroid.mcp.tools_core import catdroid_spawn
from catdroid.sdk import CatDroidSession, perm_lease
from catdroid.spawn import (
    ManifestSpec,
    build_probe_apk,
    evaluate_probe_reuse,
    is_mutable_slot_package,
    is_protected_probe,
    parse_manifest_axml,
    select_mutable_slot,
)
from catdroid.spawn.axml import compile_manifest


# ---------------------------------------------------------------------------
# 1. ManifestSpec & AXML round-trip for android:process
# ---------------------------------------------------------------------------


def test_manifest_spec_process_name_validation() -> None:
    spec_default = ManifestSpec()
    assert spec_default.process_name is None
    assert spec_default.effective_process_name == "dev.catdroid.agent"

    spec_global = ManifestSpec(process_name="com.example.service")
    assert spec_global.process_name == "com.example.service"
    assert spec_global.effective_process_name == "com.example.service"

    spec_global_suffix = ManifestSpec(process_name="com.example.service:bg0")
    assert spec_global_suffix.effective_process_name == "com.example.service:bg0"

    spec_private = ManifestSpec(package_name="dev.catdroid.agent.slot", process_name=":worker")
    assert spec_private.process_name == ":worker"
    assert spec_private.effective_process_name == "dev.catdroid.agent.slot:worker"

    # Real Android process names may include segments like "default" or "interface"
    spec_kw = ManifestSpec(process_name="com.example.default")
    assert spec_kw.process_name == "com.example.default"

    for bad in ("", "   ", "singleword", ":", "::worker", "com.foo:a:b", "com.foo bar", "com.foo\nbar", "com.1bad"):
        with pytest.raises(ValueError):
            ManifestSpec(process_name=bad)


def test_axml_compile_and_parse_process_name_roundtrip() -> None:
    spec = ManifestSpec(
        package_name="dev.catdroid.agent.slot",
        process_name="com.example.targetproc",
        permissions=["INTERNET"],
    )
    axml = compile_manifest(spec)
    parsed = parse_manifest_axml(axml)
    assert parsed["package_name"] == "dev.catdroid.agent.slot"
    assert parsed["process_name"] == "com.example.targetproc"

    apk_bytes, meta = build_probe_apk(spec)
    assert len(apk_bytes) > 0
    assert meta["process_name"] == "com.example.targetproc"
    assert meta["effective_process_name"] == "com.example.targetproc"
    assert meta["manifest_spec"]["process_name"] == "com.example.targetproc"

    surface: dict[str, Any] = {"package_name": "dev.catdroid.agent.slot"}
    merged = merge_manifest_surface(surface, axml)
    assert merged["manifest_summary"]["process_name"] == "com.example.targetproc"

    # Default spec emits no android:process
    parsed_default = parse_manifest_axml(compile_manifest(ManifestSpec()))
    assert parsed_default["process_name"] is None


def test_reuse_first_enforces_process_name_isolation() -> None:
    cand_default = {
        "alias": "default",
        "package_name": "dev.catdroid.agent",
        "target_sdk": 29,
        "min_sdk": 29,
        "permissions": [],
        "manifest_spec": ManifestSpec(package_name="dev.catdroid.agent").model_dump(),
    }
    cand_custom = {
        "alias": "slot",
        "package_name": "dev.catdroid.agent.slot",
        "target_sdk": 29,
        "min_sdk": 29,
        "permissions": [],
        "process_name": "com.example.targetproc",
        "manifest_spec": ManifestSpec(
            package_name="dev.catdroid.agent.slot",
            process_name="com.example.targetproc",
        ).model_dump(),
    }
    cand_private = {
        "alias": "priv",
        "package_name": "dev.catdroid.agent.priv",
        "target_sdk": 29,
        "min_sdk": 29,
        "permissions": [],
        "process_name": ":worker",
        "manifest_spec": ManifestSpec(
            package_name="dev.catdroid.agent.priv",
            process_name=":worker",
        ).model_dump(),
    }
    cands = [cand_default, cand_custom, cand_private]

    # Default request must ONLY match cand_default, never custom process probes
    m_def = evaluate_probe_reuse(ManifestSpec(), cands)
    assert [c["package_name"] for c, _ in m_def] == ["dev.catdroid.agent"]

    # Custom global process request matches only cand_custom
    m_custom = evaluate_probe_reuse(ManifestSpec(process_name="com.example.targetproc"), cands)
    assert [c["package_name"] for c, _ in m_custom] == ["dev.catdroid.agent.slot"]

    # Different custom global process matches nothing
    assert evaluate_probe_reuse(ManifestSpec(process_name="com.example.other"), cands) == []

    # Private process suffix matches only cand_private
    m_priv = evaluate_probe_reuse(ManifestSpec(process_name=":worker"), cands)
    assert [c["package_name"] for c, _ in m_priv] == ["dev.catdroid.agent.priv"]


# ---------------------------------------------------------------------------
# 2. Mutable slot selection, protection, in-place replace, and cooldown
# ---------------------------------------------------------------------------


def test_mutable_slot_selection_and_baseline_protection() -> None:
    assert is_mutable_slot_package("dev.catdroid.agent.slot")
    assert is_mutable_slot_package("dev.catdroid.agent.slot_1")
    assert is_mutable_slot_package("dev.catdroid.agent.slot2")
    assert not is_mutable_slot_package("dev.catdroid.agent")
    assert not is_mutable_slot_package("dev.catdroid.agent.universal")
    assert not is_mutable_slot_package("dev.catdroid.agent.normal_all")

    cands = [
        {"alias": "default", "package_name": "dev.catdroid.agent", "installed": True},
        {"alias": "universal", "package_name": "dev.catdroid.agent.universal", "installed": True},
        {"alias": "normal-all", "package_name": "dev.catdroid.agent.normal_all", "installed": True},
        {"alias": "permbox", "package_name": "dev.catdroid.agent.permbox", "installed": True},
        {"alias": "slot", "package_name": "dev.catdroid.agent.slot", "installed": True},
        {
            "alias": "slot2",
            "package_name": "dev.catdroid.agent.slot2",
            "installed": True,
            "mutable_slot": True,
        },
        {"alias": "disposable", "package_name": "dev.catdroid.agent.disposable", "installed": True},
    ]

    for protected_idx in range(4):
        assert is_protected_probe(cands[protected_idx], all_candidates=cands) is True
    assert is_protected_probe(cands[4], all_candidates=cands) is False

    # Auto mode picks dev.catdroid.agent.slot when no leases are active
    picked = select_mutable_slot(cands, requested_alias="proc_test", slot="auto")
    assert picked is not None
    assert picked["package_name"] == "dev.catdroid.agent.slot"

    # Auto mode avoids slots with active permission leases when another slot is free
    picked_free = select_mutable_slot(
        cands,
        requested_alias="proc_test",
        slot="auto",
        active_lease_pkgs={"dev.catdroid.agent.slot"},
    )
    assert picked_free is not None
    assert picked_free["package_name"] == "dev.catdroid.agent.slot2"

    # Auto mode never hijacks baseline probe spawns
    for base_alias in ("universal", "normal-all", "normal_all", "permbox"):
        assert select_mutable_slot(cands, requested_alias=base_alias, slot="auto") is None

    # Disabled mode returns None
    assert select_mutable_slot(cands, requested_alias="proc_test", slot="never") is None
    assert select_mutable_slot(cands, requested_alias="proc_test", slot=False) is None

    # Explicit target can target an existing non-protected probe
    picked_explicit = select_mutable_slot(cands, requested_alias="proc_test", slot="disposable")
    assert picked_explicit is not None
    assert picked_explicit["package_name"] == "dev.catdroid.agent.disposable"

    # Explicit target refuses protected baseline probes
    for bad_slot in ("default", "universal", "normal-all", "permbox", "dev.catdroid.agent.universal"):
        with pytest.raises(ValueError, match="protected baseline probe"):
            select_mutable_slot(cands, requested_alias="proc_test", slot=bad_slot)

    # Explicit target raises when not installed
    with pytest.raises(ValueError, match="not installed"):
        select_mutable_slot(cands, requested_alias="proc_test", slot="nonexistent_slot")


def test_session_spawn_in_place_mutable_slot_replaces_and_syncs_state(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("CATDROID_PERM_LEASE_FILE", str(tmp_path / "leases.json"))
    install_guard.clear_all_cooldowns()
    perm_lease.clear_all_leases()

    serial = "TESTSLOT1"
    # Seed state with protected baseline probes + one mutable slot
    state.record_spawn(
        serial,
        "universal",
        {
            "package_name": "dev.catdroid.agent.universal",
            "target_sdk": 29,
            "min_sdk": 29,
            "permissions": ["android.permission.INTERNET"],
            "manifest_spec": ManifestSpec(
                package_name="dev.catdroid.agent.universal",
                permissions=["INTERNET"],
            ).model_dump(),
        },
    )
    state.record_spawn(
        serial,
        "slot",
        {
            "package_name": "dev.catdroid.agent.slot",
            "target_sdk": 29,
            "min_sdk": 29,
            "version_code": 2,
            "permissions": [],
            "mutable_slot": True,
            "manifest_spec": ManifestSpec(
                package_name="dev.catdroid.agent.slot",
                version_code=2,
            ).model_dump(),
        },
    )
    # Seed an active lease on dev.catdroid.agent.slot to verify slot replace clears stale leases
    store = perm_lease.load_store()
    store["leases"]["lease_stale_slot"] = {
        "lease_id": "lease_stale_slot",
        "serial": serial,
        "user_id": None,
        "package_name": "dev.catdroid.agent.slot",
        "status": "active",
        "created_at": perm_lease.current_timestamp() - 5.0,
        "expires_at": perm_lease.current_timestamp() + 120.0,
        "requested_permissions": ["android.permission.CAMERA"],
        "acquired_permissions": ["android.permission.CAMERA"],
        "acquired_appops": [],
        "preexisting_permissions": [],
        "preexisting_appops": [],
    }
    perm_lease.save_store_atomic(store)

    installed_calls: list[dict[str, Any]] = []
    live_process_by_pkg: dict[str, str] = {
        "dev.catdroid.agent.universal": "dev.catdroid.agent.universal",
        "dev.catdroid.agent.slot": "dev.catdroid.agent.slot",
    }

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
            installed_calls.append({"size": len(apk_bytes), **kwargs})
            pkg = kwargs["package_name"]
            # Decode installed AXML to record actual process_name
            import zipfile, io

            with zipfile.ZipFile(io.BytesIO(apk_bytes)) as zf:
                parsed = parse_manifest_axml(zf.read("AndroidManifest.xml"))
            live_process_by_pkg[pkg] = parsed["process_name"] or pkg
            return {"installed": True, "package_name": pkg, "adb_output": "Success"}

        def inspect_installed_probe(self, pkg: str) -> dict[str, Any]:
            return {"package_name": pkg, "last_update_time": "2027-01-02 00:00:01"}

        def remove_forward_for_socket(self, socket_name: str) -> int:
            return 0

    class _FakeAgent:
        def __init__(self, adb: Any, pkg: str) -> None:
            self.pkg = pkg

        def request(self, op: str, params: dict[str, Any], timeout_s: float = 10.0) -> dict[str, Any]:
            assert op == "ping"
            return {
                "ok": True,
                "outcome": "allowed",
                "data": {
                    "package": self.pkg,
                    "process_name": live_process_by_pkg.get(self.pkg, self.pkg),
                    "pid": 4321,
                    "uid": 10200,
                    "epoch": "abcd1234",
                },
            }

        def close(self) -> None:
            pass

    monkeypatch.setattr("catdroid.sdk.session.AdbClient", lambda **kwargs: _FakeAdb())
    monkeypatch.setattr("catdroid.sdk.session.AgentClient", _FakeAgent)

    session = CatDroidSession(serial=serial)
    req_spec = ManifestSpec(
        package_name="dev.catdroid.agent.pm_proc",
        target_sdk=33,
        permissions=["INTERNET"],
        process_name="com.example.targetproc",
    )
    res = session.spawn(req_spec, alias="pm_proc", package_pinned=False)

    assert res["ok"] is True
    assert res["reused"] is False
    assert res["replaced_slot"] is True
    assert res["package_name"] == "dev.catdroid.agent.slot"
    assert res["slot_package"] == "dev.catdroid.agent.slot"
    assert res["requested_package"] == "dev.catdroid.agent.pm_proc"
    assert res["data"]["process_name"] == "com.example.targetproc"
    assert res["probe_ping"]["process_name"] == "com.example.targetproc"

    # Must install in place with reinstall_on_conflict=False and preserve version_code >= 2
    assert len(installed_calls) == 1
    assert installed_calls[0]["package_name"] == "dev.catdroid.agent.slot"
    assert installed_calls[0]["reinstall_on_conflict"] is False
    assert res["apk"]["version_code"] == 2

    # Stale leases on the replaced slot must be cleared
    reloaded = perm_lease.load_store()
    assert reloaded["leases"]["lease_stale_slot"]["status"] == "released"

    # Baseline universal probe untouched; state synced for pm_proc -> dev.catdroid.agent.slot
    univ_rec = state.get_probe_record(serial, alias="universal")
    assert univ_rec is not None
    assert univ_rec["package_name"] == "dev.catdroid.agent.universal"

    pm_rec = state.get_probe_record(serial, alias="pm_proc")
    assert pm_rec is not None
    assert pm_rec["package_name"] == "dev.catdroid.agent.slot"
    assert pm_rec["target_sdk"] == 33
    assert pm_rec["process_name"] == "com.example.targetproc"
    assert pm_rec["mutable_slot"] is True
    assert pm_rec["last_update_time"] == "2027-01-02 00:00:01"

    # Repeating the identical spawn must hit Reuse-First with 0 extra installs!
    res_reuse = session.spawn(req_spec, alias="pm_proc_2", package_pinned=False)
    assert res_reuse["reused"] is True
    assert res_reuse["replaced_slot"] is False
    assert res_reuse["package_name"] == "dev.catdroid.agent.slot"
    assert len(installed_calls) == 1

    # Morphing to a DIFFERENT process_name reuses the same slot in-place again
    req_spec2 = ManifestSpec(
        package_name="dev.catdroid.agent.other_proc",
        target_sdk=29,
        process_name="com.example.otherproc",
    )
    res2 = session.spawn(req_spec2, alias="other_proc", package_pinned=False)
    assert res2["reused"] is False
    assert res2["replaced_slot"] is True
    assert res2["package_name"] == "dev.catdroid.agent.slot"
    assert res2["probe_ping"]["process_name"] == "com.example.otherproc"
    assert len(installed_calls) == 2
    # Stale non-anchor borrowing aliases pointing to old spec on the replaced slot are pruned,
    # while the persistent `slot` anchor alias stays intact and synced to the latest morph!
    assert state.get_probe_record(serial, alias="pm_proc") is None
    slot_anchor_rec = state.get_probe_record(serial, alias="slot")
    assert slot_anchor_rec is not None
    assert slot_anchor_rec["package_name"] == "dev.catdroid.agent.slot"
    assert slot_anchor_rec["process_name"] == "com.example.otherproc"
    assert slot_anchor_rec["target_sdk"] == 29
    assert slot_anchor_rec["mutable_slot"] is True
    assert slot_anchor_rec["slot_anchor"] is True


def test_mutable_slot_creation_never_reuses_protected_default_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    serial = "TESTSLOT_CREATE"
    state.record_spawn(
        serial,
        "default",
        {
            "package_name": "dev.catdroid.agent",
            "target_sdk": 29,
            "min_sdk": 29,
            "permissions": [],
            "manifest_spec": ManifestSpec(package_name="dev.catdroid.agent").model_dump(),
        },
    )
    installed_pkgs: list[str] = []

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
            installed_pkgs.append(kwargs["package_name"])
            return {"installed": True, "package_name": kwargs["package_name"], "adb_output": "Success"}

        def remove_forward_for_socket(self, socket_name: str) -> int:
            return 0

    class _FakeAgent:
        def __init__(self, adb: Any, pkg: str) -> None:
            self.pkg = pkg

        def request(self, op: str, params: dict[str, Any], timeout_s: float = 10.0) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"package": self.pkg, "process_name": self.pkg}}

        def close(self) -> None:
            pass

    monkeypatch.setattr("catdroid.sdk.session.AdbClient", lambda **kwargs: _FakeAdb())
    monkeypatch.setattr("catdroid.sdk.session.AgentClient", _FakeAgent)

    sess = CatDroidSession(serial=serial)
    res = sess.spawn(
        ManifestSpec(package_name="dev.catdroid.agent.slot"),
        alias="slot",
        mutable_slot=True,
    )
    assert res["ok"] is True
    assert res["reused"] is False
    assert res["package_name"] == "dev.catdroid.agent.slot"
    assert res["data"]["mutable_slot"] is True
    assert installed_pkgs == ["dev.catdroid.agent.slot"]


def test_despawn_clears_active_leases_on_uninstall_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("CATDROID_PERM_LEASE_FILE", str(tmp_path / "leases.json"))
    perm_lease.clear_all_leases()

    serial = "DESPAWN_LEASE_1"
    pkg = "dev.catdroid.agent.slot"
    state.record_spawn(serial, "slot", {"package_name": pkg, "target_sdk": 29})
    state.record_spawn(
        serial, "shared_alias", {"package_name": pkg, "target_sdk": 29}, preserve_existing_aliases=True
    )

    store = perm_lease.load_store()
    store["leases"]["lease_despawn_1"] = {
        "lease_id": "lease_despawn_1",
        "serial": serial,
        "user_id": None,
        "package_name": pkg,
        "status": "active",
        "created_at": perm_lease.current_timestamp() - 5.0,
        "expires_at": perm_lease.current_timestamp() + 120.0,
        "requested_permissions": ["android.permission.CAMERA"],
        "acquired_permissions": ["android.permission.CAMERA"],
        "acquired_appops": [],
        "preexisting_permissions": [],
        "preexisting_appops": [],
    }
    perm_lease.save_store_atomic(store)

    class _FakeAdb:
        def __init__(self) -> None:
            self.serial = serial
            self.user_id = None

        def remove_forward_for_socket(self, socket_name: str) -> int:
            return 0

        def uninstall(self, target_pkg: str) -> dict[str, Any]:
            return {"package_name": target_pkg, "uninstalled": True, "adb_output": "Success"}

    monkeypatch.setattr("catdroid.sdk.session.AdbClient", lambda **kwargs: _FakeAdb())
    sess = CatDroidSession(serial=serial)

    # Removing only a shared alias must NOT uninstall or drop active leases
    r_shared = sess.despawn(alias="shared_alias")
    assert r_shared["data"]["skipped_shared_probe"] is True
    assert perm_lease.load_store()["leases"]["lease_despawn_1"]["status"] == "active"

    # Removing the final alias uninstalls the package and clears orphaned active leases
    r_final = sess.despawn(alias="slot")
    assert r_final["data"]["uninstalled"] is True
    assert perm_lease.load_store()["leases"]["lease_despawn_1"]["status"] == "released"


def test_new_package_cooldown_allows_in_place_replace_existing_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setenv("CATDROID_INSTALL_GUARD_FILE", str(tmp_path / "guard.json"))
    install_guard.clear_all_cooldowns()

    serial = "COOLDOWN_SLOT_1"
    # Arm a new-package cooldown (was_installed=False)
    install_guard.record_auth_failure(
        serial,
        reason="installer_auth",
        package_name="dev.catdroid.agent.blocked_new",
        lockscreen_detected=False,
        was_installed=False,
    )

    transport = AdbTransport(serial=serial, adb_path="/bin/true")
    inventory = DeviceInventory(transport)
    lockscreen = LockscreenController(transport)
    installer = ApkInstaller(transport, inventory, lockscreen)

    installed_set = {"dev.catdroid.agent.slot"}
    monkeypatch.setattr(inventory, "sdk_int", lambda: 37)
    monkeypatch.setattr(inventory, "is_package_installed", lambda pkg: pkg in installed_set)
    monkeypatch.setattr(inventory, "detect_installed_probes", lambda: [])
    monkeypatch.setattr(lockscreen, "resolve_unlock_pin_file", lambda: None, raising=False)

    run_calls: list[list[str]] = []

    def _fake_run_install(args: list[str], **kwargs: Any) -> tuple[int, str, str, list[dict[str, Any]]]:
        run_calls.append(list(args))
        return 0, "Performing Streamed Install\nSuccess\n", "", []

    monkeypatch.setattr(installer, "_run_install_command", _fake_run_install)

    # 1. Brand-new package is still blocked by ERR_INSTALL_AUTH_COOLDOWN
    with pytest.raises(AdbError) as exc_info:
        installer.install_apk(b"fake-apk", package_name="dev.catdroid.agent.another_new")
    assert exc_info.value.code == "ERR_INSTALL_AUTH_COOLDOWN"
    assert run_calls == []

    # 2. Already-installed slot package IS allowed to run in-place `adb install -r`
    res = installer.install_apk(b"fake-apk", package_name="dev.catdroid.agent.slot")
    assert res["installed"] is True
    assert len(run_calls) == 1
    assert "-r" in run_calls[0]

    # 3. Cooldown for brand-new packages stays active (was not prematurely cleared)
    assert install_guard.get_active_cooldown(serial) is not None
    with pytest.raises(AdbError) as exc_info2:
        installer.install_apk(b"fake-apk", package_name="dev.catdroid.agent.still_new")
    assert exc_info2.value.code == "ERR_INSTALL_AUTH_COOLDOWN"

    # 4. If an in-place replace itself triggers auth (was_installed=True), replaces are also cooled down
    install_guard.record_auth_failure(
        serial,
        reason="replace_auth",
        package_name="dev.catdroid.agent.slot",
        lockscreen_detected=False,
        was_installed=True,
    )
    with pytest.raises(AdbError) as exc_info3:
        installer.install_apk(b"fake-apk", package_name="dev.catdroid.agent.slot")
    assert exc_info3.value.code == "ERR_INSTALL_AUTH_COOLDOWN"


# ---------------------------------------------------------------------------
# 3. CLI & MCP wiring + 16-tool invariant
# ---------------------------------------------------------------------------


def test_cli_and_mcp_wire_process_name_and_slot_options(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    class _StubSession:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.adb = type("_Adb", (), {"list_normal_permissions": lambda self: []})()

        def spawn(self, spec: ManifestSpec, **kwargs: Any) -> dict[str, Any]:
            captured.append({"spec": spec, "spawn_kwargs": kwargs})
            return {
                "ok": True,
                "outcome": "allowed",
                "package_name": spec.package_name,
                "data": {"package_name": spec.package_name, "process_name": spec.process_name},
            }

        def close(self) -> None:
            pass

    # MCP test
    monkeypatch.setattr("catdroid.mcp.server.CatDroidSession", _StubSession)
    mcp_res = catdroid_spawn(
        action="spawn",
        alias="pm_test",
        process_name="com.example.targetproc",
        mutable_slot=True,
        reuse_slot="slot",
    )
    assert mcp_res["ok"] is True
    assert captured[-1]["spec"].process_name == "com.example.targetproc"
    assert captured[-1]["spawn_kwargs"]["mutable_slot"] is True
    assert captured[-1]["spawn_kwargs"]["reuse_slot"] == "slot"

    # CLI test
    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _StubSession)
    runner = CliRunner()
    result = runner.invoke(
        cli_app,
        [
            "spawn",
            "--alias",
            "cli_proc",
            "--process",
            "com.example.cliproc",
            "--mutable-slot",
            "--reuse-slot",
            "never",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["ok"] is True
    assert captured[-1]["spec"].process_name == "com.example.cliproc"
    assert captured[-1]["spawn_kwargs"]["mutable_slot"] is True
    assert captured[-1]["spawn_kwargs"]["reuse_slot"] == "never"

    # Verify MCP tool count remains strictly 16
    tools = mcp_server._tool_manager.list_tools()
    assert len(tools) == 16


# ---------------------------------------------------------------------------
# 4. Logcat / ADB UnicodeDecodeError fix (errors="replace")
# ---------------------------------------------------------------------------


def test_adb_transport_and_observer_handle_non_utf8_logcat_bytes(tmp_path: Path) -> None:
    fake_adb = tmp_path / "fake_adb.py"
    fake_adb.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if 'logcat' in args:\n"
        "    sys.stdout.buffer.write(\n"
        "        b'01-01 12:00:00.001  1234  1234 I CatDroidAgent: prefix \\xff\\xfe\\x80 suffix\\n'\n"
        "        b'01-01 12:00:00.002  1234  1234 W ActivityManager: avc: denied \\xc3\\x28 raw\\n'\n"
        "    )\n"
        "    sys.stdout.buffer.flush()\n"
        "elif 'date' in ' '.join(args):\n"
        "    sys.stdout.write('01-01 12:00:00.000\\n')\n"
        "elif 'dumpsys' in ' '.join(args):\n"
        "    sys.stdout.write('  topResumedActivity=ActivityRecord{abc u0 com.example/.Main t1}\\n')\n"
        "else:\n"
        "    sys.stdout.write('')\n",
        encoding="utf-8",
    )
    fake_adb.chmod(0o755)
    # Use a tiny wrapper shell script invoking sys.executable so PATH/python3 differences never fail
    wrapper = tmp_path / "fake_adb.sh"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake_adb}" "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)

    transport = AdbTransport(serial="FAKE_UTF8", adb_path=str(wrapper))
    proc = transport.run(["logcat", "-d", "-v", "threadtime", "-t", "40"])
    assert proc.returncode == 0
    assert "\ufffd" in proc.stdout
    assert "CatDroidAgent" in proc.stdout

    lines = transport.logcat_since("01-01 12:00:00.000", set())
    assert len(lines) == 2
    assert any("\ufffd" in line and "CatDroidAgent" in line for line in lines)

    with ObservationSession(adb=transport) as obs:
        collected = obs.collect()
    assert collected["logcat_total_window_lines"] >= 0
    assert isinstance(collected["avc_denials"], list)
    assert "logcat_matched_lines" in collected
    assert "logcat_truncated" in collected


def test_logcat_since_does_not_drop_early_window_lines_beyond_250(tmp_path: Path) -> None:
    fake_adb = tmp_path / "fake_adb_burst.py"
    fake_adb.write_text(
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if 'logcat' in args:\n"
        "    print('01-01 12:00:00.001  100  100 I TargetTag: EARLY_CRITICAL_HIT')\n"
        "    for i in range(600):\n"
        "        print(f'01-01 12:00:00.{i+2:03d}  200  200 D NoisyTag: filler line {i}')\n",
        encoding="utf-8",
    )
    wrapper = tmp_path / "fake_adb_burst.sh"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake_adb}" "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)

    transport = AdbTransport(serial="FAKE_BURST", adb_path=str(wrapper))
    lines = transport.logcat_since("01-01 12:00:00.000", set())
    assert len(lines) == 601
    assert "EARLY_CRITICAL_HIT" in lines[0]


def test_observer_prioritizes_filters_and_errors_over_noisy_observe_pkg() -> None:
    burst: list[str] = [
        f"01-01 12:00:00.{i:03d}  500  500 D com.example.noisy: periodic gnss heartbeat {i}"
        for i in range(120)
    ]
    burst.append("01-01 12:00:01.001  500  500 I ActivityManager: Start proc com.example.noisy")
    burst.append("01-01 12:00:01.002  500  500 E AndroidRuntime: FATAL EXCEPTION: main")
    burst.append("01-01 12:00:01.003  500  500 W TargetSvc: custom_needle_hit_123")
    burst.append("01-01 12:00:01.004  500  500 E SecurityException: Permission Denial: test")

    class _NoisyAdb:
        def device_logcat_marker(self) -> tuple[str, set[str]]:
            return "01-01 12:00:00.000", set()

        def top_activity(self) -> str:
            return "com.example.noisy/.MainActivity"

        def pidof(self, pkg: str) -> int:
            return 500

        def logcat_since(self, marker_ts: str, prev: set[str]) -> list[str]:
            return list(burst)

    with ObservationSession(
        adb=_NoisyAdb(),  # type: ignore[arg-type]
        observe_pkg="com.example.noisy",
        extra_filters=["custom_needle_hit_123"],
    ) as obs:
        collected = obs.collect(max_lines=10)

    lines = collected["logcat_lines"]
    assert len(lines) == 10
    assert collected["logcat_total_window_lines"] == 124
    assert collected["logcat_matched_lines"] == 124
    assert collected["logcat_truncated"] is True
    assert collected["logcat_filter_hits"] == 1
    # All Tier-1 (filter + crash/security) and Tier-2 (framework) lines MUST survive!
    assert any("custom_needle_hit_123" in l for l in lines)
    assert any("FATAL EXCEPTION" in l for l in lines)
    assert any("Permission Denial" in l for l in lines)
    assert any("ActivityManager" in l for l in lines)
    # Chronological ordering preserved (the remaining Tier-3 lines come before the 12:00:01 events)
    assert "periodic gnss heartbeat 0" in lines[0]
    assert "Permission Denial" in lines[-1]
