"""Regression tests for Wave 2 core P0-P2 fixes across Java agent, state, reuse, AXML, lease, guard, and ADB parsers."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from catdroid import state
from catdroid.adb import AdbClient, install_guard
from catdroid.adb.inventory import (
    _MANIFEST_CACHE,
    _MANIFEST_CACHE_MAX_ENTRIES,
    clear_manifest_cache,
    parse_dumpsys_runtime_permissions,
    parse_pm_list_users_output,
)
from catdroid.adb.surface import parse_dumpsys_package
from catdroid.adb.ui_hierarchy import _extract_xml, parse_bounds, parse_ui_nodes
from catdroid.core.errors import UnknownAliasError
from catdroid.sdk import CatDroidSession, perm_lease
from catdroid.spawn import (
    CustomPermissionSpec,
    ManifestSpec,
    MetaDataSpec,
    evaluate_probe_reuse,
    parse_axml,
)
from catdroid.spawn.apk_builder import load_agent_dex
from catdroid.spawn.axml import (
    RES_STRING_POOL_TYPE,
    RES_XML_START_ELEMENT_TYPE,
    RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE,
)
from catdroid.spawn.axml_parser import ParsedElement

REPO_ROOT = Path(__file__).resolve().parents[2]


# ---------------------------------------------------------------------------
# 1 & 2. Java agent fixes (ServiceHandler reply copy, PendingIntent flags, DEX budget)
# ---------------------------------------------------------------------------


def test_java_agent_fixes_and_dex_budget() -> None:
    svc_src = (REPO_ROOT / "agent/src/dev/catdroid/agent/handlers/ServiceHandler.java").read_text(
        encoding="utf-8"
    )
    assert "Message.obtain(reply)" in svc_src
    assert "reply.recycle()" in svc_src

    tvc_src = (REPO_ROOT / "agent/src/dev/catdroid/agent/util/TypedValueCodec.java").read_text(
        encoding="utf-8"
    )
    assert "Build.VERSION.SDK_INT >= 31" in tvc_src
    assert "PendingIntent.FLAG_IMMUTABLE" in tvc_src

    parcel_src = (REPO_ROOT / "agent/src/dev/catdroid/agent/binder/ParcelCodec.java").read_text(
        encoding="utf-8"
    )
    assert 'spec.has("kind")' in parcel_src
    assert 'spec.optString("self", "activity")' in parcel_src
    assert "PendingIntent.FLAG_IMMUTABLE" in parcel_src

    dex = load_agent_dex()
    assert dex[:4] == b"dex\n"
    assert len(dex) <= 200_000


# ---------------------------------------------------------------------------
# 3. state.py P0 #1: multi-process concurrent record_spawn never loses aliases
# ---------------------------------------------------------------------------


def test_state_multiprocess_concurrent_record_spawn_preserves_all_aliases(tmp_path: Path) -> None:
    st_path = tmp_path / "state.json"
    pkg_dir = Path(state.__file__).resolve().parents[1]
    worker_code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from catdroid import state\n"
        "st = Path(sys.argv[1])\n"
        "wid = int(sys.argv[2])\n"
        "count = int(sys.argv[3])\n"
        "for i in range(count):\n"
        "    alias = f'w{wid}_a{i}'\n"
        "    state.record_spawn(\n"
        "        'SER_MP',\n"
        "        alias,\n"
        "        {'package_name': 'dev.catdroid.agent.universal', 'target_sdk': 29, 'permissions': []},\n"
        "        path=st,\n"
        "        preserve_existing_aliases=True,\n"
        "    )\n"
        "    _ = state.list_probes('SER_MP', path=st)\n"
    )
    env = {**os.environ, "PYTHONPATH": str(pkg_dir)}
    n_workers = 6
    per_worker = 6
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", worker_code, str(st_path), str(w), str(per_worker)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for w in range(n_workers)
    ]
    for p in procs:
        out, err = p.communicate(timeout=30.0)
        assert p.returncode == 0, f"worker failed: {out}\n{err}"

    expected = {f"w{w}_a{i}" for w in range(n_workers) for i in range(per_worker)}
    aliases = set(state.aliases_for_package("SER_MP", "dev.catdroid.agent.universal", path=st_path))
    assert aliases == expected
    # Lockfile used, no leftover temp files, valid JSON on disk
    assert state.state_lock_path(st_path).is_file()
    assert not list(tmp_path.glob(".state_*.tmp"))
    raw = json.loads(st_path.read_text(encoding="utf-8"))
    assert len(raw["devices"]["SER_MP"]) == len(expected)


# ---------------------------------------------------------------------------
# 4. state.py + _lifecycle.py P1 #11: user_id=0 fallback, single-probe auto-select, despawn not_found
# ---------------------------------------------------------------------------


def test_state_user0_fallback_single_probe_autoselect_and_multiuser_isolation(tmp_path: Path) -> None:
    st = tmp_path / "state.json"

    # 0 probes -> default package fallback
    assert state.resolve_package("S", path=st) == "dev.catdroid.agent"
    assert state.resolve_package("S", path=st, user_id=0) == "dev.catdroid.agent"

    # Record a single unscoped probe ("universal")
    state.record_spawn("S", "universal", {"package_name": "dev.catdroid.agent.universal"}, path=st)

    # Single-probe auto-select when alias is None and "default" is absent
    assert state.resolve_package("S", path=st) == "dev.catdroid.agent.universal"
    # user_id=0 cleanly falls back to unscoped entries across lookup helpers
    assert state.resolve_package("S", path=st, user_id=0) == "dev.catdroid.agent.universal"
    assert state.resolve_package("S", alias="universal", path=st, user_id=0) == "dev.catdroid.agent.universal"
    assert state.get_probe_record("S", alias="universal", path=st, user_id=0)["package_name"] == "dev.catdroid.agent.universal"
    assert state.aliases_for_package("S", "dev.catdroid.agent.universal", path=st, user_id=0) == ["universal"]
    assert [p["alias"] for p in state.list_probes("S", path=st, user_id=0)] == ["universal"]

    # Multi-user isolation: user_id >= 10 must NEVER see unscoped entries
    assert state.resolve_package("S", path=st, user_id=10) == "dev.catdroid.agent"
    assert state.get_probe_record("S", alias="universal", path=st, user_id=10) is None
    assert state.list_probes("S", path=st, user_id=10) == []
    with pytest.raises(UnknownAliasError):
        state.resolve_package("S", alias="universal", path=st, user_id=10)

    # Shared alias pointing to the same single unique package still auto-selects it
    state.record_spawn(
        "S",
        "alias2",
        {"package_name": "dev.catdroid.agent.universal"},
        path=st,
        preserve_existing_aliases=True,
    )
    assert state.resolve_package("S", path=st) == "dev.catdroid.agent.universal"

    # Adding a second distinct package without "default" falls back to dev.catdroid.agent
    state.record_spawn("S", "other", {"package_name": "dev.catdroid.agent.other"}, path=st)
    assert state.resolve_package("S", path=st) == "dev.catdroid.agent"

    # Explicit u0: entry takes precedence over unscoped entry for user_id=0
    state.record_spawn("S", "universal", {"package_name": "dev.catdroid.agent.u0_univ"}, path=st, user_id=0)
    assert state.resolve_package("S", alias="universal", path=st, user_id=0) == "dev.catdroid.agent.u0_univ"
    assert state.resolve_package("S", alias="universal", path=st) == "dev.catdroid.agent.universal"

    # remove_probe with user_id=0 removes u0 entry first, then falls back to unscoped when u0 absent
    removed_u0 = state.remove_probe("S", alias="universal", path=st, user_id=0)
    assert removed_u0 is not None and removed_u0["package_name"] == "dev.catdroid.agent.u0_univ"
    removed_fallback = state.remove_probe("S", alias="other", path=st, user_id=0)
    assert removed_fallback is not None and removed_fallback["package_name"] == "dev.catdroid.agent.other"


def test_despawn_returns_not_found_when_package_missing_and_untracked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    st_path = tmp_path / "state.json"
    monkeypatch.setattr("catdroid.sdk.session.state.state_file_path", lambda: st_path)

    class _FakeAdb:
        serial = "SER_DESP"
        user_id = None

        def remove_forward_for_socket(self, _sock: str) -> int:
            return 0

        def uninstall(self, pkg: str) -> dict[str, Any]:
            return {"package_name": pkg, "uninstalled": False}

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = _FakeAdb()  # type: ignore[assignment]
    sess.serial = "SER_DESP"
    sess.alias = "default"
    sess.user_id = None
    sess.pkg = "dev.catdroid.agent"
    sess.timeout_s = 5.0
    sess.agent = None  # type: ignore[assignment]

    res = sess.despawn(pkg="dev.catdroid.agent.ghost")
    assert res["ok"] is True
    assert res["outcome"] == "not_found"
    assert res["error"] is not None
    assert res["error"]["code"] == "ERR_PACKAGE_NOT_FOUND"
    assert res["data"]["uninstalled"] is False


# ---------------------------------------------------------------------------
# 5. spawn/reuse.py P1 #1-3
# ---------------------------------------------------------------------------


def _cand(
    pkg: str = "dev.catdroid.agent",
    *,
    target_sdk: int = 29,
    permissions: list[str] | None = None,
    manifest_spec: dict[str, Any] | None = None,
    synced_from_device: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    perms = list(permissions or [])
    spec = (
        manifest_spec
        if manifest_spec is not None
        else {
            "package_name": pkg,
            "target_sdk": target_sdk,
            "min_sdk": 29,
            "permissions": perms,
        }
    )
    out: dict[str, Any] = {
        "alias": "default",
        "package_name": pkg,
        "installed": True,
        "target_sdk": target_sdk,
        "min_sdk": 29,
        "permissions": perms,
        "manifest_spec": spec,
        "synced_from_device": synced_from_device,
    }
    out.update(extra)
    return out


def test_reuse_sdk30_zero_queries_synced_shared_uid_zero_perm_and_extras() -> None:
    # 1. targetSdk >= 30 zero-<queries> request NEVER reuses a probe that declares <queries>
    sdk35_with_queries = _cand(
        "dev.catdroid.agent.q35",
        target_sdk=35,
        manifest_spec={
            "package_name": "dev.catdroid.agent.q35",
            "target_sdk": 35,
            "min_sdk": 29,
            "permissions": [],
            "queries_packages": ["com.target.app"],
        },
    )
    sdk35_clean = _cand("dev.catdroid.agent.clean35", target_sdk=35)
    sdk35_synced = _cand("dev.catdroid.agent.sync35", target_sdk=35, synced_from_device=True)
    matches_35 = evaluate_probe_reuse(
        ManifestSpec(target_sdk=35),
        [sdk35_with_queries, sdk35_synced, sdk35_clean],
    )
    assert [m[0]["package_name"] for m in matches_35] == ["dev.catdroid.agent.clean35"]

    # 2. synced_from_device=True candidate shared_user_id must not be shadowed by synthetic manifest_spec
    synced_suid = _cand(
        "dev.catdroid.agent.suid",
        target_sdk=29,
        synced_from_device=True,
        shared_user_id="dev.catdroid.shared",
    )
    assert evaluate_probe_reuse(ManifestSpec(target_sdk=29), [synced_suid]) == []
    assert (
        len(evaluate_probe_reuse(ManifestSpec(target_sdk=29, shared_user_id="dev.catdroid.shared"), [synced_suid]))
        == 1
    )

    # 3. Zero-perm request rejects live extra non-OS permissions even if manifest_spec.permissions == []
    drifted_perm_cand = _cand(
        "dev.catdroid.agent.drift",
        target_sdk=29,
        permissions=["android.permission.CAMERA"],
        manifest_spec={
            "package_name": "dev.catdroid.agent.drift",
            "target_sdk": 29,
            "min_sdk": 29,
            "permissions": [],
        },
        synced_from_device=False,
    )
    assert evaluate_probe_reuse(ManifestSpec(target_sdk=29), [drifted_perm_cand]) == []

    # 4. Extra custom_permissions or meta_data rejected when spec requests none
    extra_custom_perm = _cand(
        "dev.catdroid.agent.cp",
        target_sdk=29,
        manifest_spec={
            "package_name": "dev.catdroid.agent.cp",
            "target_sdk": 29,
            "min_sdk": 29,
            "permissions": [],
            "custom_permissions": [{"name": "com.example.EXTRA_PERM", "protection_level": "normal"}],
        },
    )
    extra_defined_perm = _cand(
        "dev.catdroid.agent.dp",
        target_sdk=29,
        defined_permissions=[{"name": "com.example.DEF_PERM", "protection": "normal"}],
    )
    extra_meta = _cand(
        "dev.catdroid.agent.md",
        target_sdk=29,
        manifest_spec={
            "package_name": "dev.catdroid.agent.md",
            "target_sdk": 29,
            "min_sdk": 29,
            "permissions": [],
            "meta_data": [{"name": "k", "value": "v"}],
        },
    )
    assert evaluate_probe_reuse(ManifestSpec(target_sdk=29), [extra_custom_perm, extra_defined_perm, extra_meta]) == []
    # Still matches when explicitly requested
    assert (
        len(
            evaluate_probe_reuse(
                ManifestSpec(
                    target_sdk=29,
                    custom_permissions=[CustomPermissionSpec(name="com.example.EXTRA_PERM")],
                ),
                [extra_custom_perm],
            )
        )
        == 1
    )
    assert (
        len(
            evaluate_probe_reuse(
                ManifestSpec(target_sdk=29, meta_data=[MetaDataSpec(name="k", value="v")]),
                [extra_meta],
            )
        )
        == 1
    )


# ---------------------------------------------------------------------------
# 6. axml_parser.py & manifest_spec.py P1 #4 & P2
# ---------------------------------------------------------------------------


def test_axml_parser_rejects_malformed_inputs_and_dos_and_walks_deep_tree() -> None:
    # 1. attr_size=0 + attr_count=65535 amplification DoS -> immediate ValueError
    start_elem = struct.pack(
        "<HHIiiiiHHHHHH",
        RES_XML_START_ELEMENT_TYPE,
        16,
        36,
        1,
        -1,
        -1,
        0,
        20,
        0,  # attr_size = 0!
        65535,  # attr_count = 65535!
        0,
        0,
        0,
    )
    dos_payload = struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(start_elem)) + start_elem
    with pytest.raises(ValueError, match="attribute size"):
        parse_axml(dos_payload)

    # 2. attr_off + attr_count * attr_size > chunk_end -> ValueError
    oob_elem = struct.pack(
        "<HHIiiiiHHHHHH",
        RES_XML_START_ELEMENT_TYPE,
        16,
        36,
        1,
        -1,
        -1,
        0,
        20,
        20,
        5,  # claims 5 attrs (100 bytes) in a 36-byte chunk
        0,
        0,
        0,
    )
    with pytest.raises(ValueError, match="exceed chunk bounds"):
        parse_axml(struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(oob_elem)) + oob_elem)

    # 3. Malformed string pool with huge string_count -> ValueError (not struct.error/MemoryError)
    bad_pool = struct.pack("<HHIIIIII", RES_STRING_POOL_TYPE, 28, 28, 0x0FFFFFFF, 0, 0, 28, 0)
    with pytest.raises(ValueError):
        parse_axml(struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(bad_pool)) + bad_pool)

    # 4. Truncated start-namespace chunk -> ValueError (not struct.error)
    bad_ns = struct.pack("<HHIii", RES_XML_START_NAMESPACE_TYPE, 16, 16, 1, -1)
    with pytest.raises(ValueError):
        parse_axml(struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(bad_ns)) + bad_ns)

    # 5. Invalid chunk header size > chunk_size -> ValueError
    bad_hdr = struct.pack("<HHI", RES_XML_START_ELEMENT_TYPE, 64, 16) + b"\x00" * 8
    with pytest.raises(ValueError):
        parse_axml(struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(bad_hdr)) + bad_hdr)

    # 6. Iterative ParsedElement.walk() handles 2500-deep tree without RecursionError
    root = ParsedElement(tag="n0", ns=None, line=0)
    cur = root
    for i in range(1, 2500):
        nxt = ParsedElement(tag=f"n{i}", ns=None, line=i)
        cur.children.append(nxt)
        cur = nxt
    walked = root.walk()
    assert len(walked) == 2500
    assert walked[0].tag == "n0" and walked[-1].tag == "n2499"


def test_manifest_spec_validation_package_sdk_and_version_code() -> None:
    # Reject non-ASCII, Java keywords, single-segment, digit-leading
    for bad_pkg in (
        "com.example.探针",
        "com.example.class",
        "com.example.default",
        "com.1bad.app",
        "single",
        "com.example.foo-bar",
    ):
        with pytest.raises(ValidationError):
            ManifestSpec(package_name=bad_pkg)

    # Reject invalid SDK bounds and version_code
    with pytest.raises(ValidationError):
        ManifestSpec(min_sdk=0, target_sdk=29)
    with pytest.raises(ValidationError):
        ManifestSpec(min_sdk=35, target_sdk=29)
    with pytest.raises(ValidationError):
        ManifestSpec(version_code=-1)
    with pytest.raises(ValidationError):
        ManifestSpec(version_code=0x80000000)

    # Valid boundary values accepted
    ok_spec = ManifestSpec(
        package_name="com.example_1.probe_ok",
        min_sdk=1,
        target_sdk=1,
        version_code=0x7FFFFFFF,
    )
    assert ok_spec.version_code == 0x7FFFFFFF


# ---------------------------------------------------------------------------
# 7. sdk/perm_lease.py P1 #6: malformed lease records skipped gracefully
# ---------------------------------------------------------------------------


def test_perm_lease_load_store_skips_malformed_records(tmp_path: Path) -> None:
    lease_path = tmp_path / "perm_leases.json"
    lease_path.write_text(
        json.dumps(
            {
                "version": 1,
                "leases": {
                    "lease_good": {
                        "lease_id": "lease_good",
                        "serial": "S1",
                        "user_id": None,
                        "package_name": "dev.catdroid.agent.universal",
                        "status": "active",
                        "created_at": 1000.0,
                        "expires_at": 1120.0,
                        "ttl_s": 120.0,
                        "acquired_permissions": ["android.permission.CAMERA"],
                        "acquired_appops": [],
                    },
                    "lease_bad_exp": {
                        "lease_id": "lease_bad_exp",
                        "serial": "S1",
                        "user_id": None,
                        "package_name": "dev.catdroid.agent.universal",
                        "status": "active",
                        "created_at": 1000.0,
                        "expires_at": "not-a-float",
                    },
                    "lease_bad_uid": {
                        "lease_id": "lease_bad_uid",
                        "serial": "S1",
                        "user_id": "root",
                        "package_name": "dev.catdroid.agent.universal",
                        "status": "active",
                        "created_at": 1000.0,
                        "expires_at": 1120.0,
                    },
                    "lease_bad_status": {
                        "lease_id": "lease_bad_status",
                        "serial": "S1",
                        "user_id": None,
                        "package_name": "dev.catdroid.agent.universal",
                        "status": "unknown_state",
                        "expires_at": 1120.0,
                    },
                    "lease_bad_list": {
                        "lease_id": "lease_bad_list",
                        "serial": "S1",
                        "user_id": None,
                        "package_name": "dev.catdroid.agent.universal",
                        "status": "active",
                        "expires_at": 1120.0,
                        "acquired_permissions": "android.permission.CAMERA",
                    },
                },
            }
        ),
        encoding="utf-8",
    )

    store = perm_lease.load_store(lease_path)
    assert list(store["leases"].keys()) == ["lease_good"]
    active = perm_lease.active_leases_for_scope(
        store, serial="S1", user_id=None, package_name="dev.catdroid.agent.universal"
    )
    assert len(active) == 1
    assert perm_lease.annotate_lease(active[0], now=1050.0)["remaining_s"] == 70.0
    expired = perm_lease.mark_expired_in_scope(
        store, serial="S1", user_id=None, package_name="dev.catdroid.agent.universal", now=1200.0
    )
    assert len(expired) == 1


# ---------------------------------------------------------------------------
# 8. adb/install_guard.py P1 #12: dual env var + non-finite cooldown guard
# ---------------------------------------------------------------------------


def test_install_guard_auth_file_alias_and_non_finite_cooldown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    auth_file = tmp_path / "auth_alias.json"
    guard_file = tmp_path / "guard_primary.json"

    monkeypatch.delenv("CATDROID_INSTALL_GUARD_FILE", raising=False)
    monkeypatch.setenv("CATDROID_INSTALL_AUTH_FILE", str(auth_file))
    assert install_guard.guard_file_path() == auth_file

    # CATDROID_INSTALL_GUARD_FILE takes precedence over CATDROID_INSTALL_AUTH_FILE
    monkeypatch.setenv("CATDROID_INSTALL_GUARD_FILE", str(guard_file))
    assert install_guard.guard_file_path() == guard_file

    # Non-finite cooldown values fall back to default (never inf/nan)
    for bad in ("inf", "-inf", "nan", "NaN", "Infinity"):
        monkeypatch.setenv("CATDROID_INSTALL_AUTH_COOLDOWN_S", bad)
        assert install_guard.get_install_auth_cooldown_s() == install_guard.DEFAULT_INSTALL_AUTH_COOLDOWN_S


# ---------------------------------------------------------------------------
# 9. adb/surface.py, adb/inventory.py, adb/ui_hierarchy.py P1 #7 & #10
# ---------------------------------------------------------------------------


def test_surface_parser_package_boundary_exists_and_user_prefix() -> None:
    # Unrelated Resolver Table without Package [target] -> exists_on_device must be False
    unrelated = (
        "Activity Resolver Table:\n"
        "  Non-Data Actions:\n"
        "      android.intent.action.MAIN:\n"
        "        1234567 com.other.app/.Main filter abc\n"
        "Packages:\n"
        "  Package [com.other.app] (1111):\n"
        "    versionCode=5 minSdk=29 targetSdk=35\n"
    )
    missing = parse_dumpsys_package(unrelated, "com.target.missing")
    assert missing["exists_on_device"] is False

    # Package boundary stops bleed from subsequent Package [...] and Hidden system packages:,
    # and in_install_perms stops at User 10: (any "User " prefix).
    multi = (
        "Packages:\n"
        "  Package [com.target.app] (aaaa):\n"
        "    versionCode=10 minSdk=29 targetSdk=35\n"
        "    requested permissions:\n"
        "      android.permission.INTERNET\n"
        "    install permissions:\n"
        "      android.permission.INTERNET: granted=true\n"
        "    User 10: ceDataInode=2\n"
        "    lastUpdateTime=2026-12-25 10:00:00\n"
        "  Package [com.other.bleed] (bbbb):\n"
        "    versionCode=999 minSdk=21 targetSdk=30\n"
        "    requested permissions:\n"
        "      android.permission.READ_SMS\n"
        "Hidden system packages:\n"
        "  Package [com.target.app] (cccc):\n"
        "    versionCode=1 minSdk=28 targetSdk=28\n"
        "    requested permissions:\n"
        "      android.permission.CAMERA\n"
    )
    parsed = parse_dumpsys_package(multi, "com.target.app")
    assert parsed["exists_on_device"] is True
    assert parsed["metadata"]["version_code"] == 10
    assert parsed["metadata"]["target_sdk"] == 35
    assert parsed["metadata"]["last_update_time"] == "2026-12-25 10:00:00"
    assert parsed["requested_permissions"] == ["android.permission.INTERNET"]


def test_inventory_hidden_system_packages_users_colon_cooldown_and_manifest_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1. parse_dumpsys_runtime_permissions stops at Hidden system packages:
    raw_rt = (
        "Packages:\n"
        "  Package [com.target.app] (aaaa):\n"
        "    User 0: ceDataInode=1\n"
        "      runtime permissions:\n"
        "        android.permission.CAMERA: granted=true, flags=[ USER_SET ]\n"
        "Hidden system packages:\n"
        "  Package [com.target.app] (bbbb):\n"
        "    User 0: ceDataInode=1\n"
        "      runtime permissions:\n"
        "        android.permission.CAMERA: granted=false, flags=[ DEFAULT ]\n"
    )
    rt = parse_dumpsys_runtime_permissions(raw_rt, user_id=0)
    assert rt["android.permission.CAMERA"]["granted"] is True

    # 2. parse_pm_list_users_output handles ':' inside display names
    users_out = (
        "Users:\n"
        "\tUserInfo{0:Owner:4c13} running\n"
        "\tUserInfo{10:Work: Profile:1030} running\n"
        "\tUserInfo{12:Dev: Test: User:10}\n"
    )
    assert parse_pm_list_users_output(users_out) == [
        {"id": 0, "name": "Owner", "flags": "4c13", "running": True},
        {"id": 10, "name": "Work: Profile", "flags": "1030", "running": True},
        {"id": 12, "name": "Dev: Test: User", "flags": "10", "running": False},
    ]

    # 3. reconcile_probes clears cooldown when was_installed is None and prev_sig is None
    st_path = tmp_path / "state.json"
    install_guard.record_auth_failure(
        "SER_RECOV",
        reason="auth prompt",
        package_name="dev.catdroid.agent.universal",
        was_installed=None,
        previous_install_signature=None,
    )
    assert install_guard.get_active_cooldown("SER_RECOV") is not None

    client = AdbClient(serial="SER_RECOV", adb_path="/usr/bin/adb")
    dump_univ = (
        "ContentProvider Authorities:\n"
        "  [dev.catdroid.agent.universal.catdroid.bootstrap]:\n"
        "    Provider{111 dev.catdroid.agent.universal/dev.catdroid.agent.BootstrapProvider}\n"
        "Packages:\n"
        "  Package [dev.catdroid.agent.universal] (abcd):\n"
        "    versionCode=1 minSdk=29 targetSdk=29\n"
    )

    def _fake_recov_run(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        if args[:4] == ["shell", "pm", "list", "packages"]:
            return subprocess.CompletedProcess(args, 0, "package:dev.catdroid.agent.universal\n", "")
        if args[:3] == ["shell", "dumpsys", "package"]:
            return subprocess.CompletedProcess(args, 0, dump_univ, "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(client.transport, "run", _fake_recov_run)
    probes = client.reconcile_probes(persist=True, state_path=st_path)
    assert any(p["package_name"] == "dev.catdroid.agent.universal" for p in probes)
    assert install_guard.get_active_cooldown("SER_RECOV") is None

    # 4. Bounded _MANIFEST_CACHE inside pull_package_manifest_axml
    clear_manifest_cache()
    pull_calls: list[str] = []
    apk_paths: dict[str, str] = {"com.example.big": "/data/app/~~aaa/com.example.big/base.apk"}
    payloads: dict[str, bytes] = {"/data/app/~~aaa/com.example.big/base.apk": b"AXML_V1"}

    def _fake_pull_run(args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        if args[:3] == ["shell", "pm", "path"]:
            pkg = args[-1]
            p = apk_paths.get(pkg)
            return subprocess.CompletedProcess(args, 0 if p else 1, f"package:{p}\n" if p else "", "")
        if args[:1] == ["pull"]:
            src, dst = args[1], Path(args[2])
            pull_calls.append(src)
            with zipfile.ZipFile(dst, "w") as zf:
                zf.writestr("AndroidManifest.xml", payloads[src])
            return subprocess.CompletedProcess(args, 0, "1 file pulled\n", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(client.transport, "run", _fake_pull_run)
    assert client.pull_package_manifest_axml("com.example.big") == b"AXML_V1"
    assert client.pull_package_manifest_axml("com.example.big") == b"AXML_V1"
    assert len(pull_calls) == 1  # Cache hit!

    # Changed apk_path invalidates cache cleanly
    apk_paths["com.example.big"] = "/data/app/~~bbb/com.example.big/base.apk"
    payloads["/data/app/~~bbb/com.example.big/base.apk"] = b"AXML_V2"
    assert client.pull_package_manifest_axml("com.example.big") == b"AXML_V2"
    assert len(pull_calls) == 2

    # LRU bound never exceeds _MANIFEST_CACHE_MAX_ENTRIES (32)
    for i in range(_MANIFEST_CACHE_MAX_ENTRIES + 8):
        pkg_i = f"com.example.pkg{i}"
        path_i = f"/data/app/~~{i}/{pkg_i}/base.apk"
        apk_paths[pkg_i] = path_i
        payloads[path_i] = f"AXML_{i}".encode()
        assert client.pull_package_manifest_axml(pkg_i) == f"AXML_{i}".encode()
    assert len(_MANIFEST_CACHE) == _MANIFEST_CACHE_MAX_ENTRIES
    clear_manifest_cache()


def test_ui_hierarchy_trailing_text_and_negative_bounds() -> None:
    noisy_xml = (
        "UI hierchary dumped to: /dev/stdout\n"
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<hierarchy rotation="0">'
        '<node index="0" text="Allow" class="android.widget.Button" '
        'clickable="true" enabled="true" bounds="[100,200][300,280]" />'
        "</hierarchy>\n"
        "Killed\n"
        "extra trailing log line\n"
    )
    extracted = _extract_xml(noisy_xml)
    assert extracted is not None
    assert extracted.endswith("</hierarchy>")
    nodes = parse_ui_nodes(noisy_xml)
    assert len(nodes) == 1
    assert nodes[0]["text"] == "Allow"
    assert nodes[0]["bounds"] == [100, 200, 300, 280]

    # Fully negative / off-screen bounds rejected; partially on-screen accepted
    assert parse_bounds("[-200,-100][-10,-5]") is None
    assert parse_bounds("[-50,100][0,300]") is None
    assert parse_bounds("[10,-50][200,0]") is None
    assert parse_bounds("[-10,100][200,300]") == (-10, 100, 200, 300)
    assert parse_bounds("[100,200][300,280]") == (100, 200, 300, 280)
