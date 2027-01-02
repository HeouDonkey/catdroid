"""Unit tests for Round-2 core root-cause fixes (R2-C1 through R2-C5)."""

from __future__ import annotations

import json
import os
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import catdroid.cli.main as cli_main
from catdroid.adb import inventory as inv_mod
from catdroid.adb.inventory import DeviceInventory, clear_manifest_cache, manifest_cache_dir
from catdroid.protocol import client as client_mod
from catdroid.protocol.client import AgentClient, ProtocolError
from catdroid.sdk import CatDroidSession, perm_lease
from catdroid.sdk._recon import _ReconMixin, _synthesize_deeplink_candidates, synthesize_deeplink_uris


# ---------------------------------------------------------------------------
# R2-C1: perm_lease user_id=None vs 0 normalization & shared refcount
# ---------------------------------------------------------------------------


def test_r2_c1_normalize_user_id_collapses_zero_and_shares_scope_hash() -> None:
    assert perm_lease.normalize_user_id(None) is None
    assert perm_lease.normalize_user_id(0) is None
    assert perm_lease.normalize_user_id(10) == 10

    h_none = perm_lease.lease_scope_hash("SER_R2", None, "dev.catdroid.agent")
    h_zero = perm_lease.lease_scope_hash("SER_R2", 0, "dev.catdroid.agent")
    h_work = perm_lease.lease_scope_hash("SER_R2", 10, "dev.catdroid.agent")
    assert h_none == h_zero
    assert h_none != h_work

    # Pre-existing legacy on-disk record written with "user_id": 0 normalizes to None on load.
    lease_file = perm_lease.lease_file_path()
    lease_file.parent.mkdir(parents=True, exist_ok=True)
    lease_file.write_text(
        json.dumps(
            {
                "version": 1,
                "leases": {
                    "pl_legacy0": {
                        "lease_id": "pl_legacy0",
                        "serial": "SER_R2",
                        "package_name": "dev.catdroid.agent",
                        "user_id": 0,
                        "status": "active",
                        "requested": ["android.permission.CAMERA"],
                        "granted": ["android.permission.CAMERA"],
                        "created_at": 1000.0,
                        "expires_at": 9999999999.0,
                        "ttl_s": 120.0,
                        "owner": "legacy",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    store = perm_lease.load_store()
    assert store["leases"]["pl_legacy0"]["user_id"] is None
    scoped = perm_lease.all_leases_for_scope(
        store, serial="SER_R2", user_id=None, package_name="dev.catdroid.agent"
    )
    assert [r["lease_id"] for r in scoped] == ["pl_legacy0"]
    scoped_zero = perm_lease.all_leases_for_scope(
        store, serial="SER_R2", user_id=0, package_name="dev.catdroid.agent"
    )
    assert [r["lease_id"] for r in scoped_zero] == ["pl_legacy0"]


def _make_shared_lease_session(
    *,
    serial: str,
    pkg: str,
    user_id: int | None,
    shared: dict[str, Any],
) -> CatDroidSession:
    norm_uid = perm_lease.normalize_user_id(user_id)

    class _FakeAdb:
        def __init__(self) -> None:
            self.serial = serial
            self.user_id = user_id

        def is_package_installed(self, p: str) -> bool:
            return True

        def sdk_int(self) -> int:
            return 35

        def appops_get(self, p: str) -> dict[str, str]:
            return {}

        def list_dangerous_permissions(self) -> list[str]:
            return ["android.permission.CAMERA", "android.permission.READ_CONTACTS"]

        def pm_grant(self, p: str, perm: str) -> dict[str, Any]:
            shared["grant_calls"].append((user_id, perm))
            shared["granted"].setdefault(norm_uid, set()).add(perm)
            return {"permission": perm, "ok": True, "status": "granted", "raw": ""}

        def pm_revoke(self, p: str, perm: str) -> dict[str, Any]:
            shared["revoke_calls"].append((user_id, perm))
            shared["granted"].setdefault(norm_uid, set()).discard(perm)
            return {"permission": perm, "ok": True, "status": "revoked", "raw": ""}

        def get_runtime_permissions(self, p: str) -> dict[str, dict[str, Any]]:
            g = shared["granted"].get(norm_uid, set())
            return {
                perm: {"granted": perm in g, "flags": []}
                for perm in ("android.permission.CAMERA", "android.permission.READ_CONTACTS")
            }

        def pidof(self, p: str) -> int | None:
            return 2001

        def invalidate_forward_cache(self, sock: str | None = None) -> None:
            shared["invalidated_forwards"].append(sock)

    class _FakeAgent:
        def close(self) -> None:
            shared["agent_closes"] += 1

        def request(self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0) -> dict[str, Any]:
            g = sorted(shared["granted"].get(norm_uid, set()))
            return {
                "ok": True,
                "outcome": "allowed",
                "pid": 2001,
                "epoch": "ep_2001",
                "data": {
                    "requested_permissions": [
                        "android.permission.INTERNET",
                        "android.permission.CAMERA",
                        "android.permission.READ_CONTACTS",
                    ],
                    "granted_permissions": ["android.permission.INTERNET", *g],
                    "device": {"sdk_int": 35},
                    "special_permissions_effective": {},
                },
            }

    sess = object.__new__(CatDroidSession)
    sess.serial = serial
    sess.pkg = pkg
    sess.alias = "universal"
    sess.user_id = user_id
    sess.timeout_s = 10.0
    sess.adb_path = None
    sess.observe_delay_ms = 0
    sess.observe_filters = []
    sess.adb = _FakeAdb()  # type: ignore[assignment]
    sess.agent = _FakeAgent()  # type: ignore[assignment]
    return sess


def test_r2_c1_mixed_default_and_user_zero_share_refcount_and_isolate_user_ten() -> None:
    shared: dict[str, Any] = {
        "granted": {},
        "grant_calls": [],
        "revoke_calls": [],
        "agent_closes": 0,
        "invalidated_forwards": [],
    }
    s_default = _make_shared_lease_session(
        serial="SER_MIX", pkg="dev.catdroid.agent.universal", user_id=None, shared=shared
    )
    s_zero = _make_shared_lease_session(
        serial="SER_MIX", pkg="dev.catdroid.agent.universal", user_id=0, shared=shared
    )
    s_ten = _make_shared_lease_session(
        serial="SER_MIX", pkg="dev.catdroid.agent.universal", user_id=10, shared=shared
    )

    a1 = s_default.perm_lease_acquire(["CAMERA"], ttl_s=120, owner="default-worker")
    assert a1["ok"] is True
    l1 = a1["data"]["lease_id"]
    assert a1["data"]["lease"]["user_id"] is None

    # Session opened with explicit --user 0 sees the lease acquired by user_id=None.
    listed_from_zero = s_zero.perm_lease_list()
    assert [x["lease_id"] for x in listed_from_zero["data"]["leases"]] == [l1]

    # Acquiring the same permission via --user 0 joins the same refcount scope.
    a2 = s_zero.perm_lease_acquire(["CAMERA"], ttl_s=120, owner="zero-worker")
    assert a2["ok"] is True
    l2 = a2["data"]["lease_id"]
    assert a2["data"]["lease"]["user_id"] is None

    # Secondary user 10 remains isolated.
    assert s_ten.perm_lease_list()["data"]["leases"] == []
    a_ten = s_ten.perm_lease_acquire(["CAMERA"], ttl_s=120, owner="work-profile")
    assert a_ten["ok"] is True
    assert a_ten["data"]["lease"]["user_id"] == 10

    # Releasing l1 MUST NOT revoke CAMERA because l2 (acquired with user_id=0) still holds it!
    r1 = s_default.perm_lease_release(l1)
    assert r1["ok"] is True
    assert r1["data"]["still_held_by_other_leases"] == ["android.permission.CAMERA"]
    assert r1["data"]["revoked"] == []
    assert shared["revoke_calls"] == []

    # Releasing l2 drops refcount to 0 -> CAMERA is finally revoked!
    r2 = s_zero.perm_lease_release(l2)
    assert r2["ok"] is True
    assert r2["data"]["still_held_by_other_leases"] == []
    assert r2["data"]["revoked"] == ["android.permission.CAMERA"]
    assert shared["revoke_calls"] == [(0, "android.permission.CAMERA")]

    # Work profile user 10 lease is untouched.
    assert len(s_ten.perm_lease_list()["data"]["leases"]) == 1


# ---------------------------------------------------------------------------
# R2-C2a: Freezer timeout fast failover + pm revoke forward invalidation
# ---------------------------------------------------------------------------


class _FakeConn:
    def __init__(self, port: int) -> None:
        self.port = port
        self.last_used = time.monotonic()
        self.closed = False

    def close(self) -> None:
        self.closed = True


def test_r2_c2_frozen_socket_fast_timeout_wakes_immediately_without_blind_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_mod, "_PRE_WAKEUP_FAST_TIMEOUT_S", 0.25)

    class _WakeAdb:
        serial = "SER_FRZ"

        def __init__(self) -> None:
            self.wakeups: list[str] = []

        def ensure_forward(self, abstract_name: str, *, force_refresh: bool = False) -> int:
            return 45123

        def wakeup_provider(self, pkg: str) -> None:
            self.wakeups.append(pkg)

    adb = _WakeAdb()
    cli = AgentClient(adb=adb, pkg="dev.catdroid.agent")  # type: ignore[arg-type]
    # Simulate an existing keep-alive socket sitting on a frozen process.
    cli._conn = _FakeConn(45123)  # type: ignore[assignment]

    pre_timeouts: list[float] = []
    post_timeouts: list[float] = []

    def _fake_exchange(conn: Any, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        pre_timeouts.append(timeout_s)
        raise ProtocolError("ERR_SOCKET_TIMEOUT", "read timed out")

    def _fake_open_and_send(port: int, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        post_timeouts.append(timeout_s)
        return {"id": "1", "ok": True, "outcome": "allowed", "data": {"uid": 10200}}

    monkeypatch.setattr(cli, "_exchange", _fake_exchange)
    monkeypatch.setattr(cli, "_open_and_send", _fake_open_and_send)

    res = cli.request("env.info", {}, timeout_s=12.0)
    assert res["ok"] is True
    # Must NOT blindly retry the frozen socket before wakeup; pre-wakeup uses fast 0.25s cap.
    assert pre_timeouts == [0.25]
    assert adb.wakeups == ["dev.catdroid.agent"]
    # Post-wakeup uses the caller's full 12.0s budget.
    assert post_timeouts == [12.0]
    assert res["retry_count"] == 1
    assert res["retry_reason"] == "agent_wakeup"


def test_r2_c2_non_fast_idempotent_op_keeps_full_timeout_and_skips_blind_timeout_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_mod, "_PRE_WAKEUP_FAST_TIMEOUT_S", 0.25)

    class _WakeAdb:
        serial = "SER_SLOW"

        def __init__(self) -> None:
            self.wakeups: list[str] = []

        def ensure_forward(self, abstract_name: str, *, force_refresh: bool = False) -> int:
            return 45124

        def wakeup_provider(self, pkg: str) -> None:
            self.wakeups.append(pkg)

    adb = _WakeAdb()
    cli = AgentClient(adb=adb, pkg="dev.catdroid.agent")  # type: ignore[arg-type]
    cli._conn = _FakeConn(45124)  # type: ignore[assignment]

    pre_timeouts: list[float] = []

    def _fake_exchange(conn: Any, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        pre_timeouts.append(timeout_s)
        raise TimeoutError("socket timed out")

    def _fake_open_and_send(port: int, raw_line: bytes, timeout_s: float) -> dict[str, Any]:
        return {"id": "1", "ok": True, "outcome": "allowed", "data": {"rows": []}}

    monkeypatch.setattr(cli, "_exchange", _fake_exchange)
    monkeypatch.setattr(cli, "_open_and_send", _fake_open_and_send)

    # provider.query is idempotent, NOT in _FAST_PRE_WAKEUP_OPS: keeps full timeout pre-wakeup
    # while still refusing a blind second timeout retry before wakeup_provider.
    res = cli.request("provider.query", {"uri": "content://test"}, timeout_s=15.0)
    assert res["ok"] is True
    assert pre_timeouts == [15.0]
    assert adb.wakeups == ["dev.catdroid.agent"]


def test_r2_c2_stale_keepalive_eof_still_reconnects_silently_without_wakeup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _WakeAdb:
        serial = "SER_EOF"

        def __init__(self) -> None:
            self.wakeups: list[str] = []

        def ensure_forward(self, abstract_name: str, *, force_refresh: bool = False) -> int:
            return 45125

        def wakeup_provider(self, pkg: str) -> None:
            self.wakeups.append(pkg)

    adb = _WakeAdb()
    cli = AgentClient(adb=adb, pkg="dev.catdroid.agent")  # type: ignore[arg-type]
    cli._conn = _FakeConn(45125)  # type: ignore[assignment]

    monkeypatch.setattr(
        cli,
        "_exchange",
        lambda conn, raw, t: (_ for _ in ()).throw(ProtocolError("ERR_EMPTY_RESPONSE", "eof")),
    )
    monkeypatch.setattr(
        cli,
        "_open_and_send",
        lambda port, raw, t: {"id": "1", "ok": True, "outcome": "allowed", "data": {}},
    )

    res = cli.request("env.info", {}, timeout_s=10.0)
    assert res["ok"] is True
    assert adb.wakeups == []
    assert res["retry_count"] == 1
    assert res["retry_reason"] == "stale_keepalive_reconnect"


def test_r2_c2_perm_revoke_invalidates_forward_cache_and_closes_agent() -> None:
    shared: dict[str, Any] = {
        "granted": {None: {"android.permission.CAMERA"}},
        "grant_calls": [],
        "revoke_calls": [],
        "agent_closes": 0,
        "invalidated_forwards": [],
    }
    sess = _make_shared_lease_session(
        serial="SER_REV", pkg="dev.catdroid.agent", user_id=None, shared=shared
    )
    res = sess._apply_runtime_revokes(["android.permission.CAMERA"])
    assert res["revoked"] == ["android.permission.CAMERA"]
    assert res["failed"] == []
    assert shared["agent_closes"] == 1
    assert shared["invalidated_forwards"] == ["catdroid_dev.catdroid.agent"]


# ---------------------------------------------------------------------------
# R2-C2b: Cross-process on-disk manifest AXML cache
# ---------------------------------------------------------------------------


def test_r2_c2_manifest_disk_cache_survives_process_restart_and_normalizes_user_zero() -> None:
    apk_paths = {"com.android.settings": "/system_ext/priv-app/Settings/Settings.apk"}
    pull_calls = 0
    fake_axml = b"\x03\x00\x08\x00SETTINGS_MANIFEST_AXML_V1"

    class _PullTransport:
        def __init__(self, user_id: int | None) -> None:
            self.serial = "SER_DISK_CACHE"
            self.user_id = user_id

        def _user_args(self) -> list[str]:
            return ["--user", str(self.user_id)] if self.user_id is not None else []

        def run(self, args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
            nonlocal pull_calls
            if len(args) >= 3 and args[0] == "shell" and args[1] == "pm" and args[2] == "path":
                pkg = args[-1]
                return subprocess.CompletedProcess(args, 0, f"package:{apk_paths[pkg]}\n", "")
            if args and args[0] == "pull":
                pull_calls += 1
                dest = Path(args[2])
                with zipfile.ZipFile(dest, "w") as zf:
                    zf.writestr("AndroidManifest.xml", fake_axml)
                return subprocess.CompletedProcess(args, 0, "1 file pulled\n", "")
            return subprocess.CompletedProcess(args, 0, "", "")

    inv_default = DeviceInventory(_PullTransport(user_id=None))  # type: ignore[arg-type]
    first = inv_default.pull_package_manifest_axml("com.android.settings")
    assert first == fake_axml
    assert pull_calls == 1
    cached_files = list(manifest_cache_dir().glob("*.axml"))
    assert len(cached_files) == 1

    # Simulate a brand-new CLI invocation: in-memory LRU cleared, disk cache preserved.
    clear_manifest_cache()
    inv_user0 = DeviceInventory(_PullTransport(user_id=0))  # type: ignore[arg-type]
    second = inv_user0.pull_package_manifest_axml("com.android.settings")
    assert second == fake_axml
    assert pull_calls == 1  # Zero extra adb pulls across processes and user 0 == default!

    # Package upgrade changes apk_path -> cache key changes -> fresh pull.
    apk_paths["com.android.settings"] = "/data/app/~~new_hash==/com.android.settings/base.apk"
    fake_axml = b"\x03\x00\x08\x00SETTINGS_MANIFEST_AXML_V2"
    third = inv_user0.pull_package_manifest_axml("com.android.settings")
    assert third == fake_axml
    assert pull_calls == 2

    # clear_manifest_cache(include_disk=True) purges on-disk files.
    clear_manifest_cache(include_disk=True)
    assert list(manifest_cache_dir().glob("*.axml")) == []


def test_r2_c2_manifest_disk_cache_evicts_oldest_beyond_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(inv_mod, "_MANIFEST_DISK_CACHE_MAX_ENTRIES", 3)
    cache_dir = manifest_cache_dir()
    for idx in range(5):
        target = cache_dir / f"entry_{idx}.axml"
        inv_mod._write_disk_manifest(target, f"AXML_{idx}".encode("ascii"))
        # Pin deterministic ascending mtimes so oldest entries are unambiguous.
        os.utime(target, (1_700_000_000 + idx * 10, 1_700_000_000 + idx * 10))

    # Trigger one final write at newest mtime to ensure eviction runs with deterministic order.
    newest = cache_dir / "entry_5.axml"
    inv_mod._write_disk_manifest(newest, b"AXML_5")
    remaining = sorted(p.name for p in cache_dir.glob("*.axml"))
    assert len(remaining) == 3
    assert remaining == ["entry_3.axml", "entry_4.axml", "entry_5.axml"]


# ---------------------------------------------------------------------------
# R2-C3: Dead --observe removed from surface + deeplink_probe keeps observations
# ---------------------------------------------------------------------------


def test_r2_c3_surface_cli_rejects_observe_and_accepts_session_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()
    bad = runner.invoke(cli_main.app, ["surface", "com.android.settings", "--observe"])
    assert bad.exit_code == 2

    captured: list[dict[str, Any]] = []

    class _FakeSurfaceSess:
        def __init__(self, **kw: Any) -> None:
            captured.append(kw)

        def surface(self, target_pkg: str, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"package_name": target_pkg, "exists_on_device": True}}

    monkeypatch.setattr(cli_main, "CatDroidSession", _FakeSurfaceSess)
    good = runner.invoke(
        cli_main.app,
        ["surface", "com.android.settings", "--user", "0", "--timeout", "12", "--json"],
    )
    assert good.exit_code == 0, good.output
    assert captured[-1]["user_id"] == 0
    assert captured[-1]["timeout_s"] == 12.0


def test_r2_c3_deeplink_probe_attaches_resolve_and_launch_observations() -> None:
    surface_data = {
        "exists_on_device": True,
        "deeplinks": [
            {"component": "com.target/.Deep", "scheme": "https", "host": "example.com", "path": "/go"}
        ],
    }

    class _ObsRecon(_ReconMixin):
        serial = "SER_OBS"
        pkg = "dev.catdroid.probe"

        def __init__(self) -> None:
            self.seen_observe_pkgs: list[str | None] = []

        def surface(self, target_pkg: str, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": surface_data}

        def vis_resolve(self, **kw: Any) -> dict[str, Any]:
            self.seen_observe_pkgs.append(kw.get("observe_pkg"))
            out: dict[str, Any] = {
                "ok": True,
                "outcome": "allowed",
                "data": {"matches": [{"name": "com.target.Deep", "exported": True, "launch_mode": 0}]},
            }
            if kw.get("observe"):
                out["observation"] = {"lines": ["resolve-log"], "crashes": []}
            return out

        def activity_start(self, intent: dict[str, Any], **kw: Any) -> dict[str, Any]:
            self.seen_observe_pkgs.append(kw.get("observe_pkg"))
            out: dict[str, Any] = {"ok": True, "outcome": "allowed", "data": {}}
            if kw.get("observe"):
                out["observation"] = {"lines": ["launch-log"], "crashes": []}
            return out

    sess = _ObsRecon()
    res = sess.deeplink_probe("com.target", launch=True, observe=True, observe_pkg="com.custom.obs")
    entry = res["data"]["results"][0]
    assert entry["resolve_observation"] == {"lines": ["resolve-log"], "crashes": []}
    assert entry["launch_observation"] == {"lines": ["launch-log"], "crashes": []}
    assert sess.seen_observe_pkgs == ["com.custom.obs", "com.custom.obs"]

    res_no_obs = sess.deeplink_probe("com.target", launch=True, observe=False)
    entry_no_obs = res_no_obs["data"]["results"][0]
    assert "resolve_observation" not in entry_no_obs
    assert "launch_observation" not in entry_no_obs


# ---------------------------------------------------------------------------
# R2-C4: Scheme-only deep link synthesis & prioritization
# ---------------------------------------------------------------------------


def test_r2_c4_scheme_only_deeplinks_synthesize_prioritize_and_count_skipped() -> None:
    surface_data = {
        "exists_on_device": True,
        "deeplinks": [
            {"component": "com.sys/.AppInfo1", "scheme": "package", "host": ""},
            {"component": "com.sys/.AppInfo2", "scheme": "package", "host": ""},
            {"component": "com.sys/.Mail", "scheme": "mailto", "host": ""},
            {"component": "com.sys/.Dial", "scheme": "tel", "host": ""},
            {"component": "com.sys/.Geo", "scheme": "geo", "host": ""},
            {"component": "com.sys/.Sms", "scheme": "smsto", "host": ""},
            {"component": "com.sys/.Custom", "scheme": "custom", "host": "", "path_prefix": "/go"},
            {"component": "com.sys/.MissingScheme", "scheme": "", "host": "ignored.example"},
            {"component": "com.sys/.PortNoHost", "scheme": "http", "host": "", "port": "8080"},
            {"component": "com.sys/.Concrete", "scheme": "https", "host": "app.example", "path": "/open"},
        ],
    }

    candidates, skipped = _synthesize_deeplink_candidates(
        surface_data, limit=25, probe_pkg="dev.catdroid.probe"
    )
    uris = [c["uri"] for c in candidates]
    assert skipped == 2
    # Concrete host-bearing URI MUST come first even though it appeared last in the manifest rows.
    assert uris[0] == "https://app.example/open"
    assert uris[1:] == [
        "package:dev.catdroid.probe",
        "mailto:catdroid",
        "tel:catdroid",
        "geo:catdroid",
        "smsto:catdroid",
        "custom://catdroid/go/test",
    ]
    # Under limit=1, explicit host routes are never crowded out by scheme-only fallbacks.
    assert [c["uri"] for c in synthesize_deeplink_uris(surface_data, limit=1, probe_pkg="dev.catdroid.probe")] == [
        "https://app.example/open"
    ]

    class _MiniRecon(_ReconMixin):
        serial = "SER_DL"
        pkg = "dev.catdroid.probe"

        def surface(self, target_pkg: str, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": surface_data}

        def vis_resolve(self, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"matches": []}}

    probe_res = _MiniRecon().deeplink_probe("com.sys", limit=25)
    assert probe_res["data"]["skipped_without_authority"] == 2
    assert "package:dev.catdroid.probe" in probe_res["data"]["uris_probed"]


# ---------------------------------------------------------------------------
# R2-C5: service msg --handle alias + batch per-item index & op
# ---------------------------------------------------------------------------


def test_r2_c5_service_msg_accepts_handle_and_legacy_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    class _FakeSvcSess:
        def __init__(self, **kw: Any) -> None:
            pass

        def service_msg(self, handle_id: str, **kw: Any) -> dict[str, Any]:
            calls.append({"handle_id": handle_id, **kw})
            return {"ok": True, "outcome": "allowed", "data": {"handle_id": handle_id}}

    monkeypatch.setattr(cli_main, "CatDroidSession", _FakeSvcSess)
    runner = CliRunner()

    for flag, val in (("--handle", "sc_001"), ("--handle-id", "sc_002"), ("-H", "sc_003")):
        r = runner.invoke(cli_main.app, ["service", "msg", flag, val, "--what", "7", "--json"])
        assert r.exit_code == 0, r.output

    assert [c["handle_id"] for c in calls] == ["sc_001", "sc_002", "sc_003"]
    assert all(c["what"] == 7 for c in calls)


def test_r2_c5_batch_attaches_index_and_op_to_every_result_entry() -> None:
    session = object.__new__(CatDroidSession)
    session.serial = "SER_BATCH_R2"
    session.pkg = "dev.catdroid.agent"
    session.user_id = None

    def _fake_call(op: str, params: dict[str, Any]) -> dict[str, Any]:
        if op == "bad.op":
            return {"ok": False, "outcome": "error", "data": {}, "error": {"code": "ERR_BAD", "message": "boom"}}
        return {"ok": True, "outcome": "allowed", "data": {"echo_op": op, "params": params}, "error": None}

    session._call = _fake_call  # type: ignore[method-assign]

    res = session.batch(
        [
            {"op": "env"},
            {"op": "vis_packages", "params": {"filter_str": "sys"}},
            {"op": "bad.op"},
            {"op": ""},
        ]
    )
    assert res["ok"] is True
    results = res["data"]["results"]
    assert len(results) == 4
    assert [(r["index"], r["op"], r["ok"]) for r in results] == [
        (0, "env.info", True),
        (1, "vis.packages", True),
        (2, "bad.op", False),
        (3, "", False),
    ]
    assert results[0]["data"]["echo_op"] == "env.info"
    assert results[1]["data"]["params"] == {"filter": "sys"}
    assert results[2]["error"]["code"] == "ERR_BAD"
