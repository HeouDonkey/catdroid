"""Comprehensive unit tests for the zero-reinstall Permission Lease core engine."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from catdroid.protocol import ProtocolError
from catdroid.sdk import CatDroidSession, PermissionLeaseContext, perm_lease


def _make_lease_session(
    *,
    serial: str = "SER_LEASE",
    user_id: int | None = None,
    alias: str = "universal",
    pkg: str = "dev.catdroid.agent.universal",
    installed: bool = True,
    declared: list[str] | None = None,
    granted: list[str] | None = None,
    appops: dict[str, str] | None = None,
    dangerous_list: list[str] | None = None,
    device_sdk: int = 37,
    shell_denied_revoke: bool = False,
    fail_grants: set[str] | None = None,
    fail_appops: set[str] | None = None,
    shell_denied_grants: set[str] | None = None,
    ui_grant_allow: set[str] | None = None,
    revoke_self_effective: bool = True,
) -> tuple[CatDroidSession, dict[str, Any]]:
    default_declared = [
        "android.permission.INTERNET",
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
        "android.permission.RECORD_AUDIO",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.WRITE_SETTINGS",
        "android.permission.PACKAGE_USAGE_STATS",
    ]
    box: dict[str, Any] = {
        "installed": installed,
        "declared": list(default_declared if declared is None else declared),
        "granted": list(["android.permission.INTERNET"] if granted is None else granted),
        "appops": dict(appops or {}),
        "dangerous_list": list(
            dangerous_list
            if dangerous_list is not None
            else [
                "android.permission.CAMERA",
                "android.permission.READ_CONTACTS",
                "android.permission.RECORD_AUDIO",
            ]
        ),
        "pid": 2001,
        "scheduled": [],
        "exited": False,
        "spawns": 0,
        "uninstalls": 0,
        "pm_grant_calls": [],
        "pm_revoke_calls": [],
        "appops_set_calls": [],
        "revoke_self_calls": [],
        "perm_exit_calls": 0,
        "fail_grants": set(fail_grants or ()),
        "fail_appops": set(fail_appops or ()),
        "shell_denied_grants": set(shell_denied_grants or ()),
        "ui_grant_allow": set(ui_grant_allow or ()),
    }

    class _FakeAdb:
        def __init__(self) -> None:
            self.serial = serial
            self.user_id = user_id

        def is_package_installed(self, p: str) -> bool:
            return bool(box["installed"])

        def sdk_int(self) -> int:
            return device_sdk

        def appops_get(self, p: str) -> dict[str, str]:
            return dict(box["appops"])

        def appops_set(self, p: str, op: str, mode: str = "allow") -> dict[str, Any]:
            box["appops_set_calls"].append((op, mode))
            if mode == "allow" and op in box["fail_appops"]:
                return {"op": op, "mode": mode, "ok": False, "status": "error", "raw": "appops failed"}
            box["appops"][op] = mode
            return {"op": op, "mode": mode, "ok": True, "raw": ""}

        def list_dangerous_permissions(self) -> list[str]:
            return list(box["dangerous_list"])

        def pm_grant(self, p: str, perm: str) -> dict[str, Any]:
            box["pm_grant_calls"].append(perm)
            if perm in box["fail_grants"]:
                return {"permission": perm, "ok": False, "status": "error", "raw": "grant failed"}
            if perm in box["shell_denied_grants"]:
                return {
                    "permission": perm,
                    "ok": False,
                    "status": "shell_denied",
                    "raw": "GRANT_RUNTIME_PERMISSIONS denied",
                }
            if perm not in box["granted"]:
                box["granted"].append(perm)
            return {"permission": perm, "ok": True, "status": "granted", "raw": ""}

        def pm_revoke(self, p: str, perm: str) -> dict[str, Any]:
            box["pm_revoke_calls"].append(perm)
            if perm == "android.permission.INTERNET":
                return {
                    "permission": perm,
                    "ok": False,
                    "status": "not_changeable",
                    "raw": "not changeable",
                }
            if shell_denied_revoke:
                return {
                    "permission": perm,
                    "ok": False,
                    "status": "shell_denied",
                    "raw": "REVOKE_RUNTIME_PERMISSIONS denied",
                }
            if perm in box["granted"]:
                box["granted"].remove(perm)
            return {"permission": perm, "ok": True, "status": "revoked", "raw": ""}

        def get_runtime_permissions(self, p: str) -> dict[str, dict[str, Any]]:
            if box["exited"] and box["scheduled"] and revoke_self_effective:
                for perm_name in list(box["scheduled"]):
                    if perm_name in box["granted"]:
                        box["granted"].remove(perm_name)
                box["scheduled"] = []
                box["pid"] += 1
            out: dict[str, dict[str, Any]] = {}
            for perm_name in box["declared"]:
                is_g = perm_name in box["granted"]
                flags = ["ONE_TIME"] if (is_g and perm_name in box["scheduled"]) else []
                out[perm_name] = {"granted": is_g, "flags": flags}
            return out

        def pidof(self, p: str) -> int | None:
            return None if box["exited"] else box["pid"]

        def force_stop(self, p: str) -> bool:
            box["exited"] = True
            return True

        def invalidate_forward_cache(self, sock: str | None = None) -> None:
            return None

        def uninstall(self, p: str) -> dict[str, Any]:
            box["uninstalls"] += 1
            box["installed"] = False
            return {"package_name": p, "uninstalled": True}

    class _FakeAgent:
        def close(self) -> None:
            return None

        def request(
            self, op: str, params: dict[str, Any] | None = None, *, timeout_s: float = 10.0
        ) -> dict[str, Any]:
            if op == "env.info":
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": box["pid"],
                    "epoch": f"ep_{box['pid']}",
                    "data": {
                        "requested_permissions": list(box["declared"]),
                        "granted_permissions": list(box["granted"]),
                        "device": {"sdk_int": device_sdk},
                        "special_permissions_effective": {
                            "android.permission.SYSTEM_ALERT_WINDOW": box["appops"].get(
                                "SYSTEM_ALERT_WINDOW"
                            )
                            == "allow",
                            "android.permission.WRITE_SETTINGS": box["appops"].get(
                                "WRITE_SETTINGS"
                            )
                            == "allow",
                            "android.permission.PACKAGE_USAGE_STATS": box["appops"].get(
                                "GET_USAGE_STATS"
                            )
                            == "allow",
                        },
                    },
                }
            if op == "perm.revoke_self":
                req_perms = list((params or {}).get("permissions") or [])
                box["revoke_self_calls"].append(req_perms)
                if device_sdk < 33:
                    return {
                        "ok": True,
                        "outcome": "denied",
                        "pid": box["pid"],
                        "data": {"scheduled": []},
                        "error": {"code": "ERR_API_TOO_LOW"},
                    }
                to_revoke = [p for p in req_perms if p in box["granted"]]
                box["scheduled"] = list(to_revoke)
                box["exited"] = False
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": box["pid"],
                    "data": {"pid": box["pid"], "scheduled": to_revoke},
                }
            if op == "perm.exit":
                box["perm_exit_calls"] += 1
                box["exited"] = True
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "pid": box["pid"],
                    "data": {"pid": box["pid"], "exiting": True},
                }
            raise AssertionError(f"Unexpected agent op: {op}")

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.adb = _FakeAdb()  # type: ignore[assignment]
    sess.serial = serial
    sess.alias = alias
    sess.user_id = user_id
    sess.pkg = pkg
    sess.timeout_s = 5.0
    sess.agent = _FakeAgent()  # type: ignore[assignment]

    def _fake_spawn(spec: Any, **kwargs: Any) -> dict[str, Any]:
        box["spawns"] += 1
        box["installed"] = True
        for p in spec.permissions:
            if p not in box["declared"]:
                box["declared"].append(p)
        return {"ok": True, "install": {"installed": True}}

    def _fake_perm_request(
        perms: list[str] | None = None,
        *,
        auto_morph: bool = False,
        auto_confirm: bool = True,
        **kwargs: Any,
    ) -> dict[str, Any]:
        req = list(perms or [])
        granted_ui = [p for p in req if p in box["ui_grant_allow"]]
        denied_ui = [p for p in req if p not in box["ui_grant_allow"]]
        for p in granted_ui:
            if p not in box["granted"]:
                box["granted"].append(p)
        return {
            "ok": True,
            "outcome": "allowed" if not denied_ui else "denied",
            "data": {
                "granted": granted_ui,
                "denied": denied_ui,
                "auto_confirmed_steps": [{"label": "Allow"}] if granted_ui else [],
            },
            "error": None if not denied_ui else {"code": "ERR_USER_DENIED"},
        }

    sess.spawn = _fake_spawn  # type: ignore[method-assign]
    sess.perm_request = _fake_perm_request  # type: ignore[method-assign]
    return sess, box


def test_lease_store_path_validation_and_corrupt_recovery(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    custom_file = tmp_path / "custom_leases.json"
    monkeypatch.setenv("CATDROID_PERM_LEASE_FILE", str(custom_file))
    assert perm_lease.lease_file_path() == custom_file
    assert perm_lease.lease_lock_path(custom_file) == Path(f"{custom_file}.lock")

    # Corrupt JSON recovers cleanly
    custom_file.write_text("{not valid json", encoding="utf-8")
    assert perm_lease.load_store(custom_file) == {"version": 1, "leases": {}}

    # Default path falls back to state_file_path().parent / "perm_leases.json"
    monkeypatch.delenv("CATDROID_PERM_LEASE_FILE", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert perm_lease.lease_file_path() == tmp_path / "xdg" / "catdroid" / "perm_leases.json"

    # TTL validation boundaries
    assert perm_lease.validate_ttl_s(1.0) == 1.0
    assert perm_lease.validate_ttl_s(3600.0) == 3600.0
    assert perm_lease.validate_ttl_s(60) == 60.0
    for bad in (0, 0.99, -5.0, 3600.1, float("nan"), float("inf"), True, False):
        with pytest.raises(ValueError):
            perm_lease.validate_ttl_s(bad)  # type: ignore[arg-type]


def test_acquire_validation_and_zero_reinstall_default() -> None:
    sess, box = _make_lease_session(
        declared=["android.permission.INTERNET"],
        granted=["android.permission.INTERNET"],
    )

    with pytest.raises(ValueError):
        sess.perm_lease_acquire(["CAMERA"], ttl_s=0.5)
    with pytest.raises(ValueError):
        sess.perm_lease_acquire(["CAMERA"], ttl_s=3601.0)
    with pytest.raises(ValueError):
        sess.perm_lease_acquire([], presets=["zero"])
    with pytest.raises(ValueError):
        sess.perm_lease_release()
    with pytest.raises(ValueError):
        sess.perm_lease_renew("   ", ttl_s=60.0)
    with pytest.raises(ValueError):
        sess.perm_lease_renew("lease_abc", ttl_s=0.1)

    # Default auto_morph=False refuses missing declaration instead of reinstalling
    with pytest.raises(ProtocolError) as exc_info:
        sess.perm_lease_acquire(["CAMERA"])
    assert exc_info.value.code == "ERR_PERMISSION_NOT_DECLARED"
    assert box["spawns"] == 0

    # Default auto_morph=False refuses uninstalled probe
    box["installed"] = False
    with pytest.raises(ProtocolError) as exc_uninst:
        sess.perm_lease_acquire(["CAMERA"])
    assert exc_uninst.value.code == "ERR_PROBE_NOT_INSTALLED"
    assert box["spawns"] == 0

    # Explicit auto_morph=True spawns and grants
    res = sess.perm_lease_acquire(["CAMERA"], auto_morph=True, ttl_s=30.0)
    assert res["outcome"] == "allowed"
    assert res["data"]["morphed"] is True
    assert box["spawns"] == 1
    assert "android.permission.CAMERA" in box["granted"]


def test_single_lease_lifecycle_runtime_and_special_appops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = {"t": 1000.0}
    monkeypatch.setattr("catdroid.sdk.perm_lease.time.time", lambda: clock["t"])
    sess, box = _make_lease_session()

    acq = sess.perm_lease_acquire(
        ["CAMERA", "SYSTEM_ALERT_WINDOW", "PACKAGE_USAGE_STATS"],
        ttl_s=60.0,
        owner="agent-a",
        reason="overlay+camera test",
    )
    assert acq["ok"] is True
    assert acq["outcome"] == "allowed"
    assert acq["error"] is None
    data = acq["data"]
    lease_id = data["lease_id"]
    assert re.fullmatch(r"lease_[0-9a-f]{12}", lease_id)
    assert data["expires_at"] == pytest.approx(1060.0)
    assert data["ttl_s"] == 60.0
    assert data["acquired_permissions"] == ["android.permission.CAMERA"]
    assert data["acquired_appops"] == [
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.PACKAGE_USAGE_STATS",
    ]
    assert data["preexisting_permissions"] == []
    assert data["preexisting_appops"] == []
    assert data["active_lease_count"] == 1
    assert data["reaped_leases"] == []
    assert "android.permission.CAMERA" in data["granted"]
    assert set(data["appops_allowed"]) == {
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.PACKAGE_USAGE_STATS",
    }
    assert data["special_permissions_effective"]["android.permission.SYSTEM_ALERT_WINDOW"] is True
    assert data["special_permissions_effective"]["android.permission.PACKAGE_USAGE_STATS"] is True
    assert box["spawns"] == 0
    assert box["uninstalls"] == 0

    # Verify persisted JSON fields
    store = perm_lease.load_store()
    saved = store["leases"][lease_id]
    expected_keys = {
        "lease_id",
        "serial",
        "user_id",
        "package_name",
        "alias",
        "owner",
        "reason",
        "requested_permissions",
        "acquired_permissions",
        "acquired_appops",
        "preexisting_permissions",
        "preexisting_appops",
        "created_at",
        "expires_at",
        "ttl_s",
        "status",
    }
    assert expected_keys <= set(saved.keys())
    assert saved["owner"] == "agent-a"
    assert saved["reason"] == "overlay+camera test"
    assert saved["status"] == "active"
    assert perm_lease.lease_lock_path().exists()

    # List annotates remaining_s
    clock["t"] = 1015.0
    listed = sess.perm_lease_list()
    assert listed["outcome"] == "allowed"
    assert listed["data"]["count"] == 1
    assert listed["data"]["leases"][0]["lease_id"] == lease_id
    assert listed["data"]["leases"][0]["remaining_s"] == pytest.approx(45.0)

    # Release revokes both runtime and special AppOps
    rel = sess.perm_lease_release(lease_id)
    assert rel["ok"] is True
    assert rel["outcome"] == "allowed"
    assert rel["error"] is None
    assert rel["data"]["released"] is True
    assert rel["data"]["environment_clean"] is True
    assert rel["data"]["residual_permissions"] == []
    assert rel["data"]["still_held_by_other_leases"] == []
    assert rel["data"]["revoked"] == ["android.permission.CAMERA"]
    assert {item["op"] for item in rel["data"]["appops_denied"]} == {
        "SYSTEM_ALERT_WINDOW",
        "GET_USAGE_STATS",
    }
    assert rel["data"]["active_lease_count"] == 0
    assert "android.permission.CAMERA" not in box["granted"]
    assert box["appops"]["SYSTEM_ALERT_WINDOW"] == "deny"
    assert box["appops"]["GET_USAGE_STATS"] == "deny"
    assert box["spawns"] == 0
    assert box["uninstalls"] == 0

    # Double-release returns not_found
    rel2 = sess.perm_lease_release(lease_id)
    assert rel2["ok"] is True
    assert rel2["outcome"] == "not_found"
    assert rel2["data"]["released"] is False
    assert rel2["error"]["code"] == "ERR_LEASE_NOT_FOUND"


def test_overlapping_refcounting_and_release_all() -> None:
    sess, box = _make_lease_session()

    a = sess.perm_lease_acquire(["CAMERA", "READ_CONTACTS", "SYSTEM_ALERT_WINDOW"], ttl_s=120.0)
    b = sess.perm_lease_acquire(["CAMERA", "SYSTEM_ALERT_WINDOW"], ttl_s=120.0)
    lease_a = a["data"]["lease_id"]
    lease_b = b["data"]["lease_id"]

    # Lease B must ALSO record shared active-lease perms in acquired_*, not preexisting_*
    assert b["data"]["acquired_permissions"] == ["android.permission.CAMERA"]
    assert b["data"]["acquired_appops"] == ["android.permission.SYSTEM_ALERT_WINDOW"]
    assert b["data"]["preexisting_permissions"] == []
    assert b["data"]["preexisting_appops"] == []
    assert b["data"]["active_lease_count"] == 2

    # Releasing A revokes ONLY READ_CONTACTS; CAMERA & SYSTEM_ALERT_WINDOW stay granted
    rel_a = sess.perm_lease_release(lease_a)
    assert rel_a["outcome"] == "allowed"
    assert rel_a["data"]["environment_clean"] is True
    assert rel_a["data"]["revoked"] == ["android.permission.READ_CONTACTS"]
    assert rel_a["data"]["appops_denied"] == []
    assert set(rel_a["data"]["still_held_by_other_leases"]) == {
        "android.permission.CAMERA",
        "android.permission.SYSTEM_ALERT_WINDOW",
    }
    assert rel_a["data"]["active_lease_count"] == 1
    assert "android.permission.READ_CONTACTS" not in box["granted"]
    assert "android.permission.CAMERA" in box["granted"]
    assert box["appops"]["SYSTEM_ALERT_WINDOW"] == "allow"

    # Releasing B revokes CAMERA and SYSTEM_ALERT_WINDOW
    rel_b = sess.perm_lease_release(lease_b)
    assert rel_b["outcome"] == "allowed"
    assert rel_b["data"]["environment_clean"] is True
    assert rel_b["data"]["revoked"] == ["android.permission.CAMERA"]
    assert [x["op"] for x in rel_b["data"]["appops_denied"]] == ["SYSTEM_ALERT_WINDOW"]
    assert rel_b["data"]["still_held_by_other_leases"] == []
    assert rel_b["data"]["active_lease_count"] == 0
    assert "android.permission.CAMERA" not in box["granted"]
    assert box["appops"]["SYSTEM_ALERT_WINDOW"] == "deny"

    # release_all=True releases multiple active leases at once
    sess.perm_lease_acquire(["CAMERA"])
    sess.perm_lease_acquire(["READ_CONTACTS"])
    rel_all = sess.perm_lease_release(release_all=True)
    assert rel_all["outcome"] == "allowed"
    assert rel_all["data"]["released"] is True
    assert rel_all["data"]["released_count"] == 2
    assert set(rel_all["data"]["revoked"]) == {
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
    }
    assert rel_all["data"]["active_lease_count"] == 0
    assert rel_all["data"]["environment_clean"] is True

    # Idempotent release_all when empty
    rel_empty = sess.perm_lease_release(release_all=True)
    assert rel_empty["outcome"] == "allowed"
    assert rel_empty["data"]["released"] is False
    assert rel_empty["data"]["released_count"] == 0


def test_preexisting_permissions_and_appops_are_never_revoked() -> None:
    sess, box = _make_lease_session(
        granted=["android.permission.INTERNET", "android.permission.RECORD_AUDIO"],
        appops={"WRITE_SETTINGS": "allow"},
    )

    l1 = sess.perm_lease_acquire(
        ["INTERNET", "RECORD_AUDIO", "WRITE_SETTINGS", "CAMERA", "SYSTEM_ALERT_WINDOW"]
    )
    assert l1["data"]["preexisting_permissions"] == [
        "android.permission.INTERNET",
        "android.permission.RECORD_AUDIO",
    ]
    assert l1["data"]["preexisting_appops"] == ["android.permission.WRITE_SETTINGS"]
    assert l1["data"]["acquired_permissions"] == ["android.permission.CAMERA"]
    assert l1["data"]["acquired_appops"] == ["android.permission.SYSTEM_ALERT_WINDOW"]

    # Second lease asking for the same preexisting perms also marks them preexisting
    l2 = sess.perm_lease_acquire(["RECORD_AUDIO", "WRITE_SETTINGS", "CAMERA"])
    assert l2["data"]["preexisting_permissions"] == ["android.permission.RECORD_AUDIO"]
    assert l2["data"]["preexisting_appops"] == ["android.permission.WRITE_SETTINGS"]
    assert l2["data"]["acquired_permissions"] == ["android.permission.CAMERA"]

    sess.perm_lease_release(l1["data"]["lease_id"])
    rel2 = sess.perm_lease_release(l2["data"]["lease_id"])
    assert rel2["data"]["environment_clean"] is True
    assert "android.permission.CAMERA" not in box["granted"]
    assert box["appops"]["SYSTEM_ALERT_WINDOW"] == "deny"
    # Preexisting perms untouched and never sent to pm_revoke / appops deny
    assert "android.permission.INTERNET" in box["granted"]
    assert "android.permission.RECORD_AUDIO" in box["granted"]
    assert box["appops"]["WRITE_SETTINGS"] == "allow"
    assert "android.permission.RECORD_AUDIO" not in box["pm_revoke_calls"]
    assert ("WRITE_SETTINGS", "deny") not in box["appops_set_calls"]


def test_partial_grant_failure_rolls_back_newly_granted_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("catdroid.sdk._perm.time.sleep", lambda _s: None)
    sess, box = _make_lease_session(
        granted=["android.permission.INTERNET", "android.permission.RECORD_AUDIO"],
        shell_denied_revoke=True,  # Even L2 self-kill rollback works!
        fail_grants={"android.permission.READ_CONTACTS"},
    )

    # Existing lease holds SYSTEM_ALERT_WINDOW; rollback must NOT revoke it
    existing = sess.perm_lease_acquire(["SYSTEM_ALERT_WINDOW"])
    assert existing["outcome"] == "allowed"

    # Attempt to acquire CAMERA (succeeds) + WRITE_SETTINGS (succeeds) + SYSTEM_ALERT_WINDOW (held)
    # + RECORD_AUDIO (preexisting) + READ_CONTACTS (fails)
    failed = sess.perm_lease_acquire(
        ["CAMERA", "WRITE_SETTINGS", "SYSTEM_ALERT_WINDOW", "RECORD_AUDIO", "READ_CONTACTS"]
    )
    assert failed["ok"] is True
    assert failed["outcome"] == "denied"
    assert failed["error"]["code"] == "ERR_LEASE_ACQUIRE_FAILED"
    assert failed["data"]["lease"] is None
    assert failed["data"]["lease_id"] is None
    assert set(failed["data"]["rolled_back"]) == {
        "android.permission.CAMERA",
        "android.permission.WRITE_SETTINGS",
    }
    assert failed["data"]["rollback"]["clean"] is True
    assert failed["data"]["active_lease_count"] == 1

    # Newly granted perms were rolled back
    assert "android.permission.CAMERA" not in box["granted"]
    assert box["appops"]["WRITE_SETTINGS"] == "deny"
    # Existing active lease & preexisting perms survived untouched
    assert box["appops"]["SYSTEM_ALERT_WINDOW"] == "allow"
    assert "android.permission.RECORD_AUDIO" in box["granted"]
    assert box["spawns"] == 0
    assert box["uninstalls"] == 0


def test_presets_and_shell_denied_ui_fallback_or_rollback() -> None:
    # Preset expansion works cleanly
    sess_p, box_p = _make_lease_session()
    res_p = sess_p.perm_lease_acquire(presets=["media"], ttl_s=45.0)
    assert res_p["outcome"] == "allowed"
    assert res_p["data"]["acquired_permissions"] == [
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
    ]
    rel_p = sess_p.perm_lease_release(res_p["data"]["lease_id"])
    assert rel_p["data"]["environment_clean"] is True
    assert "android.permission.CAMERA" not in box_p["granted"]
    assert "android.permission.RECORD_AUDIO" not in box_p["granted"]

    # shell_denied on pm_grant falls back to UI when auto_confirm=True
    sess_ui, box_ui = _make_lease_session(
        serial="SER_UI_FALLBACK",
        shell_denied_grants={"android.permission.CAMERA"},
        ui_grant_allow={"android.permission.CAMERA"},
    )
    res_ui = sess_ui.perm_lease_acquire(["CAMERA"], auto_confirm=True)
    assert res_ui["outcome"] == "allowed"
    assert res_ui["data"]["actions"]["granted_via_ui"] == ["android.permission.CAMERA"]
    assert "android.permission.CAMERA" in box_ui["granted"]
    assert sess_ui.perm_lease_release(res_ui["data"]["lease_id"])["data"]["environment_clean"] is True
    assert "android.permission.CAMERA" not in box_ui["granted"]

    # shell_denied with auto_confirm=False fails and rolls back sibling appop
    sess_no_ui, box_no_ui = _make_lease_session(
        serial="SER_NO_UI_ROLLBACK",
        shell_denied_grants={"android.permission.CAMERA"},
    )
    res_no_ui = sess_no_ui.perm_lease_acquire(
        ["SYSTEM_ALERT_WINDOW", "CAMERA"], auto_confirm=False
    )
    assert res_no_ui["outcome"] == "denied"
    assert res_no_ui["error"]["code"] == "ERR_LEASE_ACQUIRE_FAILED"
    assert res_no_ui["data"]["rolled_back"] == ["android.permission.SYSTEM_ALERT_WINDOW"]
    assert res_no_ui["data"]["rollback"]["clean"] is True
    assert box_no_ui["appops"]["SYSTEM_ALERT_WINDOW"] == "deny"
    assert sess_no_ui.perm_lease_list()["data"]["count"] == 0


def test_l2_self_revoke_on_release_and_low_api_residual(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("catdroid.sdk._perm.time.sleep", lambda _s: None)
    sess37, box37 = _make_lease_session(device_sdk=37, shell_denied_revoke=True)
    acq = sess37.perm_lease_acquire(["CAMERA"])
    rel = sess37.perm_lease_release(acq["data"]["lease_id"])
    assert rel["outcome"] == "allowed"
    assert rel["data"]["revoked"] == ["android.permission.CAMERA"]
    assert rel["data"]["revoked_via_self_kill"] == ["android.permission.CAMERA"]
    assert rel["data"]["environment_clean"] is True
    assert box37["revoke_self_calls"] == [["android.permission.CAMERA"]]
    assert box37["perm_exit_calls"] == 1
    assert box37["spawns"] == 0
    assert box37["uninstalls"] == 0

    # API < 33 with shell_denied cannot self-revoke -> residual_permissions reported
    sess31, _ = _make_lease_session(device_sdk=31, shell_denied_revoke=True)
    acq31 = sess31.perm_lease_acquire(["CAMERA"])
    rel31 = sess31.perm_lease_release(acq31["data"]["lease_id"])
    assert rel31["outcome"] == "denied"
    assert rel31["data"]["environment_clean"] is False
    assert rel31["data"]["residual_permissions"] == ["android.permission.CAMERA"]
    assert rel31["error"]["code"] == "ERR_LEASE_RESIDUAL_PERMISSIONS"


def test_ttl_expiry_renew_list_and_reap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("catdroid.sdk._perm.time.sleep", lambda _s: None)
    clock = {"t": 5000.0}
    monkeypatch.setattr("catdroid.sdk.perm_lease.time.time", lambda: clock["t"])

    sess, box = _make_lease_session(device_sdk=37, shell_denied_revoke=True)
    l1 = sess.perm_lease_acquire(["CAMERA", "READ_CONTACTS"], ttl_s=10.0)
    l1_id = l1["data"]["lease_id"]
    l2 = sess.perm_lease_acquire(["CAMERA"], ttl_s=30.0)
    l2_id = l2["data"]["lease_id"]

    # Renew l2 extends its expiry
    clock["t"] = 5005.0
    ren = sess.perm_lease_renew(l2_id, ttl_s=100.0)
    assert ren["outcome"] == "allowed"
    assert ren["data"]["expires_at"] == pytest.approx(5105.0)
    assert ren["data"]["ttl_s"] == 100.0
    assert ren["data"]["lease"]["expires_at"] == pytest.approx(5105.0)

    # Advance past l1 expiry (5010.0), before l2 expiry (5105.0)
    clock["t"] = 5015.0

    # reap=False inspects without mutating or revoking
    no_reap = sess.perm_lease_list(reap=False)
    assert no_reap["data"]["count"] == 2
    assert no_reap["data"]["reaped_leases"] == []
    by_id = {item["lease_id"]: item for item in no_reap["data"]["leases"]}
    assert by_id[l1_id]["remaining_s"] == 0.0
    assert by_id[l2_id]["remaining_s"] == pytest.approx(90.0)
    assert "android.permission.READ_CONTACTS" in box["granted"]

    # perm_lease_reap() reaps l1, revokes ONLY orphaned READ_CONTACTS via L2 self-kill, keeps CAMERA
    reaped = sess.perm_lease_reap()
    assert reaped["outcome"] == "allowed"
    assert reaped["data"]["reaped_count"] == 1
    assert reaped["data"]["reaped_lease_ids"] == [l1_id]
    assert reaped["data"]["revoked"] == ["android.permission.READ_CONTACTS"]
    assert reaped["data"]["revoked_via_self_kill"] == ["android.permission.READ_CONTACTS"]
    assert reaped["data"]["still_held_by_other_leases"] == ["android.permission.CAMERA"]
    assert reaped["data"]["residual_permissions"] == []
    assert reaped["data"]["environment_clean"] is True
    assert reaped["data"]["active_lease_count"] == 1
    assert "android.permission.READ_CONTACTS" not in box["granted"]
    assert "android.permission.CAMERA" in box["granted"]

    # Renewing expired or unknown lease returns not_found
    ren_exp = sess.perm_lease_renew(l1_id, ttl_s=60.0)
    assert ren_exp["outcome"] == "not_found"
    assert ren_exp["error"]["code"] == "ERR_LEASE_NOT_FOUND"

    # include_expired=True returns both expired l1 and active l2
    all_view = sess.perm_lease_list(include_expired=True, reap=False)
    assert all_view["data"]["count"] == 2
    statuses = {item["lease_id"]: item["status"] for item in all_view["data"]["leases"]}
    assert statuses == {l1_id: "expired", l2_id: "active"}

    # Advance past l2 expiry and trigger auto-reap via perm_lease_list(reap=True)
    clock["t"] = 5200.0
    list_reap = sess.perm_lease_list(reap=True)
    assert list_reap["data"]["count"] == 0
    assert list_reap["data"]["active_lease_count"] == 0
    assert list_reap["data"]["reaped_leases"] == [l2_id]
    assert list_reap["data"]["revoked"] == ["android.permission.CAMERA"]
    assert list_reap["data"]["environment_clean"] is True
    assert "android.permission.CAMERA" not in box["granted"]

    # Releasing a lease that just expired still reaps and revokes its permissions
    l3 = sess.perm_lease_acquire(["RECORD_AUDIO"], ttl_s=5.0)
    l3_id = l3["data"]["lease_id"]
    clock["t"] = 5210.0
    rel_exp = sess.perm_lease_release(l3_id)
    assert rel_exp["outcome"] == "not_found"
    assert rel_exp["data"]["released"] is False
    assert rel_exp["data"]["reaped_leases"] == [l3_id]
    assert rel_exp["data"]["revoked"] == ["android.permission.RECORD_AUDIO"]
    assert "android.permission.RECORD_AUDIO" not in box["granted"]


def test_context_manager_normal_exception_and_acquire_failure() -> None:
    sess, box = _make_lease_session()

    # Normal exit
    ctx = sess.perm_lease(["CAMERA"], ttl_s=60.0, owner="ctx-test")
    assert isinstance(ctx, PermissionLeaseContext)
    with ctx as lease:
        assert lease.lease_id is not None
        assert lease.acquire_result is not None
        assert lease.acquire_result["outcome"] == "allowed"
        assert "android.permission.CAMERA" in box["granted"]
        ren = lease.renew(ttl_s=90.0)
        assert ren["outcome"] == "allowed"
    assert ctx.release_result is not None
    assert ctx.release_result["data"]["environment_clean"] is True
    assert "android.permission.CAMERA" not in box["granted"]
    assert sess.perm_lease_list()["data"]["count"] == 0

    # Exception safety: BOTH runtime + special AppOps revoked even when body raises
    err_ctx = sess.perm_lease(["CAMERA", "SYSTEM_ALERT_WINDOW"], ttl_s=60.0)
    with pytest.raises(RuntimeError, match="boom"):
        with err_ctx as lease:
            assert "android.permission.CAMERA" in box["granted"]
            assert box["appops"]["SYSTEM_ALERT_WINDOW"] == "allow"
            raise RuntimeError("boom")
    assert err_ctx.release_result is not None
    assert err_ctx.release_result["data"]["environment_clean"] is True
    assert "android.permission.CAMERA" not in box["granted"]
    assert box["appops"]["SYSTEM_ALERT_WINDOW"] == "deny"
    assert sess.perm_lease_list()["data"]["count"] == 0

    # Acquisition failure raises ProtocolError after rolling back newly granted perms
    sess_fail, box_fail = _make_lease_session(fail_grants={"android.permission.READ_CONTACTS"})
    with pytest.raises(ProtocolError) as exc_info:
        with sess_fail.perm_lease(["CAMERA", "READ_CONTACTS"]):
            raise AssertionError("body must not execute")
    assert exc_info.value.code == "ERR_LEASE_ACQUIRE_FAILED"
    assert "android.permission.CAMERA" not in box_fail["granted"]
    assert sess_fail.perm_lease_list()["data"]["count"] == 0


def test_scope_isolation_and_perm_reset_clears_only_target_scope() -> None:
    s_main, box_main = _make_lease_session(
        serial="SER_A", user_id=None, pkg="dev.catdroid.agent.universal"
    )
    s_user10, box_u10 = _make_lease_session(
        serial="SER_A", user_id=10, pkg="dev.catdroid.agent.universal"
    )
    s_other_pkg, _ = _make_lease_session(
        serial="SER_A", user_id=None, pkg="dev.catdroid.agent.other"
    )
    s_other_ser, _ = _make_lease_session(
        serial="SER_B", user_id=None, pkg="dev.catdroid.agent.universal"
    )

    l_main = s_main.perm_lease_acquire(["CAMERA", "SYSTEM_ALERT_WINDOW"])["data"]["lease_id"]
    l_u10 = s_user10.perm_lease_acquire(["CAMERA"])["data"]["lease_id"]
    l_pkg = s_other_pkg.perm_lease_acquire(["CAMERA"])["data"]["lease_id"]
    l_ser = s_other_ser.perm_lease_acquire(["CAMERA"])["data"]["lease_id"]

    # Cross-scope renew/release must return not_found
    assert s_user10.perm_lease_renew(l_main)["outcome"] == "not_found"
    assert s_other_pkg.perm_lease_release(l_main)["outcome"] == "not_found"
    assert s_other_ser.perm_lease_release(l_main)["outcome"] == "not_found"
    assert s_main.perm_lease_list()["data"]["count"] == 1

    # perm_reset() revokes dangerous+appops AND clears ONLY s_main's active leases
    reset_res = s_main.perm_reset()
    assert reset_res["outcome"] == "allowed"
    assert reset_res["data"]["environment_clean"] is True
    assert reset_res["data"]["cleared_lease_ids"] == [l_main]
    assert "android.permission.CAMERA" not in box_main["granted"]
    assert box_main["appops"]["SYSTEM_ALERT_WINDOW"] == "deny"
    assert s_main.perm_lease_list()["data"]["count"] == 0

    # Other scopes remain completely unaffected
    assert s_user10.perm_lease_list()["data"]["leases"][0]["lease_id"] == l_u10
    assert s_other_pkg.perm_lease_list()["data"]["leases"][0]["lease_id"] == l_pkg
    assert s_other_ser.perm_lease_list()["data"]["leases"][0]["lease_id"] == l_ser
    assert "android.permission.CAMERA" in box_u10["granted"]


def test_multithread_and_cross_process_flock_concurrency(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lease_file = tmp_path / "concurrent_leases.json"
    monkeypatch.setenv("CATDROID_PERM_LEASE_FILE", str(lease_file))

    sess, box = _make_lease_session()
    errors: list[BaseException] = []
    acquired_ids: list[str] = []
    ids_lock = threading.Lock()

    def _worker(idx: int) -> None:
        try:
            res = sess.perm_lease_acquire(
                ["CAMERA", "READ_CONTACTS"] if idx % 2 == 0 else ["CAMERA"],
                ttl_s=60.0,
                owner=f"worker-{idx}",
            )
            assert res["outcome"] == "allowed"
            lid = res["data"]["lease_id"]
            with ids_lock:
                acquired_ids.append(lid)
            time.sleep(0.01)
            rel = sess.perm_lease_release(lid)
            assert rel["outcome"] == "allowed"
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert len(acquired_ids) == 8
    assert sess.perm_lease_list()["data"]["count"] == 0
    assert "android.permission.CAMERA" not in box["granted"]
    assert "android.permission.READ_CONTACTS" not in box["granted"]
    # Store file is valid JSON after concurrent atomic writes
    raw = json.loads(lease_file.read_text(encoding="utf-8"))
    assert raw["version"] == 1
    assert len(raw["leases"]) == 8

    # Cross-process flock exclusion check
    lock_file = perm_lease.lease_lock_path(lease_file)
    child_code = (
        "import fcntl, sys, time; "
        f"fh = open({str(lock_file)!r}, 'a+'); "
        "fcntl.flock(fh.fileno(), fcntl.LOCK_EX); "
        "print('LOCKED', flush=True); "
        "time.sleep(0.25); "
        "fcntl.flock(fh.fileno(), fcntl.LOCK_UN); "
        "fh.close()"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", child_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline().strip()
        assert ready_line == "LOCKED"
        t0 = time.monotonic()
        with perm_lease.locked_lease_file(lease_file):
            elapsed = time.monotonic() - t0
        assert elapsed >= 0.18
    finally:
        proc.wait(timeout=5.0)
