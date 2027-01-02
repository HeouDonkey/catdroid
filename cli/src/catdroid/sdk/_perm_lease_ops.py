"""Zero-reinstall Permission Lease orchestration: refcounted acquire, release, renew, list, reap.

Separated from ``sdk/_perm.py`` so TTL-backed lease lifecycle logic (cross-process locking via
``sdk/perm_lease.py``, reference-counted revocation of orphaned permissions, and partial-grant
rollback) can evolve independently of raw ``pm``/AppOps mechanics.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from catdroid.sdk._perm_runtime import _empty_revoke_actions, _is_perm_active_in_live

if TYPE_CHECKING:  # pragma: no cover - import-time only for static type checkers
    from catdroid.sdk.perm_lease import PermissionLeaseContext


class _PermLeaseMixin:
    """High-level TTL-backed, reference-counted zero-reinstall Permission Lease operations."""

    def _lease_scope(self) -> tuple[str, int | None, str]:
        from catdroid.sdk import perm_lease as _perm_lease

        return (
            self.serial,
            _perm_lease.normalize_user_id(getattr(self, "user_id", None)),
            self.pkg,
        )

    def _read_live_perm_state_with_retry(self, *, retries: int = 1) -> dict[str, Any]:
        """Read live probe permission state, retrying once on transient post-revoke restarts."""
        import catdroid.sdk.session as _session_mod
        from catdroid.core.errors import AdbError

        attempts = max(1, int(retries) + 1)
        for attempt in range(attempts):
            try:
                return self._read_live_perm_state()
            except (AdbError, _session_mod.ProtocolError):
                if attempt + 1 >= attempts:
                    raise
                close_fn = getattr(getattr(self, "agent", None), "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass
                time.sleep(0.3)
        raise AssertionError("unreachable")

    def _commit_lease_status_updates(
        self,
        store_path: Path,
        *,
        expired_ids: list[str] | tuple[str, ...] = (),
        released_ids: list[str] | tuple[str, ...] = (),
    ) -> None:
        from catdroid.sdk import perm_lease as _perm_lease

        if not expired_ids and not released_ids:
            return
        with _perm_lease.locked_lease_file(store_path):
            fresh_store = _perm_lease.load_store(store_path)
            leases_map = fresh_store.setdefault("leases", {})
            for lid in expired_ids:
                entry = leases_map.get(lid)
                if isinstance(entry, dict):
                    entry["status"] = "expired"
            for lid in released_ids:
                entry = leases_map.get(lid)
                if isinstance(entry, dict):
                    entry["status"] = "released"
            _perm_lease.prune_historical_leases(fresh_store)
            _perm_lease.save_store_atomic(fresh_store, store_path)

    def _finalize_lease_revocations_locked(
        self,
        *,
        store_path: Path,
        candidate_perms: list[str],
        remaining_active: list[dict[str, Any]],
        expired_ids: list[str] | tuple[str, ...] = (),
        released_ids: list[str] | tuple[str, ...] = (),
        always_read_live_if_installed: bool = False,
    ) -> dict[str, Any]:
        from catdroid.sdk import perm_lease as _perm_lease

        still_held_runtime, still_held_appops = _perm_lease.held_permissions_for_leases(
            remaining_active
        )
        still_held_all = still_held_runtime | still_held_appops
        orphaned_perms = [p for p in candidate_perms if p not in still_held_all]
        still_held_by_other = [p for p in candidate_perms if p in still_held_all]

        actions = _empty_revoke_actions()
        residual_permissions: list[str] = []
        final_live: dict[str, Any] | None = None
        installed = bool(self.adb.is_package_installed(self.pkg))

        if orphaned_perms and installed:
            live = self._read_live_perm_state()
            actions = self._apply_runtime_revokes(
                orphaned_perms,
                declared_set=set(live["declared"]),
                device_sdk=live.get("device_sdk_int"),
                old_pid=live.get("pid"),
            )
            self._commit_lease_status_updates(
                store_path, expired_ids=expired_ids, released_ids=released_ids
            )
            final_live = self._read_live_perm_state_with_retry(retries=1)
            residual_permissions = [
                p for p in orphaned_perms if _is_perm_active_in_live(p, final_live)
            ]
        else:
            self._commit_lease_status_updates(
                store_path, expired_ids=expired_ids, released_ids=released_ids
            )
            if always_read_live_if_installed and installed:
                final_live = self._read_live_perm_state_with_retry(retries=1)

        environment_clean = not residual_permissions
        return {
            "orphaned_permissions": orphaned_perms,
            "still_held_by_other_leases": still_held_by_other,
            "revoked": list(actions.get("revoked") or []),
            "revoked_via_self_kill": list(actions.get("revoked_via_self_kill") or []),
            "appops_denied": list(actions.get("appops_denied") or []),
            "residual_permissions": residual_permissions,
            "environment_clean": environment_clean,
            "actions": actions,
            "final_live": final_live,
            "probe_installed": installed,
        }

    def _reap_expired_in_locked_store(
        self,
        store_path: Path,
        *,
        now_ts: float,
    ) -> dict[str, Any]:
        from catdroid.sdk import perm_lease as _perm_lease

        serial, user_id, pkg = self._lease_scope()
        with _perm_lease.locked_lease_file(store_path):
            store = _perm_lease.load_store(store_path)
            expired = _perm_lease.mark_expired_in_scope(
                store,
                serial=serial,
                user_id=user_id,
                package_name=pkg,
                now=now_ts,
            )
            remaining_active = _perm_lease.active_leases_for_scope(
                store, serial=serial, user_id=user_id, package_name=pkg
            )
        if not expired:
            return {
                "reaped_count": 0,
                "reaped_lease_ids": [],
                "orphaned_permissions": [],
                "still_held_by_other_leases": [],
                "revoked": [],
                "revoked_via_self_kill": [],
                "appops_denied": [],
                "residual_permissions": [],
                "environment_clean": True,
                "active_lease_count": len(remaining_active),
                "actions": _empty_revoke_actions(),
                "final_live": None,
            }

        expired_ids = [str(item["lease_id"]) for item in expired]
        candidate_perms = _perm_lease.collected_acquired_for_leases(expired)
        rev_info = self._finalize_lease_revocations_locked(
            store_path=store_path,
            candidate_perms=candidate_perms,
            remaining_active=remaining_active,
            expired_ids=expired_ids,
        )
        return {
            "reaped_count": len(expired),
            "reaped_lease_ids": expired_ids,
            "orphaned_permissions": rev_info["orphaned_permissions"],
            "still_held_by_other_leases": rev_info["still_held_by_other_leases"],
            "revoked": rev_info["revoked"],
            "revoked_via_self_kill": rev_info["revoked_via_self_kill"],
            "appops_denied": rev_info["appops_denied"],
            "residual_permissions": rev_info["residual_permissions"],
            "environment_clean": rev_info["environment_clean"],
            "active_lease_count": len(remaining_active),
            "actions": rev_info["actions"],
            "final_live": rev_info["final_live"],
        }

    def perm_lease_acquire(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        ttl_s: float = 120.0,
        owner: str | None = None,
        reason: str | None = None,
        auto_confirm: bool = True,
        auto_morph: bool = False,
        install_timeout: float = 35.0,
    ) -> dict[str, Any]:
        """Acquire a refcounted, TTL-bounded zero-reinstall permission lease."""
        import catdroid.sdk.session as _session_mod
        from catdroid.sdk import perm_lease as _perm_lease

        t0 = time.monotonic()
        validated_ttl = _perm_lease.validate_ttl_s(ttl_s)
        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()

        target_perms = _session_mod.resolve_permissions(perms, presets)
        if not target_perms:
            raise ValueError("Specify at least one permission or preset to lease")

        serial, user_id, pkg = self._lease_scope()
        with _perm_lease.locked_lease_scope(serial, user_id, pkg) as store_path:
            reap_info = self._reap_expired_in_locked_store(
                store_path, now_ts=_perm_lease.current_timestamp()
            )
            reaped_ids = list(reap_info["reaped_lease_ids"])

            morphed = False
            added_to_manifest: list[str] = []
            spawn_install: dict[str, Any] | None = None

            if not self.adb.is_package_installed(self.pkg):
                self._ensure_auto_morph_allowed(
                    auto_morph=auto_morph,
                    missing_permissions=list(target_perms),
                    reason_kind="not_installed",
                )
                spec = self._load_or_infer_manifest_spec([])
                spec.permissions = _session_mod.resolve_permissions(
                    [*spec.permissions, *target_perms]
                )
                spawn_res = self.spawn(
                    spec,
                    alias=self.alias,
                    grant_permissions=False,
                    auto_confirm=auto_confirm,
                    reinstall_on_conflict=True,
                    install_timeout=install_timeout,
                )
                morphed = True
                added_to_manifest = list(target_perms)
                spawn_install = spawn_res.get("install")
                live = self._read_live_perm_state()
            else:
                live = self._read_live_perm_state()
                declared_set = set(live["declared"])
                missing_in_manifest = [p for p in target_perms if p not in declared_set]
                if missing_in_manifest:
                    self._ensure_auto_morph_allowed(
                        auto_morph=auto_morph,
                        missing_permissions=missing_in_manifest,
                        reason_kind="undeclared",
                        declared=live["declared"],
                    )
                    spec = self._load_or_infer_manifest_spec(live["declared"])
                    spec.permissions = _session_mod.resolve_permissions(
                        [*spec.permissions, *missing_in_manifest]
                    )
                    spawn_res = self.spawn(
                        spec,
                        alias=self.alias,
                        grant_permissions=False,
                        auto_confirm=auto_confirm,
                        reinstall_on_conflict=True,
                        install_timeout=install_timeout,
                    )
                    morphed = True
                    added_to_manifest = missing_in_manifest
                    spawn_install = spawn_res.get("install")
                    live = self._read_live_perm_state()

            with _perm_lease.locked_lease_file(store_path):
                store = _perm_lease.load_store(store_path)
                active_leases = _perm_lease.active_leases_for_scope(
                    store, serial=serial, user_id=user_id, package_name=pkg
                )
            active_held_runtime, active_held_appops = _perm_lease.held_permissions_for_leases(
                active_leases
            )

            live_granted = set(live["granted"])
            live_appops_allowed = set(live["appops_allowed"])
            special_eff = live.get("special_permissions_effective")
            if isinstance(special_eff, dict):
                for perm_key, eff in special_eff.items():
                    if eff is True and _session_mod.appop_for_permission(str(perm_key)) is not None:
                        live_appops_allowed.add(str(perm_key))

            acquired_permissions: list[str] = []
            acquired_appops: list[str] = []
            preexisting_permissions: list[str] = []
            preexisting_appops: list[str] = []
            to_grant: list[str] = []
            skipped_already_granted: list[str] = []

            for perm in target_perms:
                if _session_mod.appop_for_permission(perm) is not None:
                    if perm in active_held_appops:
                        acquired_appops.append(perm)
                        if perm not in live_appops_allowed:
                            to_grant.append(perm)
                    elif perm in live_appops_allowed:
                        preexisting_appops.append(perm)
                    else:
                        acquired_appops.append(perm)
                        to_grant.append(perm)
                else:
                    if perm in active_held_runtime:
                        acquired_permissions.append(perm)
                        if perm not in live_granted:
                            to_grant.append(perm)
                        else:
                            skipped_already_granted.append(perm)
                    elif perm in live_granted:
                        preexisting_permissions.append(perm)
                        skipped_already_granted.append(perm)
                    else:
                        acquired_permissions.append(perm)
                        to_grant.append(perm)

            if to_grant:
                actions = self._apply_runtime_grants(
                    to_grant,
                    live_granted,
                    auto_confirm=auto_confirm,
                )
                if skipped_already_granted:
                    actions["already_granted"] = list(
                        dict.fromkeys([*skipped_already_granted, *actions["already_granted"]])
                    )
            else:
                actions = {
                    "granted": [],
                    "granted_via_ui": [],
                    "already_granted": list(skipped_already_granted),
                    "appops_allowed": [],
                    "ui_fallback_steps": [],
                    "failed": [],
                }

            if actions["failed"]:
                newly_granted_runtime = [
                    str(p) for p in (actions.get("granted") or []) if str(p) not in active_held_runtime
                ]
                newly_allowed_appops = [
                    str(item["permission"])
                    for item in (actions.get("appops_allowed") or [])
                    if isinstance(item, dict)
                    and item.get("permission")
                    and str(item["permission"]) not in active_held_appops
                ]
                rollback_targets = list(
                    dict.fromkeys([*newly_granted_runtime, *newly_allowed_appops])
                )
                rollback_actions = (
                    self._apply_runtime_revokes(
                        rollback_targets,
                        declared_set=set(live["declared"]),
                        device_sdk=live.get("device_sdk_int"),
                        old_pid=live.get("pid"),
                    )
                    if rollback_targets
                    else _empty_revoke_actions()
                )
                final_live = self._read_live_perm_state_with_retry(retries=1)
                rollback_residual = [
                    p for p in rollback_targets if _is_perm_active_in_live(p, final_live)
                ]
                rollback_clean = not rollback_residual
                failed_names = [
                    str(item.get("permission") or item)
                    for item in actions["failed"]
                    if isinstance(item, dict)
                ]
                return {
                    "ok": True,
                    "outcome": "denied",
                    "serial": self.serial,
                    "alias": self.alias,
                    "package_name": self.pkg,
                    "epoch": final_live["epoch"],
                    "pid": final_live["pid"],
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                    "data": {
                        "lease": None,
                        "lease_id": None,
                        "expires_at": None,
                        "ttl_s": validated_ttl,
                        "acquired_permissions": [],
                        "acquired_appops": [],
                        "preexisting_permissions": preexisting_permissions,
                        "preexisting_appops": preexisting_appops,
                        "morphed": morphed,
                        "added_to_manifest": added_to_manifest,
                        **({"install": spawn_install} if spawn_install is not None else {}),
                        "actions": actions,
                        "rolled_back": rollback_targets,
                        "rollback": {
                            **rollback_actions,
                            "targets": rollback_targets,
                            "residual_permissions": rollback_residual,
                            "clean": rollback_clean,
                        },
                        "reaped_leases": reaped_ids,
                        "active_lease_count": len(active_leases),
                        "declared": final_live["declared"],
                        "granted": final_live["granted"],
                        "denied": final_live["denied"],
                        "appops_allowed": final_live["appops_allowed"],
                        "special_permissions_effective": final_live.get(
                            "special_permissions_effective", {}
                        ),
                    },
                    "error": {
                        "code": "ERR_LEASE_ACQUIRE_FAILED",
                        "message": (
                            f"Failed to acquire lease permissions on {self.pkg}: "
                            f"{', '.join(failed_names) or 'grant failed'}"
                        ),
                        "details": {
                            "failed": actions["failed"],
                            "rolled_back": rollback_targets,
                            "rollback_clean": rollback_clean,
                            "rollback_residual": rollback_residual,
                        },
                    },
                }

            now_ts = _perm_lease.current_timestamp()
            lease_id = _perm_lease.generate_lease_id()
            lease: dict[str, Any] = {
                "lease_id": lease_id,
                "serial": serial,
                "user_id": user_id,
                "package_name": pkg,
                "alias": self.alias,
                "owner": owner,
                "reason": reason,
                "requested_permissions": list(target_perms),
                "acquired_permissions": list(acquired_permissions),
                "acquired_appops": list(acquired_appops),
                "preexisting_permissions": list(preexisting_permissions),
                "preexisting_appops": list(preexisting_appops),
                "created_at": now_ts,
                "expires_at": now_ts + validated_ttl,
                "ttl_s": validated_ttl,
                "status": "active",
            }
            with _perm_lease.locked_lease_file(store_path):
                fresh_store = _perm_lease.load_store(store_path)
                fresh_store.setdefault("leases", {})[lease_id] = lease
                _perm_lease.prune_historical_leases(fresh_store)
                _perm_lease.save_store_atomic(fresh_store, store_path)
                active_count = len(
                    _perm_lease.active_leases_for_scope(
                        fresh_store, serial=serial, user_id=user_id, package_name=pkg
                    )
                )
            final_live = self._read_live_perm_state_with_retry(retries=1)

        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": final_live["epoch"],
            "pid": final_live["pid"],
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "lease": dict(lease),
                "lease_id": lease_id,
                "expires_at": lease["expires_at"],
                "ttl_s": validated_ttl,
                "acquired_permissions": list(acquired_permissions),
                "acquired_appops": list(acquired_appops),
                "preexisting_permissions": list(preexisting_permissions),
                "preexisting_appops": list(preexisting_appops),
                "morphed": morphed,
                "added_to_manifest": added_to_manifest,
                **({"install": spawn_install} if spawn_install is not None else {}),
                "actions": actions,
                "reaped_leases": reaped_ids,
                "active_lease_count": active_count,
                "declared": final_live["declared"],
                "granted": final_live["granted"],
                "denied": final_live["denied"],
                "appops_allowed": final_live["appops_allowed"],
                "special_permissions_effective": final_live.get(
                    "special_permissions_effective", {}
                ),
            },
            "error": None,
        }

    def perm_lease_release(
        self,
        lease_id: str | None = None,
        *,
        release_all: bool = False,
    ) -> dict[str, Any]:
        """Release one active lease (or all active leases for this probe) and revoke orphaned perms."""
        from catdroid.sdk import perm_lease as _perm_lease

        t0 = time.monotonic()
        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()

        clean_lease_id = (lease_id or "").strip() if lease_id is not None else None
        if not release_all and not clean_lease_id:
            raise ValueError("Specify lease_id or release_all=True")

        serial, user_id, pkg = self._lease_scope()
        with _perm_lease.locked_lease_scope(serial, user_id, pkg) as store_path:
            now_ts = _perm_lease.current_timestamp()
            with _perm_lease.locked_lease_file(store_path):
                store = _perm_lease.load_store(store_path)
                expired = _perm_lease.mark_expired_in_scope(
                    store, serial=serial, user_id=user_id, package_name=pkg, now=now_ts
                )
                active_now = _perm_lease.active_leases_for_scope(
                    store, serial=serial, user_id=user_id, package_name=pkg
                )
            reaped_ids = [str(item["lease_id"]) for item in expired]

            if not release_all:
                target = next(
                    (item for item in active_now if item.get("lease_id") == clean_lease_id),
                    None,
                )
                if target is None:
                    candidate_from_reaped = _perm_lease.collected_acquired_for_leases(expired)
                    rev_info = self._finalize_lease_revocations_locked(
                        store_path=store_path,
                        candidate_perms=candidate_from_reaped,
                        remaining_active=active_now,
                        expired_ids=reaped_ids,
                    )
                    final_live = rev_info["final_live"]
                    return {
                        "ok": True,
                        "outcome": "not_found",
                        "serial": self.serial,
                        "alias": self.alias,
                        "package_name": self.pkg,
                        **(
                            {"epoch": final_live["epoch"], "pid": final_live["pid"]}
                            if isinstance(final_live, dict)
                            else {}
                        ),
                        "duration_ms": int((time.monotonic() - t0) * 1000),
                        "data": {
                            "lease": None,
                            "lease_id": clean_lease_id,
                            "released": False,
                            "released_count": 0,
                            "released_lease_ids": [],
                            "reaped_leases": reaped_ids,
                            "orphaned_permissions": rev_info["orphaned_permissions"],
                            "revoked": rev_info["revoked"],
                            "revoked_via_self_kill": rev_info["revoked_via_self_kill"],
                            "appops_denied": rev_info["appops_denied"],
                            "residual_permissions": rev_info["residual_permissions"],
                            "still_held_by_other_leases": rev_info["still_held_by_other_leases"],
                            "environment_clean": rev_info["environment_clean"],
                            "active_lease_count": len(active_now),
                        },
                        "error": {
                            "code": "ERR_LEASE_NOT_FOUND",
                            "message": (
                                f"Active permission lease {clean_lease_id!r} not found "
                                f"for {self.pkg} on {self.serial}"
                            ),
                            "details": {
                                "lease_id": clean_lease_id,
                                "package_name": self.pkg,
                                "serial": self.serial,
                            },
                        },
                    }
                target["status"] = "released"
                released_leases = [target]
            else:
                released_leases = list(active_now)
                for item in released_leases:
                    item["status"] = "released"

            released_ids = [str(item["lease_id"]) for item in released_leases]
            released_id_set = set(released_ids)
            remaining_active = [
                item for item in active_now if str(item.get("lease_id")) not in released_id_set
            ]
            candidate_perms = _perm_lease.collected_acquired_for_leases(
                [*released_leases, *expired]
            )
            rev_info = self._finalize_lease_revocations_locked(
                store_path=store_path,
                candidate_perms=candidate_perms,
                remaining_active=remaining_active,
                expired_ids=reaped_ids,
                released_ids=released_ids,
                always_read_live_if_installed=True,
            )

        final_live = rev_info["final_live"]
        environment_clean = bool(rev_info["environment_clean"])
        residual_permissions = list(rev_info["residual_permissions"])
        actions = rev_info["actions"]
        error_obj: dict[str, Any] | None = None
        if not environment_clean:
            error_obj = {
                "code": "ERR_LEASE_RESIDUAL_PERMISSIONS",
                "message": (
                    f"Residual permissions remained granted after lease release on {self.pkg}: "
                    f"{', '.join(residual_permissions)}"
                ),
                "details": {"residual_permissions": residual_permissions},
            }

        return {
            "ok": True,
            "outcome": "allowed" if environment_clean else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            **(
                {"epoch": final_live["epoch"], "pid": final_live["pid"]}
                if isinstance(final_live, dict)
                else {}
            ),
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "lease": dict(released_leases[0]) if (not release_all and released_leases) else None,
                "lease_id": None if release_all else clean_lease_id,
                "released": bool(released_leases),
                "released_count": len(released_ids),
                "released_lease_ids": released_ids,
                "reaped_leases": reaped_ids,
                "orphaned_permissions": rev_info["orphaned_permissions"],
                "revoked": rev_info["revoked"],
                "revoked_via_self_kill": rev_info["revoked_via_self_kill"],
                "appops_denied": rev_info["appops_denied"],
                "actions": actions,
                "residual_permissions": residual_permissions,
                "still_held_by_other_leases": rev_info["still_held_by_other_leases"],
                "environment_clean": environment_clean,
                "active_lease_count": len(remaining_active),
                "declared": list(final_live["declared"]) if isinstance(final_live, dict) else [],
                "granted": list(final_live["granted"]) if isinstance(final_live, dict) else [],
                "denied": list(final_live["denied"]) if isinstance(final_live, dict) else [],
                "appops_allowed": (
                    list(final_live["appops_allowed"]) if isinstance(final_live, dict) else []
                ),
                "special_permissions_effective": (
                    dict(final_live.get("special_permissions_effective") or {})
                    if isinstance(final_live, dict)
                    else {}
                ),
                **({"self_revoke": actions["self_revoke"]} if "self_revoke" in actions else {}),
            },
            "error": error_obj,
        }

    def perm_lease_renew(
        self,
        lease_id: str,
        *,
        ttl_s: float = 120.0,
    ) -> dict[str, Any]:
        """Extend the TTL of an active permission lease."""
        from catdroid.sdk import perm_lease as _perm_lease

        t0 = time.monotonic()
        validated_ttl = _perm_lease.validate_ttl_s(ttl_s)
        clean_lease_id = (lease_id or "").strip()
        if not clean_lease_id:
            raise ValueError("lease_id is required to renew a permission lease")

        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()

        serial, user_id, pkg = self._lease_scope()
        with _perm_lease.locked_lease_scope(serial, user_id, pkg) as store_path:
            reap_info = self._reap_expired_in_locked_store(
                store_path, now_ts=_perm_lease.current_timestamp()
            )
            with _perm_lease.locked_lease_file(store_path):
                store = _perm_lease.load_store(store_path)
                active_now = _perm_lease.active_leases_for_scope(
                    store, serial=serial, user_id=user_id, package_name=pkg
                )
                target = next(
                    (item for item in active_now if item.get("lease_id") == clean_lease_id),
                    None,
                )
                if target is None:
                    active_count = len(active_now)
                    updated_lease = None
                else:
                    now_ts = _perm_lease.current_timestamp()
                    target["ttl_s"] = validated_ttl
                    target["expires_at"] = now_ts + validated_ttl
                    _perm_lease.save_store_atomic(store, store_path)
                    updated_lease = _perm_lease.annotate_lease(target, now=now_ts)
                    active_count = len(active_now)

        if updated_lease is None:
            return {
                "ok": True,
                "outcome": "not_found",
                "serial": self.serial,
                "alias": self.alias,
                "package_name": self.pkg,
                "duration_ms": int((time.monotonic() - t0) * 1000),
                "data": {
                    "lease": None,
                    "lease_id": clean_lease_id,
                    "reaped_leases": list(reap_info["reaped_lease_ids"]),
                    "active_lease_count": active_count,
                },
                "error": {
                    "code": "ERR_LEASE_NOT_FOUND",
                    "message": (
                        f"Active permission lease {clean_lease_id!r} not found "
                        f"for {self.pkg} on {self.serial}"
                    ),
                    "details": {
                        "lease_id": clean_lease_id,
                        "package_name": self.pkg,
                        "serial": self.serial,
                    },
                },
            }

        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "lease": updated_lease,
                "lease_id": clean_lease_id,
                "expires_at": updated_lease["expires_at"],
                "ttl_s": validated_ttl,
                "remaining_s": updated_lease["remaining_s"],
                "reaped_leases": list(reap_info["reaped_lease_ids"]),
                "active_lease_count": active_count,
            },
            "error": None,
        }

    def perm_lease_list(
        self,
        *,
        include_expired: bool = False,
        reap: bool = True,
    ) -> dict[str, Any]:
        """List permission leases for this probe, optionally reaping expired ones first."""
        from catdroid.sdk import perm_lease as _perm_lease

        t0 = time.monotonic()
        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()

        serial, user_id, pkg = self._lease_scope()
        if reap:
            with _perm_lease.locked_lease_scope(serial, user_id, pkg) as store_path:
                reap_info = self._reap_expired_in_locked_store(
                    store_path, now_ts=_perm_lease.current_timestamp()
                )
                with _perm_lease.locked_lease_file(store_path):
                    store = _perm_lease.load_store(store_path)
        else:
            reap_info = {
                "reaped_count": 0,
                "reaped_lease_ids": [],
                "revoked": [],
                "revoked_via_self_kill": [],
                "appops_denied": [],
                "residual_permissions": [],
                "environment_clean": True,
            }
            with _perm_lease.locked_lease_file() as store_path:
                store = _perm_lease.load_store(store_path)

        now_view = _perm_lease.current_timestamp()
        if include_expired:
            raw_leases = _perm_lease.all_leases_for_scope(
                store, serial=serial, user_id=user_id, package_name=pkg
            )
        else:
            raw_leases = _perm_lease.active_leases_for_scope(
                store, serial=serial, user_id=user_id, package_name=pkg
            )
        annotated = [_perm_lease.annotate_lease(item, now=now_view) for item in raw_leases]
        active_count = len(
            _perm_lease.active_leases_for_scope(
                store, serial=serial, user_id=user_id, package_name=pkg
            )
        )

        environment_clean = bool(reap_info["environment_clean"])
        residual_permissions = list(reap_info["residual_permissions"])
        error_obj: dict[str, Any] | None = None
        if not environment_clean:
            error_obj = {
                "code": "ERR_LEASE_RESIDUAL_PERMISSIONS",
                "message": (
                    f"Residual permissions remained granted after reaping expired leases on {self.pkg}: "
                    f"{', '.join(residual_permissions)}"
                ),
                "details": {"residual_permissions": residual_permissions},
            }

        return {
            "ok": True,
            "outcome": "allowed" if environment_clean else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "leases": annotated,
                "count": len(annotated),
                "active_lease_count": active_count,
                "reaped_leases": list(reap_info["reaped_lease_ids"]),
                "revoked": list(reap_info["revoked"]),
                "revoked_via_self_kill": list(reap_info["revoked_via_self_kill"]),
                "appops_denied": list(reap_info["appops_denied"]),
                "residual_permissions": residual_permissions,
                "environment_clean": environment_clean,
            },
            "error": error_obj,
        }

    def perm_lease_reap(self) -> dict[str, Any]:
        """Reap all expired leases for this probe and revoke orphaned permissions without reinstall."""
        from catdroid.sdk import perm_lease as _perm_lease

        t0 = time.monotonic()
        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()

        serial, user_id, pkg = self._lease_scope()
        with _perm_lease.locked_lease_scope(serial, user_id, pkg) as store_path:
            reap_info = self._reap_expired_in_locked_store(
                store_path, now_ts=_perm_lease.current_timestamp()
            )

        final_live = reap_info.get("final_live")
        environment_clean = bool(reap_info["environment_clean"])
        residual_permissions = list(reap_info["residual_permissions"])
        error_obj: dict[str, Any] | None = None
        if not environment_clean:
            error_obj = {
                "code": "ERR_LEASE_RESIDUAL_PERMISSIONS",
                "message": (
                    f"Residual permissions remained granted after reaping expired leases on {self.pkg}: "
                    f"{', '.join(residual_permissions)}"
                ),
                "details": {"residual_permissions": residual_permissions},
            }

        data: dict[str, Any] = {
            "reaped_count": int(reap_info["reaped_count"]),
            "reaped_lease_ids": list(reap_info["reaped_lease_ids"]),
            "orphaned_permissions": list(reap_info["orphaned_permissions"]),
            "still_held_by_other_leases": list(reap_info["still_held_by_other_leases"]),
            "revoked": list(reap_info["revoked"]),
            "revoked_via_self_kill": list(reap_info["revoked_via_self_kill"]),
            "appops_denied": list(reap_info["appops_denied"]),
            "residual_permissions": residual_permissions,
            "environment_clean": environment_clean,
            "active_lease_count": int(reap_info["active_lease_count"]),
            "actions": reap_info["actions"],
        }
        if isinstance(final_live, dict):
            data.update(
                {
                    "declared": list(final_live["declared"]),
                    "granted": list(final_live["granted"]),
                    "denied": list(final_live["denied"]),
                    "appops_allowed": list(final_live["appops_allowed"]),
                    "special_permissions_effective": dict(
                        final_live.get("special_permissions_effective") or {}
                    ),
                }
            )
        actions = reap_info.get("actions")
        if isinstance(actions, dict) and "self_revoke" in actions:
            data["self_revoke"] = actions["self_revoke"]

        return {
            "ok": True,
            "outcome": "allowed" if environment_clean else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            **(
                {"epoch": final_live["epoch"], "pid": final_live["pid"]}
                if isinstance(final_live, dict)
                else {}
            ),
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": data,
            "error": error_obj,
        }

    def perm_lease(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        ttl_s: float = 120.0,
        owner: str | None = None,
        reason: str | None = None,
        auto_confirm: bool = True,
        auto_morph: bool = False,
        install_timeout: float = 35.0,
    ) -> PermissionLeaseContext:
        """Context manager acquiring a zero-reinstall permission lease and auto-releasing on exit."""
        from catdroid.sdk.perm_lease import PermissionLeaseContext

        return PermissionLeaseContext(
            self,
            perms,
            presets=presets,
            ttl_s=ttl_s,
            owner=owner,
            reason=reason,
            auto_confirm=auto_confirm,
            auto_morph=auto_morph,
            install_timeout=install_timeout,
        )
