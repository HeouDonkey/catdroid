"""High-level probe permission commands: presets, status, reset, grant, revoke, set, and request.

Composes ``_PermRuntimeMixin`` (``_perm_runtime.py``) and ``_PermLeaseMixin`` (``_perm_lease_ops.py``)
into ``_PermMixin`` for ``CatDroidSession``. Prefer ``universal`` probe + zero-reinstall Permission
Leases over ``auto_morph`` reinstalls on retail devices.
"""

from __future__ import annotations

import inspect
import threading
import time
from typing import Any

from catdroid.sdk._perm_lease_ops import _PermLeaseMixin
from catdroid.sdk._perm_runtime import (
    _PermRuntimeMixin,
    _empty_revoke_actions,
    _is_perm_active_in_live,
)

__all__ = [
    "_IMPLICIT_FIXED_RUNTIME_FLAGS",
    "_PermMixin",
    "_empty_revoke_actions",
    "_is_perm_active_in_live",
]

# Runtime permission flags assigned by AOSP PermissionManagerService to OS-enforced or
# implicit split/compatibility grants (e.g. REVOKE_WHEN_REQUESTED on targetSdk < 37) that
# cannot be revoked without morphing AndroidManifest.xml.
_IMPLICIT_FIXED_RUNTIME_FLAGS: frozenset[str] = frozenset(
    {
        "REVOKE_WHEN_REQUESTED",
        "SYSTEM_FIXED",
        "POLICY_FIXED",
        "GRANTED_BY_DEFAULT",
    }
)


def _implicit_fixed_runtime_permissions(adb: Any, pkg: str) -> set[str]:
    """Return runtime permissions bearing OS-enforced/implicit flags that cannot be zero-reinstall revoked."""
    get_rt = getattr(adb, "get_runtime_permissions", None)
    if not callable(get_rt):
        return set()
    try:
        rt_map = get_rt(pkg) or {}
    except Exception:
        return set()
    if not isinstance(rt_map, dict):
        return set()
    fixed: set[str] = set()
    for perm, info in rt_map.items():
        if not isinstance(info, dict):
            continue
        flags = {str(f).strip().upper() for f in (info.get("flags") or []) if str(f).strip()}
        if flags & _IMPLICIT_FIXED_RUNTIME_FLAGS:
            fixed.add(str(perm))
    return fixed


class _PermMixin(_PermLeaseMixin, _PermRuntimeMixin):
    """High-level permission commands composed over runtime primitives and lease orchestration."""

    @staticmethod
    def perm_presets() -> dict[str, Any]:
        """List built-in composable permission presets and special AppOps mappings."""
        import catdroid.sdk.session as _session_mod

        presets = _session_mod.list_permission_presets()
        return {
            "ok": True,
            "outcome": "allowed",
            "data": {
                "presets": presets,
                "special_appops": dict(_session_mod.SPECIAL_PERMISSION_APPOPS),
                "count": len(presets),
            },
            "error": None,
        }

    def perm_reset(self) -> dict[str, Any]:
        """Zero-reinstall reset of all granted dangerous and special AppOps permissions."""
        import catdroid.sdk.session as _session_mod
        from catdroid.sdk import perm_lease as _perm_lease

        t0 = time.monotonic()
        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()
        if not self.adb.is_package_installed(self.pkg):
            raise _session_mod.ProtocolError(
                "ERR_PROBE_NOT_INSTALLED",
                f"Probe package {self.pkg} is not installed on {self.serial}",
                {"package_name": self.pkg, "serial": self.serial},
            )

        serial, user_id, pkg = self._lease_scope()
        with _perm_lease.locked_lease_scope(serial, user_id, pkg) as store_path:
            live = self._read_live_perm_state()
            dangerous_catalog: set[str] = set()
            scan_fn = getattr(self.adb, "list_dangerous_permissions", None)
            if callable(scan_fn):
                try:
                    dangerous_catalog = {str(p) for p in (scan_fn() or [])}
                except Exception:
                    dangerous_catalog = set()

            granted_now = list(live["granted"])
            appops_now = list(live["appops_allowed"])
            implicit_fixed = _implicit_fixed_runtime_permissions(self.adb, self.pkg)
            if dangerous_catalog:
                candidate_runtime = [
                    p
                    for p in granted_now
                    if p in dangerous_catalog
                    and p not in implicit_fixed
                    and _session_mod.appop_for_permission(p) is None
                ]
            else:
                candidate_runtime = [
                    p
                    for p in granted_now
                    if p not in implicit_fixed and _session_mod.appop_for_permission(p) is None
                ]
            targets = list(dict.fromkeys([*candidate_runtime, *appops_now]))
            actions = (
                self._apply_runtime_revokes(
                    targets,
                    declared_set=set(live["declared"]),
                    device_sdk=live.get("device_sdk_int"),
                    old_pid=live.get("pid"),
                )
                if targets
                else _empty_revoke_actions()
            )

            final_live = self._read_live_perm_state_with_retry(retries=1)
            kept_normal_set = set(actions.get("requires_morph") or [])
            kept_implicit = [p for p in final_live["granted"] if p in implicit_fixed]
            if dangerous_catalog:
                residual_dangerous = [
                    p
                    for p in final_live["granted"]
                    if p in dangerous_catalog
                    and p not in implicit_fixed
                    and _session_mod.appop_for_permission(p) is None
                ]
                kept_normal = [
                    p
                    for p in final_live["granted"]
                    if p not in dangerous_catalog and p not in implicit_fixed
                ]
            else:
                residual_dangerous = [
                    p
                    for p in final_live["granted"]
                    if p not in kept_normal_set
                    and p not in implicit_fixed
                    and _session_mod.appop_for_permission(p) is None
                ]
                kept_normal = [
                    p
                    for p in final_live["granted"]
                    if p in kept_normal_set and p not in implicit_fixed
                ]

            residual_appops = list(final_live["appops_allowed"])
            environment_clean = not residual_dangerous and not residual_appops

            with _perm_lease.locked_lease_file(store_path):
                store = _perm_lease.load_store(store_path)
                cleared_lease_ids = _perm_lease.clear_active_in_scope(
                    store,
                    serial=serial,
                    user_id=user_id,
                    package_name=pkg,
                    now=_perm_lease.current_timestamp(),
                )
                if cleared_lease_ids:
                    _perm_lease.prune_historical_leases(store)
                    _perm_lease.save_store_atomic(store, store_path)

        return {
            "ok": True,
            "outcome": "allowed" if environment_clean else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": final_live["epoch"],
            "pid": final_live["pid"],
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "environment_clean": environment_clean,
                "revoked": list(actions.get("revoked") or []),
                "revoked_via_self_kill": list(actions.get("revoked_via_self_kill") or []),
                "appops_denied": list(actions.get("appops_denied") or []),
                "residual_dangerous": residual_dangerous,
                "residual_appops": residual_appops,
                "kept_normal_permissions": kept_normal,
                "kept_implicit_permissions": kept_implicit,
                "cleared_lease_ids": cleared_lease_ids,
                "failed": list(actions.get("failed") or []),
                "declared": final_live["declared"],
                "granted": final_live["granted"],
                "denied": final_live["denied"],
                "appops_allowed": final_live["appops_allowed"],
                "special_permissions_effective": final_live.get("special_permissions_effective", {}),
                **({"self_revoke": actions["self_revoke"]} if "self_revoke" in actions else {}),
            },
            "error": None,
        }

    def perm_status(self) -> dict[str, Any]:
        """Inspect declared, granted, denied, and AppOps permissions of the installed probe."""
        import catdroid.sdk.session as _session_mod

        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()
        if not self.adb.is_package_installed(self.pkg):
            raise _session_mod.ProtocolError(
                "ERR_PROBE_NOT_INSTALLED",
                f"Probe package {self.pkg} is not installed on {self.serial}",
                {"package_name": self.pkg, "serial": self.serial},
            )
        live = self._read_live_perm_state()
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": live["epoch"],
            "pid": live["pid"],
            "data": {
                "package_name": live["package_name"],
                "declared": live["declared"],
                "granted": live["granted"],
                "denied": live["denied"],
                "appops": live["appops"],
                "appops_allowed": live["appops_allowed"],
            },
            "error": None,
        }

    def perm_grant(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        auto_morph: bool = True,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
    ) -> dict[str, Any]:
        """Grant composable permissions/presets, auto-morphing Manifest when undeclared."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()
        target_perms = _session_mod.resolve_permissions(perms, presets)
        if not target_perms:
            raise ValueError("Specify at least one permission or preset to grant")

        morphed = False
        added_to_manifest: list[str] = []
        spawn_install: dict[str, Any] | None = None
        before_declared: set[str] = set()
        morph_spec: ManifestSpec | None = None

        if not self.adb.is_package_installed(self.pkg):
            self._ensure_auto_morph_allowed(
                auto_morph=auto_morph,
                missing_permissions=list(target_perms),
                reason_kind="not_installed",
            )
            spec = self._load_or_infer_manifest_spec([])
            spec.permissions = _session_mod.resolve_permissions([*spec.permissions, *target_perms])
            spawn_res = self.spawn(
                spec,
                alias=self.alias,
                grant_permissions=False,
                auto_confirm=auto_confirm,
                reinstall_on_conflict=True,
                install_timeout=install_timeout,
            )
            morphed = True
            morph_spec = spec
            added_to_manifest = list(target_perms)
            spawn_install = spawn_res.get("install")
            live = self._read_live_perm_state()
        else:
            live = self._read_live_perm_state()
            before_declared = set(live["declared"])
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
                spec.permissions = _session_mod.resolve_permissions([*spec.permissions, *missing_in_manifest])
                spawn_res = self.spawn(
                    spec,
                    alias=self.alias,
                    grant_permissions=False,
                    auto_confirm=auto_confirm,
                    reinstall_on_conflict=True,
                    install_timeout=install_timeout,
                )
                morphed = True
                morph_spec = spec
                added_to_manifest = missing_in_manifest
                spawn_install = spawn_res.get("install")
                live = self._read_live_perm_state()

        actions = self._apply_runtime_grants(
            target_perms,
            set(live["granted"]),
            auto_confirm=auto_confirm,
        )
        final_live = self._read_live_perm_state()
        expected_declared = (
            before_declared | set(morph_spec.permissions)
            if (morphed and morph_spec is not None)
            else before_declared
        )
        # Android may synthesize extra requested permissions at install time (e.g. targets below
        # API 30 implicitly gain ACCESS_LOCAL_NETWORK); surface them instead of hiding the drift.
        auto_added_permissions = [p for p in final_live["declared"] if p not in expected_declared]
        return {
            "ok": True,
            "outcome": "allowed" if not actions["failed"] else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": final_live["epoch"],
            "pid": final_live["pid"],
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "target_permissions": target_perms,
                "morphed": morphed,
                "added_to_manifest": added_to_manifest,
                "auto_added_permissions": auto_added_permissions,
                "actions": actions,
                **({"install": spawn_install} if spawn_install is not None else {}),
                "declared": final_live["declared"],
                "granted": final_live["granted"],
                "denied": final_live["denied"],
                "appops_allowed": final_live["appops_allowed"],
            },
            "error": None,
        }

    def perm_revoke(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        revoke_all: bool = False,
        auto_morph: bool = True,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
    ) -> dict[str, Any]:
        """Revoke runtime/AppOps permissions or strip non-revocable permissions via Manifest morph."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()
        if not self.adb.is_package_installed(self.pkg):
            raise _session_mod.ProtocolError(
                "ERR_PROBE_NOT_INSTALLED",
                f"Probe package {self.pkg} is not installed on {self.serial}",
                {"package_name": self.pkg, "serial": self.serial},
            )

        live = self._read_live_perm_state()
        if revoke_all:
            target_perms = list(dict.fromkeys([*live["granted"], *live["appops_allowed"]]))
            if not target_perms:
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "serial": self.serial,
                    "alias": self.alias,
                    "package_name": self.pkg,
                    "epoch": live["epoch"],
                    "pid": live["pid"],
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                    "data": {
                        "target_permissions": [],
                        "morphed": False,
                        "removed_from_manifest": [],
                        "actions": {
                            "revoked": [],
                            "appops_denied": [],
                            "requires_morph": [],
                            "requires_reinstall": [],
                            "not_requested": [],
                            "failed": [],
                        },
                        "declared": live["declared"],
                        "granted": live["granted"],
                        "denied": live["denied"],
                        "appops_allowed": live["appops_allowed"],
                    },
                    "error": None,
                }
        else:
            target_perms = _session_mod.resolve_permissions(perms, presets)
            if not target_perms:
                raise ValueError("Specify permissions, --preset, or --all to revoke")

        declared_set = set(live["declared"])
        actions = self._apply_runtime_revokes(
            target_perms,
            declared_set=declared_set,
            device_sdk=live.get("device_sdk_int"),
            old_pid=live.get("pid"),
        )

        morphed = False
        removed_from_manifest: list[str] = []
        spawn_install: dict[str, Any] | None = None
        need_clean_reinstall = bool(actions["requires_reinstall"])
        if (actions["requires_morph"] or need_clean_reinstall) and auto_morph:
            morph_perms = list(dict.fromkeys([*actions["requires_morph"], *actions["requires_reinstall"]]))
            self._ensure_auto_morph_allowed(
                auto_morph=True,
                missing_permissions=morph_perms,
                reason_kind="revoke_morph",
                declared=live["declared"],
            )
            target_set = set(target_perms)
            keep_runtime = (
                [
                    p
                    for p in live["granted"]
                    if p not in target_set and _session_mod.appop_for_permission(p) is None
                ]
                if need_clean_reinstall
                else []
            )
            keep_appops = (
                [p for p in live["appops_allowed"] if p not in target_set]
                if need_clean_reinstall
                else []
            )

            strip_set = set(actions["requires_morph"])
            spec = self._load_or_infer_manifest_spec(live["declared"])
            spec.permissions = [p for p in spec.permissions if p not in strip_set]

            if need_clean_reinstall:
                self.adb.uninstall(self.pkg)

            spawn_res = self.spawn(
                spec,
                alias=self.alias,
                grant_permissions=False,
                auto_confirm=auto_confirm,
                reinstall_on_conflict=True,
                install_timeout=install_timeout,
            )
            morphed = True
            removed_from_manifest = list(actions["requires_morph"])
            spawn_install = spawn_res.get("install")
            actions["requires_morph"] = []
            if need_clean_reinstall:
                actions["revoked"].extend(actions["requires_reinstall"])
                actions["requires_reinstall"] = []
                spec_set = set(spec.permissions)
                restore_perms = [p for p in [*keep_runtime, *keep_appops] if p in spec_set]
                if restore_perms:
                    cur_live = self._read_live_perm_state()
                    self._apply_runtime_grants(
                        restore_perms,
                        set(cur_live["granted"]),
                        auto_confirm=auto_confirm,
                    )

        final_live = self._read_live_perm_state()
        still_granted = [
            p for p in target_perms
            if p in set(final_live["granted"]) or p in set(final_live["appops_allowed"])
        ]
        if still_granted:
            self._apply_runtime_revokes(
                still_granted,
                declared_set=set(final_live["declared"]),
                device_sdk=final_live.get("device_sdk_int"),
                old_pid=final_live.get("pid"),
            )
            final_live = self._read_live_perm_state()

        has_blockers = bool(
            actions["requires_morph"] or actions["requires_reinstall"] or actions["failed"]
        )
        return {
            "ok": True,
            "outcome": "allowed" if not has_blockers else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": final_live["epoch"],
            "pid": final_live["pid"],
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "target_permissions": target_perms,
                "morphed": morphed,
                "removed_from_manifest": removed_from_manifest,
                "actions": actions,
                **({"install": spawn_install} if spawn_install is not None else {}),
                "declared": final_live["declared"],
                "granted": final_live["granted"],
                "denied": final_live["denied"],
                "appops_allowed": final_live["appops_allowed"],
            },
            "error": None,
        }

    def perm_set(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        grant: bool = True,
        auto_morph: bool = True,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
    ) -> dict[str, Any]:
        """Declaratively converge the probe onto an exact combination of permissions/presets."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()
        if perms is None and presets is None:
            raise ValueError("Specify permissions or --preset (use --preset zero for none)")
        desired = _session_mod.resolve_permissions(perms, presets)
        desired_set = set(desired)

        morphed = False
        spawn_install: dict[str, Any] | None = None
        before_declared: set[str] = set()
        revoke_actions: dict[str, Any] = {
            "revoked": [],
            "revoked_via_self_kill": [],
            "appops_denied": [],
            "requires_morph": [],
            "requires_reinstall": [],
            "not_requested": [],
            "failed": [],
        }
        grant_actions: dict[str, Any] = {
            "granted": [],
            "granted_via_ui": [],
            "already_granted": [],
            "appops_allowed": [],
            "ui_fallback_steps": [],
            "failed": [],
        }

        if not self.adb.is_package_installed(self.pkg):
            self._ensure_auto_morph_allowed(
                auto_morph=auto_morph,
                missing_permissions=list(desired),
                reason_kind="not_installed",
            )
            spec = self._load_or_infer_manifest_spec([])
            spec.permissions = desired
            spawn_res = self.spawn(
                spec,
                alias=self.alias,
                grant_permissions=False,
                auto_confirm=auto_confirm,
                reinstall_on_conflict=True,
                install_timeout=install_timeout,
            )
            morphed = True
            spawn_install = spawn_res.get("install")
            live = self._read_live_perm_state()
        else:
            live = self._read_live_perm_state()
            before_declared = set(live["declared"])
            declared_set = set(live["declared"])
            need_morph = any(p not in declared_set for p in desired)

            extra_active = [
                p
                for p in dict.fromkeys([*live["granted"], *live["appops_allowed"]])
                if p not in desired_set
            ]
            if extra_active:
                revoke_actions = self._apply_runtime_revokes(
                    extra_active,
                    declared_set=declared_set,
                    device_sdk=live.get("device_sdk_int"),
                    old_pid=live.get("pid"),
                )
                if revoke_actions["requires_morph"] or revoke_actions["requires_reinstall"]:
                    need_morph = True

            if need_morph:
                need_clean_reinstall = bool(revoke_actions.get("requires_reinstall"))
                morph_perms = list(
                    dict.fromkeys(
                        [
                            *[p for p in desired if p not in declared_set],
                            *revoke_actions.get("requires_morph", []),
                            *revoke_actions.get("requires_reinstall", []),
                        ]
                    )
                )
                self._ensure_auto_morph_allowed(
                    auto_morph=auto_morph,
                    missing_permissions=morph_perms,
                    reason_kind="undeclared" if any(p not in declared_set for p in desired) else "revoke_morph",
                    declared=live["declared"],
                )
                spec = self._load_or_infer_manifest_spec(live["declared"])
                spec.permissions = desired
                if need_clean_reinstall:
                    self.adb.uninstall(self.pkg)
                spawn_res = self.spawn(
                    spec,
                    alias=self.alias,
                    grant_permissions=False,
                    auto_confirm=auto_confirm,
                    reinstall_on_conflict=True,
                    install_timeout=install_timeout,
                )
                morphed = True
                spawn_install = spawn_res.get("install")
                revoke_actions["requires_morph"] = []
                if need_clean_reinstall:
                    revoke_actions["revoked"].extend(revoke_actions["requires_reinstall"])
                    revoke_actions["requires_reinstall"] = []
                live = self._read_live_perm_state()

        # Reconcile any lingering grants/appops outside the desired set
        stray_active = [
            p
            for p in dict.fromkeys([*live["granted"], *live["appops_allowed"]])
            if p not in desired_set
        ]
        if stray_active:
            extra_revokes = self._apply_runtime_revokes(
                stray_active, declared_set=set(live["declared"])
            )
            for k in revoke_actions:
                revoke_actions[k].extend(extra_revokes.get(k, []))
            live = self._read_live_perm_state()

        if grant and desired:
            grant_actions = self._apply_runtime_grants(
                desired,
                set(live["granted"]),
                auto_confirm=auto_confirm,
            )
            live = self._read_live_perm_state()

        # Android may synthesize extra requested permissions at install time (e.g. targets below
        # API 30 implicitly gain ACCESS_LOCAL_NETWORK); surface them instead of hiding the drift.
        expected_declared = set(desired) if morphed else before_declared
        auto_added_permissions = [p for p in live["declared"] if p not in expected_declared]
        return {
            "ok": True,
            "outcome": "allowed" if not (revoke_actions["failed"] or grant_actions["failed"]) else "denied",
            "serial": self.serial,
            "alias": self.alias,
            "package_name": self.pkg,
            "epoch": live["epoch"],
            "pid": live["pid"],
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "desired": desired,
                "morphed": morphed,
                "auto_added_permissions": auto_added_permissions,
                "revoke_actions": revoke_actions,
                "grant_actions": grant_actions,
                **({"install": spawn_install} if spawn_install is not None else {}),
                "declared": live["declared"],
                "granted": live["granted"],
                "denied": live["denied"],
                "appops_allowed": live["appops_allowed"],
            },
            "error": None,
        }

    def perm_request(
        self,
        perms: list[str] | None = None,
        *,
        presets: list[str] | None = None,
        auto_morph: bool = True,
        auto_confirm: bool = True,
        timeout_s: float | None = None,
        install_timeout: float = 35.0,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        """Trigger a real on-device Activity.requestPermissions() flow via TrampolineActivity."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        reconcile_default = getattr(self, "_ensure_reconciled_default", None)
        if callable(reconcile_default):
            reconcile_default()
        target_perms = _session_mod.resolve_permissions(perms, presets)
        if not target_perms:
            raise ValueError("Specify at least one permission or preset to request")

        morphed = False
        added_to_manifest: list[str] = []
        if not self.adb.is_package_installed(self.pkg):
            self._ensure_auto_morph_allowed(
                auto_morph=auto_morph,
                missing_permissions=list(target_perms),
                reason_kind="not_installed",
            )
            spec = self._load_or_infer_manifest_spec([])
            spec.permissions = _session_mod.resolve_permissions([*spec.permissions, *target_perms])
            self.spawn(
                spec,
                alias=self.alias,
                grant_permissions=False,
                auto_confirm=auto_confirm,
                reinstall_on_conflict=True,
                install_timeout=install_timeout,
            )
            morphed = True
            added_to_manifest = list(target_perms)
        else:
            live = self._read_live_perm_state()
            declared_set = set(live["declared"])
            missing = [p for p in target_perms if p not in declared_set]
            if missing:
                self._ensure_auto_morph_allowed(
                    auto_morph=auto_morph,
                    missing_permissions=missing,
                    reason_kind="undeclared",
                    declared=live["declared"],
                )
                spec = self._load_or_infer_manifest_spec(live["declared"])
                spec.permissions = _session_mod.resolve_permissions([*spec.permissions, *missing])
                self.spawn(
                    spec,
                    alias=self.alias,
                    grant_permissions=False,
                    auto_confirm=auto_confirm,
                    reinstall_on_conflict=True,
                    install_timeout=install_timeout,
                )
                morphed = True
                added_to_manifest = missing

        await_timeout = timeout_s if timeout_s is not None else max(self.timeout_s, 15.0)
        obs_session = None
        if observe:
            obs_kwargs: dict[str, Any] = {"observe_pkg": observe_pkg}
            if getattr(self, "observe_delay_ms", 0) > 0:
                obs_kwargs["delay_ms"] = self.observe_delay_ms
            if getattr(self, "observe_filters", None):
                obs_kwargs["extra_filters"] = list(self.observe_filters)
            obs_session = _session_mod.ObservationSession(self.adb, **obs_kwargs)
        if obs_session is not None:
            obs_session.__enter__()
        try:
            prep = self.agent.request(
                "perm.prepare",
                {"permissions": target_perms},
                timeout_s=self.timeout_s,
            )
            if not prep.get("ok", False):
                return prep
            launch_id = (prep.get("data") or {}).get("launch_id")
            if not launch_id:
                return prep

            if auto_confirm:
                ensure_fn = getattr(self.adb, "ensure_screen_awake", None)
                if callable(ensure_fn):
                    try:
                        ensure_fn()
                    except Exception:
                        pass

            started = self.adb.start_trampoline(self.pkg, str(launch_id))
            if not started.get("started"):
                try:
                    self.agent.request(
                        "perm.await",
                        {"launch_id": launch_id, "timeout_ms": 1},
                        timeout_s=max(self.timeout_s, 5.0),
                    )
                except Exception:
                    pass
                raw = str(started.get("raw") or "").lower()
                outcome = (
                    "denied"
                    if ("permission denial" in raw or "securityexception" in raw)
                    else "target_exception"
                )
                result: dict[str, Any] = {
                    "id": prep.get("id"),
                    "type": "result",
                    "ok": True,
                    "outcome": outcome,
                    "epoch": prep.get("epoch"),
                    "pid": prep.get("pid"),
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                    "data": {
                        "launch_id": launch_id,
                        "permissions": target_perms,
                        "morphed": morphed,
                        "added_to_manifest": added_to_manifest,
                    },
                    "error": {
                        "code": "ERR_TRAMPOLINE_START_FAILED",
                        "message": started.get("raw") or "am start failed",
                    },
                    "trampoline": started,
                }
                if obs_session is not None:
                    result["observation"] = obs_session.collect()
                return result

            await_box: dict[str, Any] = {}
            tapped_steps: list[dict[str, Any]] = []

            if not auto_confirm:
                await_box["result"] = self.agent.request(
                    "perm.await",
                    {"launch_id": launch_id, "timeout_ms": int(await_timeout * 1000)},
                    timeout_s=await_timeout + 5.0,
                )
            else:
                done_evt = threading.Event()

                def _await_worker() -> None:
                    try:
                        await_box["result"] = self.agent.request(
                            "perm.await",
                            {
                                "launch_id": launch_id,
                                "timeout_ms": int(await_timeout * 1000),
                            },
                            timeout_s=await_timeout + 5.0,
                        )
                    except BaseException as exc:  # noqa: BLE001
                        await_box["exc"] = exc
                    finally:
                        done_evt.set()

                worker = threading.Thread(target=_await_worker, daemon=True)
                worker.start()
                done_evt.wait(0.6)
                deadline = time.monotonic() + await_timeout
                last_tap: tuple[str, str, int, int, float] | None = None
                confirm_fn = _session_mod.try_auto_confirm_once
                confirm_kwargs: dict[str, Any] = {}
                try:
                    sig_params = inspect.signature(confirm_fn).parameters
                    if "allow_generic_xml_fallback" in sig_params:
                        confirm_kwargs["allow_generic_xml_fallback"] = True
                    if "probe_pkg" in sig_params:
                        confirm_kwargs["probe_pkg"] = self.pkg
                except (TypeError, ValueError):
                    pass
                while not done_evt.is_set() and time.monotonic() < deadline and len(tapped_steps) < 10:
                    try:
                        res = confirm_fn(
                            self.adb, kind="permission", last_tap=last_tap, **confirm_kwargs
                        )
                    except Exception:
                        res = {"status": "error"}
                    if res.get("status") == "auth_required":
                        break
                    if res.get("status") == "tapped":
                        tapped_steps.append(
                            {
                                "activity": res.get("activity"),
                                "label": res.get("label"),
                                "x": res.get("x"),
                                "y": res.get("y"),
                                "step_kind": res.get("step_kind"),
                            }
                        )
                        last_tap = (
                            str(res.get("activity") or ""),
                            str(res.get("label") or ""),
                            int(res["x"]),
                            int(res["y"]),
                            float(res["timestamp"]),
                        )
                    done_evt.wait(0.45)
                worker.join()
                if "exc" in await_box:
                    raise await_box["exc"]

            awaited = dict(await_box["result"])
            awaited["trampoline"] = started
            awaited_data = awaited.get("data")
            if isinstance(awaited_data, dict):
                awaited_data["morphed"] = morphed
                awaited_data["added_to_manifest"] = added_to_manifest
                awaited_data["auto_confirmed_steps"] = tapped_steps
                if awaited.get("outcome") == "denied" and not tapped_steps:
                    elapsed_ms = awaited_data.get("elapsed_ms")
                    fast_denial = isinstance(elapsed_ms, (int, float)) and elapsed_ms < 1500
                    results_map = awaited_data.get("results")
                    user_fixed: list[str] = []
                    if isinstance(results_map, dict) and fast_denial:
                        for p in awaited_data.get("denied") or []:
                            entry = results_map.get(p)
                            if (
                                isinstance(entry, dict)
                                and entry.get("granted_before") is False
                                and entry.get("rationale_before") is False
                                and entry.get("rationale_after") is False
                            ):
                                entry["user_fixed_suspected"] = True
                                user_fixed.append(str(p))
                    if user_fixed:
                        awaited_data["user_fixed_permissions"] = user_fixed
                        err_obj = awaited.get("error")
                        if not isinstance(err_obj, dict):
                            awaited["error"] = {
                                "code": "ERR_PERMISSION_USER_FIXED",
                                "message": (
                                    "Permissions were instantly denied without showing a dialog "
                                    f"(likely USER_FIXED / 'Don't ask again'): {', '.join(user_fixed)}. "
                                    "Enable them manually in App Info > Permissions or grant via adb shell pm grant."
                                ),
                                "details": {
                                    "user_fixed_permissions": user_fixed,
                                    "elapsed_ms": elapsed_ms,
                                },
                            }
            if awaited.get("outcome") == "timeout":
                try:
                    locked = bool(self.adb.is_screen_locked())
                except Exception:
                    locked = False
                if locked:
                    if isinstance(awaited_data, dict):
                        awaited_data["screen_locked"] = True
                    err_obj = awaited.get("error")
                    if isinstance(err_obj, dict):
                        err_obj["screen_locked"] = True
                        err_obj["message"] = (
                            f"{err_obj.get('message', 'Timed out waiting for runtime permission result')} "
                            "(device screen is locked; unlock screen or use headless `catdroid perm grant`)"
                        )
            if obs_session is not None:
                awaited["observation"] = obs_session.collect()
            return awaited
        finally:
            if obs_session is not None:
                obs_session.__exit__(None, None, None)
