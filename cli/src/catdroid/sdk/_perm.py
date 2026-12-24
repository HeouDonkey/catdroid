"""Dynamic composable permissions: hot grant/revoke, Manifest auto-morph, AppOps, requestPermissions."""

from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - import-time only for static type checkers
    from catdroid.spawn import ManifestSpec


class _PermMixin:
    """Reconcile the probe's declared/granted/AppOps permission state, morphing the Manifest when needed."""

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

    def _load_or_infer_manifest_spec(
        self,
        current_requested: list[str] | None = None,
    ) -> ManifestSpec:
        import catdroid.sdk.session as _session_mod

        rec = _session_mod.state.get_probe_record(
            self.serial, alias=self.alias, pkg=self.pkg, user_id=getattr(self, "user_id", None)
        )
        if rec and isinstance(rec.get("manifest_spec"), dict):
            try:
                spec = _session_mod.ManifestSpec(**rec["manifest_spec"])
                if spec.package_name == self.pkg:
                    return spec
            except Exception:
                pass
        return _session_mod.ManifestSpec(
            package_name=self.pkg,
            permissions=list(current_requested or []),
            target_sdk=int(rec.get("target_sdk") or 29) if rec else 29,
            min_sdk=int(rec.get("min_sdk") or 29) if rec else 29,
        )

    def _available_probes_for_hint(
        self, needed_perms: list[str]
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        import catdroid.sdk.session as _session_mod

        raw_probes: list[dict[str, Any]] = []
        detect_fn = getattr(self.adb, "detect_installed_probes", None)
        if callable(detect_fn):
            try:
                raw_probes = list(detect_fn() or [])
            except Exception:
                raw_probes = []
        if not raw_probes:
            try:
                raw_probes = _session_mod.state.list_probes(
                    self.serial, user_id=getattr(self, "user_id", None)
                )
            except Exception:
                raw_probes = []

        summaries = _session_mod.install_guard.summarize_installed_probes(raw_probes)
        needed_set = set(needed_perms)
        matching: list[dict[str, Any]] = []
        if needed_set:
            for probe, summary in zip(raw_probes, summaries):
                declared = {str(p) for p in (probe.get("permissions") or [])}
                spec = probe.get("manifest_spec")
                if not declared and isinstance(spec, dict):
                    declared = {str(p) for p in (spec.get("permissions") or [])}
                if needed_set <= declared:
                    matching.append(summary)
        return summaries, matching

    def _ensure_auto_morph_allowed(
        self,
        *,
        auto_morph: bool,
        missing_permissions: list[str],
        reason_kind: str,
        declared: list[str] | None = None,
    ) -> None:
        import catdroid.sdk.session as _session_mod

        if not auto_morph:
            if reason_kind == "not_installed":
                raise _session_mod.ProtocolError(
                    "ERR_PROBE_NOT_INSTALLED",
                    f"Probe package {self.pkg} is not installed (enable auto_morph to spawn)",
                    {"package_name": self.pkg},
                )
            raise _session_mod.ProtocolError(
                "ERR_PERMISSION_NOT_DECLARED",
                f"Permissions not declared in {self.pkg} Manifest: {', '.join(missing_permissions)}",
                {"missing_permissions": missing_permissions, "package_name": self.pkg},
            )

        cooldown = _session_mod.install_guard.get_active_cooldown(self.serial)
        no_morph = _session_mod.install_guard.is_auto_morph_disabled_by_env()
        if cooldown is None and not no_morph:
            return

        summaries, matching = self._available_probes_for_hint(missing_permissions)
        match_hint = (
            f" Matching installed probes: {', '.join(str(m.get('package_name')) for m in matching)}."
            if matching
            else ""
        )
        missing_txt = ", ".join(missing_permissions) if missing_permissions else "(probe not installed)"
        if cooldown is not None:
            msg, cd_details = _session_mod.install_guard.format_cooldown_error_details(
                cooldown,
                installed_probes=summaries,
                serial=self.serial,
            )
            full_msg = (
                f"Auto-morph suppressed during ERR_INSTALL_REQUIRES_AUTH cooldown "
                f"({cd_details['remaining_cooldown_s']:.1f}s remaining); "
                f"undeclared/unmodifiable permissions on {self.pkg}: {missing_txt}.{match_hint} {msg}"
            )
            raise _session_mod.ProtocolError(
                "ERR_INSTALL_AUTH_COOLDOWN",
                full_msg,
                {
                    **cd_details,
                    "package_name": self.pkg,
                    "reason_kind": reason_kind,
                    "missing_permissions": list(missing_permissions),
                    "matching_probes": matching,
                    "blocked_by": "install_auth_cooldown",
                },
            )

        raise _session_mod.ProtocolError(
            "ERR_AUTO_MORPH_DISABLED",
            (
                f"CATDROID_NO_AUTO_MORPH forbids silent reinstall of {self.pkg} "
                f"for permissions: {missing_txt}.{match_hint} "
                "Switch to a probe that already declares these permissions (e.g. permbox or normal-all)."
            ),
            {
                "package_name": self.pkg,
                "reason_kind": reason_kind,
                "missing_permissions": list(missing_permissions),
                "installed_probes": summaries,
                "matching_probes": matching,
                "blocked_by": "CATDROID_NO_AUTO_MORPH",
            },
        )

    def _read_live_perm_state(self) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        env_res = self.agent.request("env.info", {}, timeout_s=self.timeout_s)
        if not env_res.get("ok", False):
            raise _session_mod.ProtocolError(
                "ERR_ENV_UNAVAILABLE",
                f"Failed to query env.info from {self.pkg}",
                {"env_result": env_res},
            )
        data = env_res.get("data") or {}
        declared = [str(p) for p in (data.get("requested_permissions") or [])]
        granted = [str(p) for p in (data.get("granted_permissions") or [])]
        granted_set = set(granted)
        declared_set = set(declared)
        denied = [p for p in declared if p not in granted_set]

        appops = self.adb.appops_get(self.pkg)
        appops_allowed = [
            perm
            for perm, op in _session_mod.SPECIAL_PERMISSION_APPOPS.items()
            if perm in declared_set and appops.get(op) == "allow"
        ]
        appops_relevant = {
            op: appops.get(op, "default")
            for perm, op in _session_mod.SPECIAL_PERMISSION_APPOPS.items()
            if perm in declared_set or op in appops
        }
        return {
            "package_name": self.pkg,
            "pid": env_res.get("pid"),
            "epoch": env_res.get("epoch"),
            "declared": declared,
            "granted": granted,
            "denied": denied,
            "appops": appops_relevant,
            "appops_allowed": appops_allowed,
        }

    def _apply_runtime_grants(
        self,
        perms: list[str],
        current_granted: set[str],
        *,
        auto_confirm: bool = True,
    ) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        granted: list[str] = []
        granted_via_ui: list[str] = []
        already_granted: list[str] = []
        appops_allowed: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []
        shell_denied_items: list[tuple[str, dict[str, Any]]] = []
        ui_fallback_steps: list[dict[str, Any]] = []

        for perm in perms:
            op = _session_mod.appop_for_permission(perm)
            if op:
                res = self.adb.appops_set(self.pkg, op, "allow")
                if res.get("ok"):
                    appops_allowed.append({"permission": perm, "op": op, "mode": "allow"})
                else:
                    failed.append({"permission": perm, **res})
                continue

            if perm in current_granted:
                already_granted.append(perm)
                continue

            res = self.adb.pm_grant(self.pkg, perm)
            if res.get("ok"):
                granted.append(perm)
            elif res.get("status") == "shell_denied":
                shell_denied_items.append((perm, res))
            else:
                failed.append(res)

        if shell_denied_items:
            if not auto_confirm:
                for _, orig_res in shell_denied_items:
                    failed.append(orig_res)
            else:
                denied_perms = [perm for perm, _ in shell_denied_items]
                try:
                    ui_res = self.perm_request(
                        denied_perms,
                        auto_morph=False,
                        auto_confirm=True,
                    )
                    ui_data = ui_res.get("data") or {}
                    ui_granted = set(ui_data.get("granted") or [])
                    ui_fallback_steps = list(ui_data.get("auto_confirmed_steps") or [])
                    for perm, orig_res in shell_denied_items:
                        if perm in ui_granted:
                            granted.append(perm)
                            granted_via_ui.append(perm)
                        else:
                            failed.append(
                                {
                                    **orig_res,
                                    "ui_outcome": ui_res.get("outcome"),
                                    "ui_error": ui_res.get("error"),
                                }
                            )
                except Exception as exc:
                    for _, orig_res in shell_denied_items:
                        failed.append({**orig_res, "ui_error": str(exc)})

        return {
            "granted": granted,
            "granted_via_ui": granted_via_ui,
            "already_granted": already_granted,
            "appops_allowed": appops_allowed,
            "ui_fallback_steps": ui_fallback_steps,
            "failed": failed,
        }

    def _apply_runtime_revokes(
        self,
        perms: list[str],
        declared_set: set[str] | None = None,
    ) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        revoked: list[str] = []
        appops_denied: list[dict[str, Any]] = []
        requires_morph: list[str] = []
        requires_reinstall: list[str] = []
        not_requested: list[str] = []
        failed: list[dict[str, Any]] = []

        for perm in perms:
            op = _session_mod.appop_for_permission(perm)
            if op:
                res = self.adb.appops_set(self.pkg, op, "deny")
                if res.get("ok"):
                    appops_denied.append({"permission": perm, "op": op, "mode": "deny"})
                else:
                    failed.append({"permission": perm, **res})
                continue

            res = self.adb.pm_revoke(self.pkg, perm)
            status = res.get("status")
            if res.get("ok"):
                revoked.append(perm)
            elif status == "shell_denied":
                if declared_set is None or perm in declared_set:
                    requires_reinstall.append(perm)
                else:
                    not_requested.append(perm)
            elif status == "not_changeable":
                if declared_set is None or perm in declared_set:
                    requires_morph.append(perm)
                else:
                    not_requested.append(perm)
            elif status == "not_requested":
                not_requested.append(perm)
            else:
                failed.append(res)

        return {
            "revoked": revoked,
            "appops_denied": appops_denied,
            "requires_morph": requires_morph,
            "requires_reinstall": requires_reinstall,
            "not_requested": not_requested,
            "failed": failed,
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
        actions = self._apply_runtime_revokes(target_perms, declared_set=declared_set)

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
            self._apply_runtime_revokes(still_granted, declared_set=set(final_live["declared"]))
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
                revoke_actions = self._apply_runtime_revokes(extra_active, declared_set=declared_set)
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
                while not done_evt.is_set() and time.monotonic() < deadline and len(tapped_steps) < 10:
                    try:
                        res = _session_mod.try_auto_confirm_once(
                            self.adb, kind="permission", last_tap=last_tap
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
