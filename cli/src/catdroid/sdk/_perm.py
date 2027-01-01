"""Dynamic composable permissions: hot grant/revoke, Manifest auto-morph, AppOps, requestPermissions."""

from __future__ import annotations

import inspect
import threading
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - import-time only for static type checkers
    from pathlib import Path

    from catdroid.sdk.perm_lease import PermissionLeaseContext
    from catdroid.spawn import ManifestSpec


def _empty_revoke_actions() -> dict[str, Any]:
    return {
        "revoked": [],
        "revoked_via_self_kill": [],
        "appops_denied": [],
        "requires_morph": [],
        "requires_reinstall": [],
        "not_requested": [],
        "failed": [],
    }


def _is_perm_active_in_live(perm: str, live: dict[str, Any]) -> bool:
    import catdroid.sdk.session as _session_mod

    if _session_mod.appop_for_permission(perm) is not None:
        if perm in set(live.get("appops_allowed") or []):
            return True
        special_eff = live.get("special_permissions_effective")
        if isinstance(special_eff, dict) and special_eff.get(perm) is True:
            return True
        return False
    return perm in set(live.get("granted") or [])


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
            hint = (
                "Pass auto_morph=True (--auto-morph) to rebuild the probe Manifest, "
                "or switch to a reusable probe that already declares these permissions (e.g. universal)."
            )
            raise _session_mod.ProtocolError(
                "ERR_PERMISSION_NOT_DECLARED",
                f"Permissions not declared in {self.pkg} Manifest: {', '.join(missing_permissions)}. {hint}",
                {
                    "missing_permissions": missing_permissions,
                    "package_name": self.pkg,
                    "hint": hint,
                },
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
        device_info = data.get("device") if isinstance(data.get("device"), dict) else {}
        raw_sdk = device_info.get("sdk_int")
        device_sdk_int = int(raw_sdk) if isinstance(raw_sdk, int) and raw_sdk > 0 else None
        special_eff = (
            dict(data.get("special_permissions_effective"))
            if isinstance(data.get("special_permissions_effective"), dict)
            else {}
        )
        return {
            "package_name": self.pkg,
            "pid": env_res.get("pid"),
            "epoch": env_res.get("epoch"),
            "declared": declared,
            "granted": granted,
            "denied": denied,
            "appops": appops_relevant,
            "appops_allowed": appops_allowed,
            "device_sdk_int": device_sdk_int,
            "special_permissions_effective": special_eff,
        }

    def _revoke_via_self_kill(
        self,
        perms: list[str],
        *,
        device_sdk: int | None = None,
        old_pid: int | None = None,
    ) -> dict[str, Any]:
        """Revoke runtime permissions without reinstalling via Android 13+ ``revokeSelfPermissionsOnKill``.

        Wait for ``PermissionController`` to apply the ``ONE_TIME`` flag while the probe is still
        alive, then terminate the probe and wait for ``OneTimePermissionUserManager`` to flip
        ``granted=false`` before waking ``BootstrapProvider``.
        """
        target_perms = list(dict.fromkeys(p for p in perms if p))
        if not target_perms:
            return {
                "supported": True,
                "method": "revoke_self_on_kill",
                "one_time_observed": False,
                "revoked": [],
                "remaining": [],
            }

        sdk_int = int(device_sdk) if isinstance(device_sdk, int) and device_sdk > 0 else 0
        if sdk_int <= 0:
            sdk_fn = getattr(self.adb, "sdk_int", None)
            if callable(sdk_fn):
                try:
                    sdk_int = int(sdk_fn() or 0)
                except Exception:
                    sdk_int = 0
        if sdk_int < 33:
            return {
                "supported": False,
                "reason": "requires_android_13_api_33",
                "sdk_int": sdk_int,
                "one_time_observed": False,
                "revoked": [],
                "remaining": target_perms,
            }

        try:
            res = self.agent.request(
                "perm.revoke_self",
                {"permissions": target_perms, "exit_after_ms": 0},
                timeout_s=min(float(self.timeout_s), 8.0),
            )
        except Exception as exc:
            return {
                "supported": False,
                "reason": f"agent_error: {exc}",
                "sdk_int": sdk_int,
                "one_time_observed": False,
                "revoked": [],
                "remaining": target_perms,
            }

        if not res.get("ok") or res.get("outcome") != "allowed":
            err_obj = res.get("error") if isinstance(res.get("error"), dict) else {}
            return {
                "supported": False,
                "reason": str(err_obj.get("code") or res.get("outcome") or "revoke_self_failed"),
                "sdk_int": sdk_int,
                "one_time_observed": False,
                "revoked": [],
                "remaining": target_perms,
            }

        resp_data = res.get("data") if isinstance(res.get("data"), dict) else {}
        if old_pid is None and isinstance(resp_data.get("pid"), int):
            old_pid = resp_data["pid"]
        target_proc_name = str(resp_data.get("process_name") or "").strip() or self.pkg
        if target_proc_name == self.pkg:
            import catdroid.sdk.session as _session_mod

            rec_for_proc = _session_mod.state.get_probe_record(
                self.serial, pkg=self.pkg, user_id=getattr(self, "user_id", None)
            )
            if isinstance(rec_for_proc, dict):
                raw_proc = rec_for_proc.get("process_name")
                if not raw_proc and isinstance(rec_for_proc.get("manifest_spec"), dict):
                    raw_proc = rec_for_proc["manifest_spec"].get("process_name")
                if isinstance(raw_proc, str) and raw_proc.strip():
                    rp = raw_proc.strip()
                    target_proc_name = f"{self.pkg}{rp}" if rp.startswith(":") else rp
        scheduled = [str(p) for p in (resp_data.get("scheduled") or []) if p]
        if not scheduled:
            return {
                "supported": True,
                "method": "revoke_self_on_kill",
                "sdk_int": sdk_int,
                "old_pid": old_pid,
                "new_pid": old_pid,
                "one_time_observed": False,
                "revoked": target_perms,
                "remaining": [],
            }

        # Phase 2: Keep probe alive until PermissionController marks ONE_TIME or revokes directly.
        get_rt_fn = getattr(self.adb, "get_runtime_permissions", None)
        one_time_observed = False
        all_revoked_live = False
        if callable(get_rt_fn):
            rt_deadline = time.monotonic() + 8.0
            while True:
                rt: dict[str, dict[str, Any]] | None
                try:
                    rt = get_rt_fn(self.pkg) or {}
                except Exception:
                    rt = None
                if rt is not None:
                    done = True
                    revoked_all = True
                    for p in scheduled:
                        entry = rt.get(p)
                        granted = bool(entry.get("granted", False)) if isinstance(entry, dict) else False
                        flags = entry.get("flags") if isinstance(entry, dict) else None
                        has_one_time = isinstance(flags, list) and "ONE_TIME" in flags
                        if granted:
                            revoked_all = False
                        if granted and not has_one_time:
                            done = False
                    if done:
                        one_time_observed = True
                        all_revoked_live = revoked_all
                        break
                if time.monotonic() >= rt_deadline:
                    break
                time.sleep(0.2)
            if one_time_observed and not all_revoked_live:
                time.sleep(0.15)

        if not all_revoked_live:
            # Phase 3: Cleanly terminate probe process so OneTimePermissionUserManager expires.
            try:
                self.agent.request("perm.exit", {"exit_after_ms": 30}, timeout_s=3.0)
            except Exception:
                pass

            close_fn = getattr(self.agent, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass
            invalidate_fn = getattr(self.adb, "invalidate_forward_cache", None)
            if callable(invalidate_fn):
                try:
                    invalidate_fn(f"catdroid_{self.pkg}")
                except Exception:
                    pass

            pidof_fn = getattr(self.adb, "pidof", None)
            force_stop_fn = getattr(self.adb, "force_stop", None)
            if callable(pidof_fn):
                deadline = time.monotonic() + 2.0
                exited = False
                while time.monotonic() < deadline:
                    try:
                        cur_pid = pidof_fn(target_proc_name)
                    except Exception:
                        cur_pid = None
                    if cur_pid is None or (old_pid is not None and cur_pid != old_pid):
                        exited = True
                        break
                    time.sleep(0.08)
                if not exited and callable(force_stop_fn):
                    try:
                        force_stop_fn(self.pkg)
                    except Exception:
                        pass
                    stop_deadline = time.monotonic() + 1.5
                    while time.monotonic() < stop_deadline:
                        try:
                            if pidof_fn(target_proc_name) is None:
                                break
                        except Exception:
                            break
                        time.sleep(0.08)
            else:
                time.sleep(0.15)

            # Phase 4: Wait for granted=false while probe stays dead (do not wake BootstrapProvider yet).
            if callable(get_rt_fn):
                post_deadline = time.monotonic() + 10.0
                while True:
                    post_rt: dict[str, dict[str, Any]] | None
                    try:
                        post_rt = get_rt_fn(self.pkg) or {}
                    except Exception:
                        post_rt = None
                    if post_rt is not None and all(
                        not (
                            bool(post_rt[p].get("granted", False))
                            if isinstance(post_rt.get(p), dict)
                            else False
                        )
                        for p in scheduled
                    ):
                        break
                    if time.monotonic() >= post_deadline:
                        break
                    time.sleep(0.2)
            else:
                time.sleep(0.25)

        # Phase 5: Wake fresh probe and confirm via env.info.
        final_live: dict[str, Any] | None = None
        granted_now: set[str] = set()
        for attempt in range(3):
            final_live = self._read_live_perm_state()
            granted_now = set(final_live["granted"])
            if not any(p in granted_now for p in target_perms):
                break
            if attempt < 2:
                time.sleep(0.25)

        revoked = [p for p in target_perms if p not in granted_now]
        remaining = [p for p in target_perms if p in granted_now]
        return {
            "supported": True,
            "method": "revoke_self_on_kill",
            "sdk_int": sdk_int,
            "old_pid": old_pid,
            "new_pid": final_live.get("pid") if final_live else None,
            "one_time_observed": one_time_observed,
            "revoked": revoked,
            "remaining": remaining,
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
        *,
        device_sdk: int | None = None,
        old_pid: int | None = None,
    ) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        revoked: list[str] = []
        revoked_via_self_kill: list[str] = []
        appops_denied: list[dict[str, Any]] = []
        requires_morph: list[str] = []
        requires_reinstall: list[str] = []
        shell_denied_runtime: list[str] = []
        not_requested: list[str] = []
        failed: list[dict[str, Any]] = []
        self_revoke_meta: dict[str, Any] | None = None
        any_pm_revoked = False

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
                any_pm_revoked = True
            elif status == "shell_denied":
                if declared_set is None or perm in declared_set:
                    shell_denied_runtime.append(perm)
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

        if any_pm_revoked:
            close_fn = getattr(self.agent, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass

        if shell_denied_runtime:
            self_res = self._revoke_via_self_kill(
                shell_denied_runtime,
                device_sdk=device_sdk,
                old_pid=old_pid,
            )
            self_revoke_meta = self_res
            for p in self_res.get("revoked") or []:
                if p not in revoked:
                    revoked.append(p)
                revoked_via_self_kill.append(p)
            remaining = (
                list(self_res["remaining"])
                if isinstance(self_res.get("remaining"), list)
                else list(shell_denied_runtime)
            )
            requires_reinstall.extend(remaining)

        out: dict[str, Any] = {
            "revoked": revoked,
            "revoked_via_self_kill": revoked_via_self_kill,
            "appops_denied": appops_denied,
            "requires_morph": requires_morph,
            "requires_reinstall": requires_reinstall,
            "not_requested": not_requested,
            "failed": failed,
        }
        if self_revoke_meta is not None:
            out["self_revoke"] = self_revoke_meta
        return out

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
            if dangerous_catalog:
                candidate_runtime = [
                    p
                    for p in granted_now
                    if p in dangerous_catalog and _session_mod.appop_for_permission(p) is None
                ]
            else:
                candidate_runtime = [
                    p for p in granted_now if _session_mod.appop_for_permission(p) is None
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
            if dangerous_catalog:
                residual_dangerous = [
                    p
                    for p in final_live["granted"]
                    if p in dangerous_catalog and _session_mod.appop_for_permission(p) is None
                ]
                kept_normal = [p for p in final_live["granted"] if p not in dangerous_catalog]
            else:
                residual_dangerous = [
                    p
                    for p in final_live["granted"]
                    if p not in kept_normal_set and _session_mod.appop_for_permission(p) is None
                ]
                kept_normal = [p for p in final_live["granted"] if p in kept_normal_set]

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
