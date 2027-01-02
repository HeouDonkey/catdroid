"""Low-level runtime permission primitives: live state, pm/appops toggles, and self-kill revoke.

Separated from ``sdk/_perm.py`` so low-level Android permission mechanics (live state queries,
auto-morph cooldown guards, ``pm grant``/``pm revoke``, AppOps, and the 5-phase Android 13+
``revokeSelfPermissionsOnKill`` flow) stay isolated from high-level commands and lease refcounting.
"""

from __future__ import annotations

import inspect
import threading
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - import-time only for static type checkers
    from pathlib import Path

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


class _PermRuntimeMixin:
    """Low-level runtime permission inspection, toggling, and self-kill revocation primitives."""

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
            invalidate_fn = getattr(self.adb, "invalidate_forward_cache", None)
            if callable(invalidate_fn):
                try:
                    invalidate_fn(f"catdroid_{self.pkg}")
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
