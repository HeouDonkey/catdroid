"""Probe and APK lifecycle SDK mixin: spawn, install, uninstall, despawn, lock state, and unlock."""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - import-time only for static type checkers
    from catdroid.spawn import ManifestSpec


class _LifecycleMixin:
    """Build, install, uninstall, and device-unlock flows that prepare or clean the target device."""

    def spawn(
        self,
        spec: ManifestSpec,
        *,
        alias: str = "default",
        fresh_key: bool = False,
        bypass_low_target_sdk: bool | None = None,
        grant_permissions: bool = False,
        auto_confirm: bool = True,
        reinstall_on_conflict: bool = True,
        install_timeout: float = 35.0,
        unlock_pin_file: str | Path | None = None,
        force_reinstall: bool = False,
        package_pinned: bool = False,
        reuse_slot: str | bool | None = "auto",
        mutable_slot: bool = False,
        build_only: bool = False,
        output_path: str | Path | None = None,
    ) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod
        from catdroid.core.errors import AdbError

        t0 = time.monotonic()
        user_id = getattr(self, "user_id", None)

        if build_only:
            apk_bytes, meta = _session_mod.build_probe_apk(spec, fresh_key=fresh_key)
            if output_path is not None:
                out_path = Path(output_path).expanduser()
            else:
                out_path = (
                    _session_mod.state.state_file_path().parent / "apks" / f"{spec.package_name}.apk"
                )
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(apk_bytes)
            return {
                "ok": True,
                "outcome": "allowed",
                "serial": self.serial,
                "alias": alias,
                "package_name": spec.package_name,
                "reused": False,
                "built_only": True,
                "apk_path": str(out_path),
                "duration_ms": int((time.monotonic() - t0) * 1000),
                "apk": meta,
                "install": {
                    "installed": False,
                    "built_only": True,
                    "apk_path": str(out_path),
                    "manual_install_cmd": f"adb -s {self.serial} install -r {out_path}",
                },
                "data": {
                    "package_name": spec.package_name,
                    "alias": alias,
                    "reused": False,
                    "built_only": True,
                    "apk_path": str(out_path),
                    "target_sdk": meta.get("target_sdk"),
                    "process_name": meta.get("process_name"),
                    "effective_process_name": meta.get("effective_process_name"),
                    "permissions_count": len(meta.get("permissions") or []),
                },
                "error": None,
            }

        # Reuse-First: check live reconciled probes on the device before building or installing.
        reconcile_fn = getattr(self.adb, "reconcile_probes", None)
        candidates: list[dict[str, Any]] | None = None
        if (
            not force_reinstall
            and not fresh_key
            and isinstance(spec, _session_mod.ManifestSpec)
            and callable(reconcile_fn)
        ):
            try:
                candidates = reconcile_fn(persist=True)
            except Exception:
                candidates = []
            matches = _session_mod.evaluate_probe_reuse(
                spec, candidates, package_pinned=package_pinned
            )
            for cand, reason in matches:
                if mutable_slot and _session_mod.is_protected_probe(cand, all_candidates=candidates):
                    continue
                cand_pkg = str(cand.get("package_name") or "").strip()
                if not cand_pkg:
                    continue
                cand_agent = _session_mod.AgentClient(self.adb, cand_pkg)
                try:
                    ping_res = cand_agent.request("ping", {}, timeout_s=min(self.timeout_s, 5.0))
                except Exception:
                    close_cand = getattr(cand_agent, "close", None)
                    if callable(close_cand):
                        close_cand()
                    continue
                if not ping_res.get("ok", False):
                    close_cand = getattr(cand_agent, "close", None)
                    if callable(close_cand):
                        close_cand()
                    continue

                ping_data = ping_res.get("data") if isinstance(ping_res.get("data"), dict) else {}
                live_proc = ping_data.get("process_name")
                if isinstance(live_proc, str) and live_proc.strip():
                    live_proc = live_proc.strip()
                    proc_mismatch = False
                    if spec.process_name is None:
                        proc_mismatch = live_proc != cand_pkg
                    elif spec.process_name.startswith(":"):
                        proc_mismatch = live_proc != f"{cand_pkg}{spec.process_name}"
                    else:
                        proc_mismatch = live_proc != spec.process_name
                    if proc_mismatch:
                        close_cand = getattr(cand_agent, "close", None)
                        if callable(close_cand):
                            close_cand()
                        continue

                orig_alias = cand.get("alias")
                is_shared_alias = bool(orig_alias and orig_alias != alias)
                cand_meta: dict[str, Any] = {
                    "package_name": cand_pkg,
                    "target_sdk": cand.get("target_sdk"),
                    "min_sdk": cand.get("min_sdk"),
                    "permissions": list(cand.get("permissions") or []),
                    "authorities": dict(cand.get("authorities") or {}),
                    "cert_sha256": cand.get("cert_sha256"),
                }
                if isinstance(cand.get("manifest_spec"), dict):
                    cand_meta["manifest_spec"] = dict(cand["manifest_spec"])
                for opt_key in (
                    "version_code",
                    "last_update_time",
                    "synced_from_device",
                    "defined_permissions",
                    "resolver_components",
                    "process_name",
                    "mutable_slot",
                ):
                    if opt_key in cand and cand[opt_key] is not None:
                        cand_meta[opt_key] = cand[opt_key]
                if mutable_slot and not _session_mod.is_protected_probe(cand, all_candidates=candidates):
                    cand_meta["mutable_slot"] = True
                if is_shared_alias:
                    cand_meta["reused_alias"] = True
                    cand_meta["reused_from_alias"] = orig_alias

                rec = _session_mod.state.record_spawn(
                    self.serial,
                    alias,
                    cand_meta,
                    user_id=user_id,
                    preserve_existing_aliases=True,
                )
                self.alias = alias
                self.pkg = cand_pkg
                close_prev = getattr(getattr(self, "agent", None), "close", None)
                if callable(close_prev):
                    close_prev()
                self.agent = cand_agent

                reused_out: dict[str, Any] = {
                    "ok": True,
                    "outcome": ping_res.get("outcome", "allowed"),
                    "serial": self.serial,
                    "alias": alias,
                    "package_name": cand_pkg,
                    "reused": True,
                    "replaced_slot": False,
                    "reused_reason": reason,
                    "reused_package": cand_pkg,
                    "reused_from_alias": orig_alias,
                    "duration_ms": int((time.monotonic() - t0) * 1000),
                    "apk": cand_meta,
                    "install": {
                        "installed": False,
                        "reused": True,
                        "reused_reason": reason,
                        "package_name": cand_pkg,
                    },
                    "state": rec,
                    "probe_ping": ping_res.get("data"),
                    "data": {
                        "package_name": cand_pkg,
                        "alias": alias,
                        "reused": True,
                        "replaced_slot": False,
                        "reused_reason": reason,
                        "reused_from_alias": orig_alias,
                        "target_sdk": cand_meta.get("target_sdk"),
                        "process_name": cand_meta.get("process_name"),
                        "permissions_count": len(cand_meta.get("permissions") or []),
                        "probe_ping": ping_res.get("data"),
                    },
                    "error": None,
                }
                if grant_permissions and getattr(spec, "permissions", None):
                    live = self._read_live_perm_state()
                    reused_out["permission_grants"] = self._apply_runtime_grants(
                        list(spec.permissions),
                        set(live["granted"]),
                        auto_confirm=auto_confirm,
                    )
                reused_out["duration_ms"] = int((time.monotonic() - t0) * 1000)
                return reused_out

        # In-place mutable slot reuse: when no specific new package name is pinned (or a slot is
        # named explicitly), rebuild AXML targeting an already-installed non-protected mutable slot
        # and upgrade it silently via `adb install -r`.
        explicit_slot_requested = (
            isinstance(reuse_slot, str)
            and reuse_slot.strip().lower()
            not in {"", "auto", "never", "off", "false", "none", "true", "on"}
        )
        if explicit_slot_requested and fresh_key:
            raise ValueError(
                "Cannot combine explicit reuse_slot with fresh_key=True "
                "(in-place adb install -r requires a matching signing key)"
            )

        effective_spec = spec
        replaced_slot = False
        slot_pkg: str | None = None
        original_req_pkg = getattr(spec, "package_name", None)
        if (
            not fresh_key
            and isinstance(spec, _session_mod.ManifestSpec)
            and (explicit_slot_requested or (not package_pinned and not force_reinstall))
        ):
            if candidates is None and callable(reconcile_fn):
                try:
                    candidates = reconcile_fn(persist=True)
                except Exception:
                    candidates = []
            if candidates is not None:
                active_lease_pkgs: set[str] = set()
                try:
                    from catdroid.sdk import perm_lease

                    store = perm_lease.load_store()
                    now_ts = perm_lease.current_timestamp()
                    for cand in candidates:
                        cpkg = str(cand.get("package_name") or "").strip()
                        if cpkg and perm_lease.active_leases_for_scope(
                            store,
                            serial=self.serial,
                            user_id=user_id,
                            package_name=cpkg,
                            now=now_ts,
                        ):
                            active_lease_pkgs.add(cpkg)
                except Exception:
                    pass
                slot_cand = _session_mod.select_mutable_slot(
                    candidates,
                    requested_alias=alias,
                    slot=reuse_slot,
                    active_lease_pkgs=active_lease_pkgs,
                )
                if slot_cand is not None:
                    slot_pkg = str(slot_cand["package_name"])
                    if package_pinned and slot_pkg != spec.package_name:
                        raise ValueError(
                            f"Cannot combine explicit pkg {spec.package_name!r} with a different "
                            f"reuse_slot {slot_pkg!r}"
                        )
                    prev_vc = slot_cand.get("version_code")
                    slot_vc = (
                        max(spec.version_code, prev_vc)
                        if (spec.version_code == 1 and isinstance(prev_vc, int) and prev_vc > 1)
                        else spec.version_code
                    )
                    effective_spec = spec.model_copy(
                        update={"package_name": slot_pkg, "version_code": slot_vc}
                    )
                    replaced_slot = True

        apk_bytes, meta = _session_mod.build_probe_apk(effective_spec, fresh_key=fresh_key)
        is_marked_mutable = bool(
            mutable_slot
            or replaced_slot
            or _session_mod.is_mutable_slot_package(effective_spec.package_name)
            or _session_mod.is_mutable_slot_alias(alias)
        )
        if is_marked_mutable and not _session_mod.is_protected_probe(
            {"package_name": effective_spec.package_name, "alias": alias}
        ):
            meta["mutable_slot"] = True
            existing_alias_rec = _session_mod.state.get_probe_record(
                self.serial, alias=alias, user_id=user_id
            )
            # Only the persistent slot identity (initial slot creation or an anchor alias itself)
            # becomes a slot anchor; borrowing aliases created via in-place slot replace stay
            # non-anchor so future morphs prune them while keeping the anchor intact.
            is_self_anchor = bool(
                not replaced_slot
                or _session_mod.is_mutable_slot_alias(alias)
                or (
                    isinstance(existing_alias_rec, dict)
                    and existing_alias_rec.get("package_name") == effective_spec.package_name
                    and existing_alias_rec.get("slot_anchor") is True
                )
            )
            if is_self_anchor:
                meta["slot_anchor"] = True

        preserve_anchors: set[str] | None = None
        if replaced_slot and explicit_slot_requested and isinstance(reuse_slot, str):
            requested_target = reuse_slot.strip()
            if requested_target and requested_target != effective_spec.package_name:
                preserve_anchors = {requested_target}

        install_kwargs: dict[str, Any] = {
            "package_name": effective_spec.package_name,
            "target_sdk": effective_spec.target_sdk,
            "bypass_low_target_sdk": bypass_low_target_sdk,
            "grant_permissions": grant_permissions,
            # Never auto-uninstall an existing mutable slot on conflict; preserve the installed slot.
            "reinstall_on_conflict": False if replaced_slot else reinstall_on_conflict,
            "probe_only_conflict_uninstall": True,
            "auto_confirm": auto_confirm,
            "install_timeout": install_timeout,
        }
        if unlock_pin_file is not None:
            install_kwargs["unlock_pin_file"] = unlock_pin_file
        try:
            install_res = self.adb.install_apk(apk_bytes, **install_kwargs)
        except AdbError as exc:
            if exc.code == "ERR_INSTALL_REQUIRES_AUTH":
                _session_mod.install_guard.update_pending_spawn(
                    self.serial,
                    alias=alias,
                    package_name=effective_spec.package_name,
                    target_sdk=getattr(effective_spec, "target_sdk", None),
                    user_id=user_id,
                )
            raise

        if replaced_slot:
            _session_mod.state.clear_probe_leases(
                self.serial, effective_spec.package_name, user_id=user_id
            )

        inspect_fn = getattr(self.adb, "inspect_installed_probe", None)
        if callable(inspect_fn):
            try:
                live_after = inspect_fn(effective_spec.package_name)
                if isinstance(live_after, dict) and live_after.get("last_update_time") is not None:
                    meta["last_update_time"] = live_after["last_update_time"]
            except Exception:
                pass

        self.adb.remove_forward_for_socket(f"catdroid_{effective_spec.package_name}")
        record_kwargs: dict[str, Any] = {"user_id": user_id}
        if preserve_anchors:
            record_kwargs["preserve_anchor_aliases"] = preserve_anchors
        rec = _session_mod.state.record_spawn(self.serial, alias, meta, **record_kwargs)

        self.alias = alias
        self.pkg = effective_spec.package_name
        close_prev = getattr(getattr(self, "agent", None), "close", None)
        if callable(close_prev):
            close_prev()
        self.agent = _session_mod.AgentClient(self.adb, self.pkg)
        try:
            ping_res = self.agent.request("ping", {}, timeout_s=self.timeout_s)
        except (AdbError, _session_mod.ProtocolError) as first_exc:
            if getattr(first_exc, "code", "") not in {
                "ERR_ADB_TIMEOUT",
                "ERR_SOCKET_TIMEOUT",
                "ERR_WAKEUP_FAILED",
                "ERR_AGENT_UNREACHABLE",
            }:
                raise
            ping_res = self.agent.request("ping", {}, timeout_s=max(float(self.timeout_s), 20.0))

        out: dict[str, Any] = {
            "ok": bool(ping_res.get("ok", True)),
            "outcome": ping_res.get("outcome", "allowed"),
            "serial": self.serial,
            "alias": alias,
            "package_name": effective_spec.package_name,
            "reused": False,
            "replaced_slot": replaced_slot,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "apk": meta,
            "install": install_res,
            "state": rec,
            "probe_ping": ping_res.get("data"),
            "data": {
                "package_name": effective_spec.package_name,
                "alias": alias,
                "reused": False,
                "replaced_slot": replaced_slot,
                "target_sdk": meta.get("target_sdk"),
                "process_name": meta.get("process_name"),
                "effective_process_name": meta.get("effective_process_name"),
                "mutable_slot": bool(meta.get("mutable_slot", False)),
                "permissions_count": len(meta.get("permissions") or []),
                "installed": bool(install_res.get("installed", True)),
                "probe_ping": ping_res.get("data"),
            },
            "error": None,
        }
        if replaced_slot and slot_pkg:
            out["slot_package"] = slot_pkg
            out["requested_package"] = original_req_pkg
            out["data"]["slot_package"] = slot_pkg
            out["data"]["requested_package"] = original_req_pkg
        if grant_permissions and getattr(effective_spec, "permissions", None):
            live = self._read_live_perm_state()
            grant_actions = self._apply_runtime_grants(
                list(effective_spec.permissions),
                set(live["granted"]),
                auto_confirm=auto_confirm,
            )
            out["permission_grants"] = grant_actions
        out["duration_ms"] = int((time.monotonic() - t0) * 1000)
        return out

    def install_apk(
        self,
        apk_path: str | Path,
        *,
        package_name: str | None = None,
        target_sdk: int | None = None,
        bypass_low_target_sdk: bool | None = None,
        grant_permissions: bool = False,
        reinstall_on_conflict: bool = False,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
        unlock_pin_file: str | Path | None = None,
    ) -> dict[str, Any]:
        """Install an arbitrary local APK file onto the device with optional UI auto-confirmation."""
        t0 = time.monotonic()
        resolved_path = Path(apk_path).expanduser()
        install_kwargs: dict[str, Any] = {
            "package_name": package_name,
            "target_sdk": target_sdk,
            "bypass_low_target_sdk": bypass_low_target_sdk,
            "grant_permissions": grant_permissions,
            "reinstall_on_conflict": reinstall_on_conflict,
            "probe_only_conflict_uninstall": True,
            "auto_confirm": auto_confirm,
            "install_timeout": install_timeout,
        }
        if unlock_pin_file is not None:
            install_kwargs["unlock_pin_file"] = unlock_pin_file
        install_res = self.adb.install_apk(resolved_path, **install_kwargs)
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "apk_path": str(resolved_path),
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "install": install_res,
            "data": {
                "apk_path": str(resolved_path),
                "package_name": install_res.get("package_name") or package_name,
                "installed": bool(install_res.get("installed", True)),
                "install": install_res,
            },
            "error": None,
        }

    def uninstall_apk(self, pkg: str) -> dict[str, Any]:
        """Uninstall an arbitrary package from the device."""
        target_pkg = (pkg or "").strip()
        if not target_pkg:
            raise ValueError("package name is required for uninstall")
        t0 = time.monotonic()
        uninstall_res = self.adb.uninstall(target_pkg)
        uninstalled = bool(uninstall_res.get("uninstalled"))
        return {
            "ok": True,
            "outcome": "allowed" if uninstalled else "not_found",
            "serial": self.serial,
            "package_name": target_pkg,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "uninstall": uninstall_res,
            "data": {
                "package_name": target_pkg,
                "uninstalled": uninstalled,
                "uninstall": uninstall_res,
            },
            "error": None,
        }

    def despawn(self, *, alias: str | None = None, pkg: str | None = None) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        user_id = getattr(self, "user_id", None)
        target_pkg = _session_mod.state.resolve_package(self.serial, pkg=pkg, alias=alias, user_id=user_id)
        if pkg is None and alias:
            aliases = _session_mod.state.aliases_for_package(self.serial, target_pkg, user_id=user_id)
            rec = _session_mod.state.get_probe_record(
                self.serial, alias=alias, pkg=target_pkg, user_id=user_id
            )
            # Despawning a borrowing alias unbinds only that alias and leaves the mutable slot
            # package installed; despawning the persistent slot anchor itself tears down the slot.
            is_slot_anchor = bool(
                isinstance(rec, dict)
                and (
                    rec.get("slot_anchor") is True
                    or (
                        (
                            rec.get("mutable_slot") is True
                            or _session_mod.is_mutable_slot_package(target_pkg)
                        )
                        and _session_mod.is_mutable_slot_alias(alias)
                    )
                )
            )
            if len(aliases) > 1 and not is_slot_anchor:
                removed_state = _session_mod.state.remove_probe(
                    self.serial,
                    alias=alias,
                    pkg=None,
                    user_id=user_id,
                )
                remaining = [a for a in aliases if a != alias]
                return {
                    "ok": True,
                    "outcome": "allowed",
                    "serial": self.serial,
                    "package_name": target_pkg,
                    "removed_forwards": 0,
                    "uninstall": {
                        "package_name": target_pkg,
                        "uninstalled": False,
                        "skipped_shared_probe": True,
                        "remaining_aliases": remaining,
                    },
                    "removed_state": removed_state,
                    "data": {
                        "package_name": target_pkg,
                        "alias": alias,
                        "uninstalled": False,
                        "skipped_shared_probe": True,
                        "remaining_aliases": remaining,
                        "removed_forwards": 0,
                    },
                    "error": None,
                }
        removed_forwards = self.adb.remove_forward_for_socket(f"catdroid_{target_pkg}")
        uninstall_res = self.adb.uninstall(target_pkg)
        removed_state = _session_mod.state.remove_probe(
            self.serial,
            alias=alias if pkg is None else None,
            pkg=target_pkg,
            user_id=user_id,
            remove_all_for_pkg=True,
        )
        uninstalled = bool(uninstall_res.get("uninstalled"))
        if uninstalled:
            _session_mod.state.clear_probe_leases(self.serial, target_pkg, user_id=user_id)
        not_found = (not uninstalled) and (removed_state is None)
        outcome = "not_found" if not_found else "allowed"
        error = (
            {
                "code": "ERR_PACKAGE_NOT_FOUND",
                "message": f"Package {target_pkg} is not installed on {self.serial} and was not tracked in local state",
                "details": {"package_name": target_pkg, "alias": alias, "serial": self.serial},
            }
            if not_found
            else None
        )
        return {
            "ok": True,
            "outcome": outcome,
            "serial": self.serial,
            "package_name": target_pkg,
            "removed_forwards": removed_forwards,
            "uninstall": uninstall_res,
            "removed_state": removed_state,
            "data": {
                "package_name": target_pkg,
                "alias": alias,
                "uninstalled": uninstalled,
                "skipped_shared_probe": False,
                "removed_forwards": removed_forwards,
            },
            "error": error,
        }

    def lock_state(self) -> dict[str, Any]:
        """Inspect device wakefulness, keyguard, and TrustManager ``deviceLocked`` state."""
        t0 = time.monotonic()
        data = self.adb.get_lock_state()
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": data,
            "error": None,
        }

    def unlock_device(self, *, pin_file: str | Path) -> dict[str, Any]:
        """Attempt wake + unlock with a PIN read from ``pin_file`` (or ``-`` for stdin)."""
        t0 = time.monotonic()
        res = self.adb.unlock_device(pin_file)
        unlocked = bool(res.get("unlocked")) and not bool(res.get("still_locked", False))
        if unlocked:
            import catdroid.sdk.session as _session_mod

            _session_mod.install_guard.clear_cooldown(self.serial, only_if_lockscreen=True)
            return {
                "ok": True,
                "outcome": "allowed",
                "serial": self.serial,
                "duration_ms": int((time.monotonic() - t0) * 1000),
                "data": res,
                "error": None,
            }
        blocker = res.get("blocker")
        is_env_blocked = bool(res.get("environment_blocked")) or (
            not res.get("attempted")
            and blocker in ("aod_or_dozing", "screen_asleep", "anti_mistouch")
        )
        code = "ERR_ENVIRONMENT_BLOCKED" if is_env_blocked else "ERR_UNLOCK_FAILED"
        outcome = "environment_blocked" if is_env_blocked else "denied"
        return {
            "ok": False,
            "outcome": outcome,
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": {
                "code": code,
                "message": str(res.get("reason") or "Device unlock failed"),
                "details": {
                    k: v
                    for k, v in res.items()
                    if k in ("blocker", "wakefulness", "keyguard_showing", "device_locked", "next_steps")
                },
            },
        }

    def reconcile_probes(self, *, persist: bool = True) -> dict[str, Any]:
        """Reconcile local probe state against live installed packages and cooldown recovery."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        probes = self.adb.reconcile_probes(persist=persist)
        cooldown = _session_mod.install_guard.get_active_cooldown(self.serial)
        user_id = getattr(self, "user_id", None)
        default_pkg: str | None = None
        for probe in probes or []:
            if isinstance(probe, dict) and probe.get("alias") == "default" and probe.get("package_name"):
                default_pkg = str(probe["package_name"])
                break
        if default_pkg is None:
            default_pkg = _session_mod.state.resolve_package(
                self.serial, pkg=None, alias=None, user_id=user_id
            )
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "default_package": default_pkg,
                "count": len(probes),
                "probes": probes,
                "install_auth_cooldown": cooldown,
            },
            "error": None,
        }

    def list_normal_permissions(self) -> dict[str, Any]:
        """Scan the target device generically for all ``protectionLevel=normal`` permissions."""
        t0 = time.monotonic()
        perms = self.adb.list_normal_permissions()
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "count": len(perms),
                "permissions": perms,
            },
            "error": None,
        }

    def build_normal_all_probe(
        self,
        *,
        alias: str = "normal-all",
        pkg: str | None = None,
        target_sdk: int = 29,
        min_sdk: int = 29,
        extra_permissions: list[str] | None = None,
        extra_presets: list[str] | None = None,
        build_only: bool = False,
        output_path: str | Path | None = None,
        force_reinstall: bool = False,
        fresh_key: bool = False,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
        unlock_pin_file: str | Path | None = None,
    ) -> dict[str, Any]:
        """Scan all ``protectionLevel=normal`` permissions on the device and build/install a reusable probe."""
        import catdroid.sdk.session as _session_mod
        from catdroid.spawn import filter_scanned_normal_permissions

        resolved_pkg = pkg if pkg else _session_mod.derive_package_for_alias(alias)
        device_normal = filter_scanned_normal_permissions(self.adb.list_normal_permissions())
        static_presets, _ = _session_mod.split_dynamic_presets(extra_presets)
        combined_perms = _session_mod.resolve_permissions(
            [*device_normal, *(extra_permissions or [])],
            static_presets,
        )
        spec = _session_mod.ManifestSpec(
            package_name=resolved_pkg,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            permissions=combined_perms,
        )
        return self.spawn(
            spec,
            alias=alias,
            fresh_key=fresh_key,
            grant_permissions=False,
            auto_confirm=auto_confirm,
            reinstall_on_conflict=True,
            install_timeout=install_timeout,
            unlock_pin_file=unlock_pin_file,
            force_reinstall=force_reinstall,
            package_pinned=pkg is not None,
            build_only=build_only,
            output_path=output_path,
        )

    def list_dangerous_permissions(self) -> dict[str, Any]:
        """Scan the target device generically for all ``protectionLevel=dangerous`` permissions."""
        t0 = time.monotonic()
        perms = self.adb.list_dangerous_permissions()
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": {
                "count": len(perms),
                "permissions": perms,
            },
            "error": None,
        }

    def build_universal_probe(
        self,
        *,
        alias: str = "universal",
        pkg: str | None = None,
        target_sdk: int = 29,
        min_sdk: int = 29,
        include_health: bool = False,
        extra_permissions: list[str] | None = None,
        extra_presets: list[str] | None = None,
        build_only: bool = False,
        output_path: str | Path | None = None,
        force_reinstall: bool = False,
        fresh_key: bool = False,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
        unlock_pin_file: str | Path | None = None,
    ) -> dict[str, Any]:
        """Scan device normal + dangerous + AOSP special perms into one targetSdk=29 reusable probe (no -g)."""
        import catdroid.sdk.session as _session_mod
        from catdroid.spawn import (
            filter_scanned_dangerous_permissions,
            filter_scanned_normal_permissions,
        )

        resolved_pkg = pkg if pkg else _session_mod.derive_package_for_alias(alias)
        device_normal = filter_scanned_normal_permissions(self.adb.list_normal_permissions())
        # AOSP PermissionControllerServiceImpl.onOneTimePermissionSessionTimeout() is O(G^2) over
        # large permission groups; excluding the 200+ android.permission.health.* perms by default
        # keeps self-revoke fast (opt in with include_health=True or extra_permissions).
        device_dangerous = filter_scanned_dangerous_permissions(
            self.adb.list_dangerous_permissions(),
            include_health=include_health,
        )
        static_presets, _ = _session_mod.split_dynamic_presets(extra_presets)
        combined_perms = _session_mod.resolve_permissions(
            [*device_normal, *device_dangerous, *(extra_permissions or [])],
            ["special", *static_presets],
        )
        spec = _session_mod.ManifestSpec(
            package_name=resolved_pkg,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            permissions=combined_perms,
        )
        return self.spawn(
            spec,
            alias=alias,
            fresh_key=fresh_key,
            grant_permissions=False,
            auto_confirm=auto_confirm,
            reinstall_on_conflict=True,
            install_timeout=install_timeout,
            unlock_pin_file=unlock_pin_file,
            force_reinstall=force_reinstall,
            package_pinned=pkg is not None,
            build_only=build_only,
            output_path=output_path,
        )

    def spawn_permbox(
        self,
        *,
        alias: str = "permbox",
        pkg: str | None = None,
        target_sdk: int = 29,
        min_sdk: int = 29,
        build_only: bool = False,
        output_path: str | Path | None = None,
        force_reinstall: bool = False,
        grant_permissions: bool = False,
        auto_confirm: bool = True,
        install_timeout: float = 35.0,
        unlock_pin_file: str | Path | None = None,
    ) -> dict[str, Any]:
        """Build/install the built-in AOSP ``permbox`` probe (targetSdk=29 + common normal/dangerous/special perms)."""
        import catdroid.sdk.session as _session_mod

        resolved_pkg = pkg if pkg else _session_mod.derive_package_for_alias(alias)
        perms = _session_mod.resolve_permissions(presets=["permbox"])
        spec = _session_mod.ManifestSpec(
            package_name=resolved_pkg,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            permissions=perms,
        )
        return self.spawn(
            spec,
            alias=alias,
            grant_permissions=grant_permissions,
            auto_confirm=auto_confirm,
            reinstall_on_conflict=True,
            install_timeout=install_timeout,
            unlock_pin_file=unlock_pin_file,
            force_reinstall=force_reinstall,
            package_pinned=pkg is not None,
            build_only=build_only,
            output_path=output_path,
        )
