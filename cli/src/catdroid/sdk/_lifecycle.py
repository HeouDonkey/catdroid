"""Probe lifecycle: spawn/despawn/install plus host-side UI auto-confirmation."""

from __future__ import annotations

import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - import-time only for static type checkers
    from catdroid.spawn import ManifestSpec


class _LifecycleMixin:
    """Build, install, uninstall, and UI-confirm flows that mutate the probe on the device."""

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
    ) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        apk_bytes, meta = _session_mod.build_probe_apk(spec, fresh_key=fresh_key)
        install_res = self.adb.install_apk(
            apk_bytes,
            package_name=spec.package_name,
            target_sdk=spec.target_sdk,
            bypass_low_target_sdk=bypass_low_target_sdk,
            grant_permissions=grant_permissions,
            reinstall_on_conflict=reinstall_on_conflict,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )
        # Clear any stale forward before updating state and verifying wakeup
        self.adb.remove_forward_for_socket(f"catdroid_{spec.package_name}")
        rec = _session_mod.state.record_spawn(self.serial, alias, meta, user_id=getattr(self, "user_id", None))

        self.alias = alias
        self.pkg = spec.package_name
        close_prev = getattr(getattr(self, "agent", None), "close", None)
        if callable(close_prev):
            close_prev()
        self.agent = _session_mod.AgentClient(self.adb, self.pkg)
        ping_res = self.agent.request("ping", {}, timeout_s=self.timeout_s)

        out: dict[str, Any] = {
            "ok": bool(ping_res.get("ok", True)),
            "outcome": ping_res.get("outcome", "allowed"),
            "serial": self.serial,
            "alias": alias,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "apk": meta,
            "install": install_res,
            "state": rec,
            "probe_ping": ping_res.get("data"),
        }
        if grant_permissions and getattr(spec, "permissions", None):
            live = self._read_live_perm_state()
            grant_actions = self._apply_runtime_grants(
                list(spec.permissions),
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
    ) -> dict[str, Any]:
        """Install an arbitrary local APK file onto the device with optional UI auto-confirmation."""
        t0 = time.monotonic()
        resolved_path = Path(apk_path).expanduser()
        install_res = self.adb.install_apk(
            resolved_path,
            package_name=package_name,
            target_sdk=target_sdk,
            bypass_low_target_sdk=bypass_low_target_sdk,
            grant_permissions=grant_permissions,
            reinstall_on_conflict=reinstall_on_conflict,
            auto_confirm=auto_confirm,
            install_timeout=install_timeout,
        )
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "apk_path": str(resolved_path),
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "install": install_res,
        }

    def despawn(self, *, alias: str | None = None, pkg: str | None = None) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        user_id = getattr(self, "user_id", None)
        target_pkg = _session_mod.state.resolve_package(self.serial, pkg=pkg, alias=alias, user_id=user_id)
        removed_forwards = self.adb.remove_forward_for_socket(f"catdroid_{target_pkg}")
        uninstall_res = self.adb.uninstall(target_pkg)
        removed_state = _session_mod.state.remove_probe(
            self.serial,
            alias=alias if pkg is None else None,
            pkg=target_pkg,
            user_id=user_id,
        )
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "package_name": target_pkg,
            "removed_forwards": removed_forwards,
            "uninstall": uninstall_res,
            "removed_state": removed_state,
        }

    def ui_confirm(
        self,
        *,
        kind: str = "auto",
        timeout_s: float = 8.0,
        max_taps: int = 10,
    ) -> dict[str, Any]:
        """Auto-confirm visible install or permission dialogs safely via ADB UIAutomator."""
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        res = _session_mod.auto_confirm_ui(self.adb, kind=kind, timeout_s=timeout_s, max_taps=max_taps)
        return {
            "ok": bool(res.get("ok", True)),
            "outcome": res.get("outcome", "not_found"),
            "serial": self.serial,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": res,
            "error": (
                {
                    "code": "ERR_INSTALL_REQUIRES_AUTH",
                    "message": str(res.get("reason") or "Authentication required in UI dialog"),
                }
                if res.get("status") == "auth_required"
                else None
            ),
        }
