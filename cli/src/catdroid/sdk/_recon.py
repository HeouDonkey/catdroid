"""Zero-permission sandbox reconnaissance: env, package visibility, filesystem, attack surface."""

from __future__ import annotations

import time
from typing import Any


class _ReconMixin:
    """What the sandbox can see, resolve, read, and reach on the target device."""

    def env(self, *, observe: bool = False, observe_pkg: str | None = None) -> dict[str, Any]:
        return self._call("env.info", {}, observe=observe, observe_pkg=observe_pkg)

    def vis_packages(
        self,
        *,
        filter_str: str = "",
        third_party_only: bool = False,
        limit: int = 200,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "vis.packages",
            {"filter": filter_str, "third_party_only": third_party_only, "limit": limit},
            observe=observe,
            observe_pkg=observe_pkg,
        )

    def vis_package(
        self,
        target_pkg: str,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "vis.package",
            {"package": target_pkg},
            observe=observe,
            observe_pkg=observe_pkg or target_pkg,
        )

    def vis_resolve(
        self,
        *,
        kind: str = "activity",
        action: str = "",
        data_uri: str = "",
        mime_type: str = "",
        categories: list[str] | None = None,
        target_pkg: str = "",
        component: str = "",
        match_default_only: bool = False,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "vis.resolve",
            {
                "kind": kind,
                "action": action,
                "data_uri": data_uri,
                "mime_type": mime_type,
                "categories": categories or [],
                "package": target_pkg,
                "component": component,
                "match_default_only": match_default_only,
            },
            observe=observe,
            observe_pkg=observe_pkg or (target_pkg or None),
        )

    def fs_check(
        self,
        paths: list[str],
        *,
        read_bytes: int = 0,
        list_dir: bool = False,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call(
            "fs.check",
            {"paths": paths, "read_bytes": read_bytes, "list_dir": list_dir},
            observe=observe,
            observe_pkg=observe_pkg,
        )

    def spike_hidden_api(
        self,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
    ) -> dict[str, Any]:
        return self._call("spike.hidden_api", {}, observe=observe, observe_pkg=observe_pkg)

    def surface(self, target_pkg: str, *, with_agent: bool = True, with_manifest: bool = True) -> dict[str, Any]:
        import catdroid.sdk.session as _session_mod

        t0 = time.monotonic()
        raw_dump = self.adb.dumpsys_package(target_pkg)
        parsed = _session_mod.parse_dumpsys_package(raw_dump, target_pkg)

        sandbox_probe_pkg: str | None = None
        if with_agent and parsed.get("exists_on_device"):
            vis_res = self.vis_package(target_pkg)
            sandbox_probe_pkg = self.pkg
            parsed = _session_mod.merge_sandbox_visibility(parsed, vis_res.get("data"))

        if with_manifest and parsed.get("exists_on_device"):
            pull_manifest = getattr(self.adb, "pull_package_manifest_axml", None)
            manifest_data = pull_manifest(target_pkg) if callable(pull_manifest) else None
            parsed = _session_mod.merge_manifest_surface(parsed, manifest_data)

        return {
            "ok": True,
            "outcome": "allowed" if parsed.get("exists_on_device") else "not_found",
            "serial": self.serial,
            "probe_package": sandbox_probe_pkg,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "data": parsed,
            "error": None,
        }
