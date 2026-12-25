#!/usr/bin/env python3
"""CatDroid Python SDK quickstart: spawn -> observe -> DEX -> cleanup.

Usage:
    python examples/sdk_quickstart.py [serial] [target_package]

The script installs a throwaway zero-permission probe, inspects its sandbox, reads the
target's attack surface from both the ADB and sandbox perspectives, runs a tiny Java
snippet in memory, and always despawns the probe in a ``finally`` block.

Requires a connected, authorised device: ``adb devices`` must show it as ``device``.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from catdroid import CatDroidSession, ManifestSpec

PROBE_PKG = "dev.catdroid.quickstart"
PROBE_ALIAS = "quickstart"


def show(title: str, payload: dict[str, Any], keys: tuple[str, ...] = ()) -> None:
    """Print the envelope outcome plus a few interesting fields."""
    print(f"\n== {title} ==")
    print(f"ok={payload.get('ok')} outcome={payload.get('outcome')}")
    data = payload.get("data") or {}
    if keys:
        summary = {key: data.get(key) for key in keys if key in data}
        print(json.dumps(summary, indent=2, default=str)[:2000])
    if payload.get("error"):
        print(json.dumps(payload["error"], indent=2, default=str)[:2000])


def main(argv: list[str]) -> int:
    serial = argv[1] if len(argv) > 1 else None
    target_pkg = argv[2] if len(argv) > 2 else "com.android.settings"

    spec = ManifestSpec(
        package_name=PROBE_PKG,
        label="CatDroid Quickstart",
        target_sdk=29,
        min_sdk=29,
        # Zero <uses-permission>: the probe must stay a plain third-party app.
        permissions=[],
    )

    with CatDroidSession(serial=serial, alias=PROBE_ALIAS, pkg=PROBE_PKG) as session:
        try:
            spawn = session.spawn(spec, alias=PROBE_ALIAS, install_timeout=60.0)
            print(f"spawned {PROBE_PKG} on {session.serial}: ok={spawn['ok']}")
            if not spawn.get("ok"):
                print(json.dumps(spawn, indent=2, default=str)[:4000])
                return 1

            show("env (sandbox identity)", session.env(), ("uid", "pid", "selinux_context", "target_sdk"))
            show(
                "vis.packages (sandbox visibility)",
                session.vis_packages(filter_str=target_pkg, limit=10),
                ("packages", "total_visible", "matched", "returned"),
            )
            show(
                "surface (dumpsys + visibility diff)",
                session.surface(target_pkg),
                ("exists_on_device", "package_name", "metadata", "resolver_components", "sandbox_comparison"),
            )

            # Tip: on a universal probe (`session.build_universal_probe()`), wrap temporary
            # elevated checks in `with session.perm_lease(["CAMERA"], ttl_s=60): ...`
            # for zero-reinstall TTL-backed auto-revoke on exit or exception.

            dex = session.dex_run_java(
                code="""
package quickstart;

import android.os.Process;
import org.json.JSONObject;

public final class SiteProbe {
    public static JSONObject run(android.content.Context ctx, JSONObject args) throws Exception {
        JSONObject out = new JSONObject();
        out.put("uid", Process.myUid());
        out.put("package", ctx.getPackageName());
        out.put("sdk", android.os.Build.VERSION.SDK_INT);
        return out;
    }
}
""",
                class_name="quickstart.SiteProbe",
                args={"note": "sdk quickstart"},
            )
            show("dex.run (in-memory Java)", dex, ("value", "stdout", "logs"))
            if dex.get("compile"):
                print(f"dex size={dex['compile'].get('size_bytes')} cached={dex['compile'].get('cached')}")

        finally:
            try:
                gone = session.despawn(alias=PROBE_ALIAS, pkg=PROBE_PKG)
                print(f"\ndespawned: ok={gone.get('ok')} outcome={gone.get('outcome')}")
            except Exception as exc:  # noqa: BLE001 - cleanup must be best effort
                print(f"\ncleanup failed (remove manually): {exc}", file=sys.stderr)

    print("\nNext: catdroid despawn --alias %s --json  (no-op if already removed)" % PROBE_ALIAS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))