"""High-level probe APK synthesis combining ManifestSpec -> AXML -> aligned APK -> Sig v2.

Provides both in-memory APK synthesis (:func:`build_probe_apk`) and offline-capable build-to-disk
synthesis (:func:`build_probe_apk_file`) shared by the Python SDK, CLI ``spawn --build-only``,
and MCP ``catdroid_spawn(build_only=True)``.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Any, Callable

from catdroid.spawn.apk_builder import build_unsigned_apk
from catdroid.spawn.axml import compile_manifest
from catdroid.spawn.manifest_spec import ManifestSpec
from catdroid.spawn.signer_v2 import (
    cert_sha256_hex,
    generate_keypair,
    load_or_create_default_keypair,
    sign_apk_v2,
)


def build_probe_apk(spec: ManifestSpec, fresh_key: bool = False) -> tuple[bytes, dict]:
    """Build and APK-v2-sign a CatDroid probe APK in memory."""
    axml_bytes = compile_manifest(spec)
    unsigned_apk = build_unsigned_apk(axml_bytes)

    if fresh_key:
        key, cert = generate_keypair()
    else:
        key, cert = load_or_create_default_keypair()

    signed_apk = sign_apk_v2(unsigned_apk, key, cert)
    meta = {
        "package_name": spec.package_name,
        "version_code": spec.version_code,
        "version_name": spec.version_name,
        "min_sdk": spec.min_sdk,
        "target_sdk": spec.target_sdk,
        "debuggable": spec.debuggable,
        "process_name": spec.process_name,
        "effective_process_name": spec.effective_process_name,
        "permissions": list(spec.permissions),
        "manifest_spec": spec.model_dump(),
        "authorities": {
            "bootstrap": spec.bootstrap_authority,
            "sink": spec.effective_sink_authority,
        },
        "size_bytes": len(signed_apk),
        "sha256": hashlib.sha256(signed_apk).hexdigest(),
        "cert_sha256": cert_sha256_hex(cert),
        "fresh_key": fresh_key,
    }
    return signed_apk, meta


def build_probe_apk_file(
    spec: ManifestSpec,
    *,
    alias: str = "default",
    serial: str | None = None,
    fresh_key: bool = False,
    output_path: str | Path | None = None,
    build_fn: Callable[..., tuple[bytes, dict[str, Any]]] | None = None,
    default_apks_dir: Path | None = None,
) -> dict[str, Any]:
    """Synthesize, APK-v2-sign, and write a static probe APK to disk without touching ADB.

    Shared by ``CatDroidSession.spawn(build_only=True)``, CLI ``catdroid spawn --build-only``,
    and MCP ``catdroid_spawn(build_only=True)`` so all three return the exact same envelope.
    """
    t0 = time.monotonic()
    synthesizer = build_fn or build_probe_apk
    apk_bytes, meta = synthesizer(spec, fresh_key=fresh_key)

    if output_path is not None:
        out_path = Path(output_path).expanduser()
    else:
        if default_apks_dir is None:
            import catdroid.state as _state

            default_apks_dir = _state.state_file_path().parent / "apks"
        out_path = default_apks_dir / f"{spec.package_name}.apk"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(apk_bytes)

    eff_serial = (serial or os.environ.get("CATDROID_SERIAL") or "").strip() or None
    manual_cmd = (
        f"adb -s {eff_serial} install -r {out_path}"
        if eff_serial
        else f"adb install -r {out_path}"
    )
    return {
        "ok": True,
        "outcome": "allowed",
        "serial": eff_serial,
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
            "manual_install_cmd": manual_cmd,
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
