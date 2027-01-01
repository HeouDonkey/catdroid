"""High-level probe APK synthesis combining ManifestSpec -> AXML -> aligned APK -> Sig v2."""

from __future__ import annotations

import hashlib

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
