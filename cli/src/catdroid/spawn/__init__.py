"""Pure-Python probe APK morphing, binary AXML compilation, and APK Sig v2 signing."""

from catdroid.spawn.builder import build_probe_apk
from catdroid.spawn.manifest_spec import (
    CustomPermissionSpec,
    DataSpec,
    IntentFilterSpec,
    ManifestSpec,
    MetaDataSpec,
    parse_custom_permission_spec,
    parse_intent_filter_spec,
    parse_meta_data_spec,
)

__all__ = [
    "CustomPermissionSpec",
    "DataSpec",
    "IntentFilterSpec",
    "ManifestSpec",
    "MetaDataSpec",
    "build_probe_apk",
    "parse_custom_permission_spec",
    "parse_intent_filter_spec",
    "parse_meta_data_spec",
]
