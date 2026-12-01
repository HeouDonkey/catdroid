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
from catdroid.spawn.permissions import (
    PERMISSION_PRESETS,
    SPECIAL_PERMISSION_APPOPS,
    appop_for_permission,
    list_permission_presets,
    normalize_permission_name,
    resolve_permissions,
)

__all__ = [
    "CustomPermissionSpec",
    "DataSpec",
    "IntentFilterSpec",
    "ManifestSpec",
    "MetaDataSpec",
    "PERMISSION_PRESETS",
    "SPECIAL_PERMISSION_APPOPS",
    "appop_for_permission",
    "build_probe_apk",
    "list_permission_presets",
    "normalize_permission_name",
    "parse_custom_permission_spec",
    "parse_intent_filter_spec",
    "parse_meta_data_spec",
    "resolve_permissions",
]
