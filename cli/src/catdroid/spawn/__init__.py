"""Pure-Python probe APK morphing, binary AXML compilation, and APK Sig v2 signing."""

from catdroid.spawn.axml_parser import ParsedElement, parse_axml, parse_file_provider_paths_axml, parse_manifest_axml
from catdroid.spawn.builder import build_probe_apk
from catdroid.spawn.manifest_spec import (
    CustomPermissionSpec,
    DataSpec,
    IntentFilterSpec,
    ManifestSpec,
    MetaDataSpec,
    derive_package_for_alias,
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
    "ParsedElement",
    "PERMISSION_PRESETS",
    "SPECIAL_PERMISSION_APPOPS",
    "appop_for_permission",
    "build_probe_apk",
    "derive_package_for_alias",
    "list_permission_presets",
    "normalize_permission_name",
    "parse_axml",
    "parse_custom_permission_spec",
    "parse_file_provider_paths_axml",
    "parse_intent_filter_spec",
    "parse_manifest_axml",
    "parse_meta_data_spec",
    "resolve_permissions",
]
