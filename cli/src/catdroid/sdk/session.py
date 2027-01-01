"""High-level Python SDK session combining ADB control, spawn, protocol calls, and observation.

The session is assembled from focused mixins (``_base``, ``_lifecycle``, ``_recon``, ``_ipc``,
``_lowlevel``, ``_perm``). Every mixin resolves its collaborators through this module at call
time (``import catdroid.sdk.session as _session_mod``) so monkeypatching
``catdroid.sdk.session.<name>`` keeps working across the split.
"""

from __future__ import annotations

from catdroid import state
from catdroid.adb import (
    AdbClient,
    ObservationSession,
    auto_confirm_ui,
    find_ui_nodes,
    install_guard,
    merge_manifest_surface,
    merge_sandbox_visibility,
    parse_dumpsys_package,
    parse_ui_nodes,
    try_auto_confirm_once,
    ui_dump,
    ui_key,
    ui_swipe,
    ui_tap,
    ui_text,
    ui_wait,
)
from catdroid.dex import compile_java, load_precompiled_dex
from catdroid.protocol import AgentClient, ProtocolError
from catdroid.spawn import (
    DYNAMIC_PERMISSION_PRESETS,
    SPECIAL_PERMISSION_APPOPS,
    ManifestSpec,
    appop_for_permission,
    build_probe_apk,
    derive_package_for_alias,
    evaluate_probe_reuse,
    is_mutable_slot_alias,
    is_mutable_slot_package,
    is_protected_probe,
    list_permission_presets,
    resolve_permissions,
    select_mutable_slot,
    split_dynamic_presets,
)
from catdroid.sdk._base import _SessionBase
from catdroid.sdk._campaign import _CampaignMixin
from catdroid.sdk._demo import _DemoMixin
from catdroid.sdk._ipc import _IpcMixin
from catdroid.sdk._lifecycle import _LifecycleMixin
from catdroid.sdk._lowlevel import _LowLevelMixin
from catdroid.sdk._perm import _PermMixin
from catdroid.sdk._recon import _ReconMixin
from catdroid.sdk._ui import _UiMixin

__all__ = [
    "AdbClient",
    "AgentClient",
    "CatDroidSession",
    "DYNAMIC_PERMISSION_PRESETS",
    "ManifestSpec",
    "ObservationSession",
    "ProtocolError",
    "SPECIAL_PERMISSION_APPOPS",
    "appop_for_permission",
    "auto_confirm_ui",
    "build_probe_apk",
    "compile_java",
    "derive_package_for_alias",
    "evaluate_probe_reuse",
    "find_ui_nodes",
    "install_guard",
    "is_mutable_slot_alias",
    "is_mutable_slot_package",
    "is_protected_probe",
    "list_permission_presets",
    "load_precompiled_dex",
    "merge_manifest_surface",
    "merge_sandbox_visibility",
    "parse_dumpsys_package",
    "parse_ui_nodes",
    "resolve_permissions",
    "select_mutable_slot",
    "split_dynamic_presets",
    "state",
    "try_auto_confirm_once",
    "ui_dump",
    "ui_key",
    "ui_swipe",
    "ui_tap",
    "ui_text",
    "ui_wait",
]


class CatDroidSession(
    _LifecycleMixin,
    _UiMixin,
    _ReconMixin,
    _IpcMixin,
    _LowLevelMixin,
    _PermMixin,
    _CampaignMixin,
    _DemoMixin,
    _SessionBase,
):
    """High-level programmatic session bound to one device serial and probe persona."""
