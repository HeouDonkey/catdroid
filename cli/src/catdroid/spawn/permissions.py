"""Composable Android permission presets, shorthand normalization, and AppOps mapping."""

from __future__ import annotations

from collections.abc import Iterable

_CORE_PRESETS: dict[str, tuple[str, ...]] = {
    "zero": (),
    "network": (
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.ACCESS_WIFI_STATE",
    ),
    "visibility": ("android.permission.QUERY_ALL_PACKAGES",),
    "storage": (
        "android.permission.READ_EXTERNAL_STORAGE",
        "android.permission.WRITE_EXTERNAL_STORAGE",
        "android.permission.READ_MEDIA_IMAGES",
        "android.permission.READ_MEDIA_VIDEO",
        "android.permission.READ_MEDIA_AUDIO",
    ),
    "contacts": (
        "android.permission.READ_CONTACTS",
        "android.permission.WRITE_CONTACTS",
        "android.permission.GET_ACCOUNTS",
    ),
    "location": (
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.ACCESS_BACKGROUND_LOCATION",
    ),
    "media": (
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
    ),
    "phone": (
        "android.permission.READ_PHONE_STATE",
        "android.permission.READ_PHONE_NUMBERS",
        "android.permission.CALL_PHONE",
        "android.permission.READ_CALL_LOG",
    ),
    "sms": (
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
    ),
    "calendar": (
        "android.permission.READ_CALENDAR",
        "android.permission.WRITE_CALENDAR",
    ),
    "bluetooth": (
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.BLUETOOTH_CONNECT",
        "android.permission.BLUETOOTH_ADVERTISE",
    ),
    "notifications": ("android.permission.POST_NOTIFICATIONS",),
    "overlay": ("android.permission.SYSTEM_ALERT_WINDOW",),
    "special": (
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.WRITE_SETTINGS",
        "android.permission.PACKAGE_USAGE_STATS",
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "android.permission.REQUEST_INSTALL_PACKAGES",
    ),
    "normal-aosp": (
        "android.permission.INTERNET",
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.ACCESS_WIFI_STATE",
        "android.permission.CHANGE_NETWORK_STATE",
        "android.permission.CHANGE_WIFI_STATE",
        "android.permission.CHANGE_WIFI_MULTICAST_STATE",
        "android.permission.BLUETOOTH",
        "android.permission.BLUETOOTH_ADMIN",
        "android.permission.NFC",
        "android.permission.VIBRATE",
        "android.permission.WAKE_LOCK",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.FOREGROUND_SERVICE",
        "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
        "android.permission.EXPAND_STATUS_BAR",
        "android.permission.REORDER_TASKS",
        "android.permission.GET_PACKAGE_SIZE",
        "android.permission.KILL_BACKGROUND_PROCESSES",
        "android.permission.MODIFY_AUDIO_SETTINGS",
        "android.permission.READ_SYNC_SETTINGS",
        "android.permission.WRITE_SYNC_SETTINGS",
        "android.permission.READ_SYNC_STATS",
        "android.permission.ACCESS_NOTIFICATION_POLICY",
        "android.permission.SET_WALLPAPER",
        "android.permission.SET_WALLPAPER_HINTS",
        "android.permission.TRANSMIT_IR",
        "android.permission.USE_BIOMETRIC",
        "android.permission.SCHEDULE_EXACT_ALARM",
        "android.permission.QUERY_ALL_PACKAGES",
    ),
}

_DANGEROUS_PRESET_GROUPS = (
    "storage",
    "contacts",
    "location",
    "media",
    "phone",
    "sms",
    "calendar",
    "bluetooth",
    "notifications",
)


def _dedupe_ordered(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


_DANGEROUS_ALL: tuple[str, ...] = tuple(
    _dedupe_ordered(
        perm
        for group in _DANGEROUS_PRESET_GROUPS
        for perm in _CORE_PRESETS[group]
    )
)

PERMISSION_PRESETS: dict[str, tuple[str, ...]] = {
    **_CORE_PRESETS,
    "dangerous-all": _DANGEROUS_ALL,
    "permbox": tuple(
        _dedupe_ordered(
            [
                *_CORE_PRESETS["normal-aosp"],
                *_DANGEROUS_ALL,
                *_CORE_PRESETS["special"],
            ]
        )
    ),
}

DYNAMIC_PERMISSION_PRESETS: frozenset[str] = frozenset({"normal-all", "universal"})

# OEM pseudo-normal permissions that abort third-party adb install via signature verification
# (e.g. HyperOS PKMSImpl EnterpriseVerifier rejecting non-enterprise-signed APKs). Excluded only
# from automatic device scans (normal-all / universal); explicit --perm passes through verbatim.
AUTO_SCAN_EXCLUDED_NORMAL_PERMISSIONS: frozenset[str] = frozenset(
    {
        "com.miui.enterprise.permission.ACCESS_ENTERPRISE_API",
    }
)


def filter_scanned_normal_permissions(perms: Iterable[str]) -> list[str]:
    """Drop known install-blocking OEM pseudo-normal permissions from auto-scanned lists."""
    return [p for p in perms if p not in AUTO_SCAN_EXCLUDED_NORMAL_PERMISSIONS]


def filter_scanned_dangerous_permissions(
    perms: Iterable[str],
    *,
    include_health: bool = False,
) -> list[str]:
    """Filter auto-scanned dangerous permissions (excludes 200+ health.* by default)."""
    if include_health:
        return list(perms)
    return [p for p in perms if not p.startswith("android.permission.health.")]


def split_dynamic_presets(presets: Iterable[str] | None) -> tuple[list[str], list[str]]:
    """Split preset tokens into ``(static_presets, dynamic_presets)``."""
    static: list[str] = []
    dynamic: list[str] = []
    for token in expand_permission_tokens(presets):
        key = token.lower()
        if key in DYNAMIC_PERMISSION_PRESETS:
            if key not in dynamic:
                dynamic.append(key)
        else:
            static.append(token)
    return static, dynamic

SPECIAL_PERMISSION_APPOPS: dict[str, str] = {
    "android.permission.SYSTEM_ALERT_WINDOW": "SYSTEM_ALERT_WINDOW",
    "android.permission.WRITE_SETTINGS": "WRITE_SETTINGS",
    "android.permission.PACKAGE_USAGE_STATS": "GET_USAGE_STATS",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "MANAGE_EXTERNAL_STORAGE",
    "android.permission.REQUEST_INSTALL_PACKAGES": "REQUEST_INSTALL_PACKAGES",
}


def normalize_permission_name(raw: str) -> str:
    """Normalize shorthand (e.g. ``CAMERA``) to ``android.permission.CAMERA``.

    Dotted permission names (standard, vendor, or custom) are preserved verbatim after stripping.
    """
    name = raw.strip()
    if not name:
        raise ValueError("Permission name cannot be empty")
    if "." not in name:
        return f"android.permission.{name.upper()}"
    return name


def expand_permission_tokens(items: Iterable[str] | None) -> list[str]:
    """Split comma-separated permission/preset entries and ignore empty tokens."""
    if not items:
        return []
    tokens: list[str] = []
    for raw in items:
        for part in str(raw).split(","):
            tok = part.strip()
            if tok:
                tokens.append(tok)
    return tokens


def resolve_permissions(
    perms: Iterable[str] | None = None,
    presets: Iterable[str] | None = None,
) -> list[str]:
    """Resolve composable named presets plus explicit permissions into a deduplicated list."""
    resolved: list[str] = []
    for preset_raw in expand_permission_tokens(presets):
        key = preset_raw.lower()
        if key not in PERMISSION_PRESETS:
            available = ", ".join(
                [*PERMISSION_PRESETS.keys(), *sorted(DYNAMIC_PERMISSION_PRESETS)]
            )
            raise ValueError(
                f"Unknown permission preset {preset_raw!r}; available presets: {available} "
                "(normal-all and universal are dynamic presets resolved by spawn / build_universal_probe)"
            )
        resolved.extend(PERMISSION_PRESETS[key])

    for perm_raw in expand_permission_tokens(perms):
        resolved.append(normalize_permission_name(perm_raw))

    return _dedupe_ordered(resolved)


def appop_for_permission(perm: str) -> str | None:
    """Return the Android AppOp name corresponding to a special permission, if any."""
    return SPECIAL_PERMISSION_APPOPS.get(normalize_permission_name(perm))


def list_permission_presets() -> dict[str, list[str]]:
    """Return a JSON-serializable copy of all built-in permission presets."""
    return {name: list(values) for name, values in PERMISSION_PRESETS.items()}
