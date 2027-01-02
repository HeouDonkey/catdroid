"""Structured manifest specification, CLI DSL parsers, and JSON/dict coercers for `catdroid spawn`.

Both the CLI (compact key=value strings) and the Python SDK / MCP server (strings or structured
dicts) normalize manifest items through this single module so every surface enforces identical
validation rules.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Callable

from pydantic import BaseModel, Field, field_validator, model_validator

from catdroid.spawn.permissions import expand_permission_tokens, normalize_permission_name

LAUNCH_MODES: tuple[str, ...] = ("standard", "singleTop", "singleTask", "singleInstance")
_ASCII_PKG_SEG_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ASCII_PROC_SUFFIX_SEG_RE = re.compile(r"^[A-Za-z0-9_]+$")
_MAX_VERSION_CODE = 0x7FFFFFFF
LAUNCH_MODE_CODES: dict[str, int] = {
    "standard": 0,
    "singleTop": 1,
    "singleTask": 2,
    "singleInstance": 3,
}

# Canonical snake_case and camelCase data keys accepted by both CLI DSL and structured dicts.
_FILTER_DATA_KEY_MAP: dict[str, str] = {
    "scheme": "scheme",
    "host": "host",
    "port": "port",
    "path": "path",
    "path_prefix": "path_prefix",
    "pathPrefix": "path_prefix",
    "path_pattern": "path_pattern",
    "pathPattern": "path_pattern",
    "path_suffix": "path_suffix",
    "pathSuffix": "path_suffix",
    "path_advanced_pattern": "path_advanced_pattern",
    "pathAdvancedPattern": "path_advanced_pattern",
    "ssp": "ssp",
    "ssp_prefix": "ssp_prefix",
    "sspPrefix": "ssp_prefix",
    "ssp_pattern": "ssp_pattern",
    "sspPattern": "ssp_pattern",
    "mime_type": "mime_type",
    "mimeType": "mime_type",
}

_FILTER_ALLOWED_TOP_KEYS: frozenset[str] = frozenset(
    {
        "action",
        "actions",
        "category",
        "categories",
        "data",
        "priority",
        "auto_verify",
        "autoVerify",
        "no_default",
        "noDefault",
        *_FILTER_DATA_KEY_MAP,
    }
)
# Java reserved words (plus contextual keywords) that are illegal as a package segment.
_JAVA_KEYWORDS: frozenset[str] = frozenset(
    """
    abstract assert boolean break byte case catch char class const continue default do double
    else enum extends final finally float for goto if implements import instanceof int interface
    long native new package private protected public return short static strictfp super switch
    synchronized this throw throws transient try void volatile while var record sealed permits
    yield true false null
    """.split()
)


def derive_package_for_alias(alias: str | None, *, base: str = "dev.catdroid.agent") -> str:
    """Derive a Java-legal probe package name from ``alias``: ``<base>.<sanitized alias>``.

    The ``default`` alias (or none) keeps ``base`` itself. Non-``[a-z0-9_]`` runs collapse to
    ``_``; segments that would start with a digit or collide with a Java keyword are prefixed
    with ``p_``, and over-long segments are truncated with a stable 8-hex-hash suffix.
    """
    if not alias or alias.strip().lower() == "default":
        return base
    seg = re.sub(r"[^a-z0-9_]+", "_", alias.strip().lower()).strip("_")
    if not seg:
        seg = f"p_{hashlib.sha256(alias.encode('utf-8')).hexdigest()[:8]}"
    if not seg[0].isalpha() or seg in _JAVA_KEYWORDS:
        seg = f"p_{seg}"
    if len(seg) > 48:
        seg = f"{seg[:39]}_{hashlib.sha256(alias.encode('utf-8')).hexdigest()[:8]}"
    return f"{base}.{seg}"


class DataSpec(BaseModel):
    scheme: str | None = None
    host: str | None = None
    port: str | None = None
    path: str | None = None
    path_prefix: str | None = None
    path_pattern: str | None = None
    path_suffix: str | None = None
    path_advanced_pattern: str | None = None
    ssp: str | None = None
    ssp_prefix: str | None = None
    ssp_pattern: str | None = None
    mime_type: str | None = None


class IntentFilterSpec(BaseModel):
    actions: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    data: list[DataSpec] = Field(default_factory=list)
    priority: int | None = None
    auto_verify: bool = False


class MetaDataSpec(BaseModel):
    name: str
    value: str | None = None
    resource: int | None = None


class CustomPermissionSpec(BaseModel):
    name: str
    protection_level: str = "normal"


class ManifestSpec(BaseModel):
    package_name: str = "dev.catdroid.agent"
    version_code: int = 1
    version_name: str = "0.1.0"
    min_sdk: int = 29
    target_sdk: int = 29
    label: str = "CatDroid"
    debuggable: bool = False
    shared_user_id: str | None = None
    process_name: str | None = None

    permissions: list[str] = Field(default_factory=list)
    custom_permissions: list[CustomPermissionSpec] = Field(default_factory=list)

    queries_packages: list[str] = Field(default_factory=list)
    queries_actions: list[str] = Field(default_factory=list)
    queries_authorities: list[str] = Field(default_factory=list)

    meta_data: list[MetaDataSpec] = Field(default_factory=list)

    activity_filters: list[IntentFilterSpec] = Field(default_factory=list)
    receiver_filters: list[IntentFilterSpec] = Field(default_factory=list)
    service_filters: list[IntentFilterSpec] = Field(default_factory=list)

    sink_authority: str | None = None
    sink_exported: bool = True
    sink_grant_uri_permissions: bool = True

    probe_activity_task_affinity: str | None = None
    probe_activity_launch_mode: str | None = None
    sink_read_permission: str | None = None
    sink_write_permission: str | None = None

    @field_validator("permissions")
    @classmethod
    def _normalize_permissions(cls, v: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for token in expand_permission_tokens(v):
            norm = normalize_permission_name(token)
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
        return out

    @field_validator("probe_activity_launch_mode")
    @classmethod
    def _validate_launch_mode(cls, v: str | None) -> str | None:
        if v is None:
            return None
        # Case/separator-insensitive: "SINGLE_TASK", "single-task" and "singleTask" all map to
        # the canonical camelCase token Android expects.
        key = re.sub(r"[_\-\s]", "", v).lower()
        for mode in LAUNCH_MODES:
            if mode.lower() == key:
                return mode
        raise ValueError(
            f"Invalid launch mode {v!r}; expected one of {', '.join(LAUNCH_MODES)}"
        )

    @field_validator("sink_read_permission", "sink_write_permission")
    @classmethod
    def _normalize_sink_permissions(cls, v: str | None) -> str | None:
        if v is None:
            return None
        norm = normalize_permission_name(v)
        if not norm:
            raise ValueError("Sink provider permission must not be empty")
        return norm

    @field_validator("package_name")
    @classmethod
    def _validate_package_name(cls, v: str) -> str:
        parts = v.split(".")
        if len(parts) < 2:
            raise ValueError(f"Invalid Android package name: {v!r}")
        for part in parts:
            if not _ASCII_PKG_SEG_RE.match(part):
                raise ValueError(f"Invalid Android package name segment: {part!r}")
            if part in _JAVA_KEYWORDS:
                raise ValueError(
                    f"Invalid Android package name segment {part!r}: Java keyword is not allowed"
                )
        return v

    @field_validator("process_name")
    @classmethod
    def _validate_process_name(cls, v: str | None) -> str | None:
        if v is None:
            return None
        raw = v.strip()
        if not raw or len(raw) > 255 or any(ch.isspace() or ord(ch) < 0x20 for ch in raw):
            raise ValueError(f"Invalid Android android:process value: {v!r}")
        if raw.startswith(":"):
            suffix = raw[1:]
            if not suffix or ":" in suffix:
                raise ValueError(f"Invalid private Android process name: {v!r}")
            for part in suffix.split("."):
                if not _ASCII_PROC_SUFFIX_SEG_RE.match(part):
                    raise ValueError(f"Invalid Android process name segment: {part!r}")
            return raw
        if raw.count(":") > 1:
            raise ValueError(f"Invalid Android process name: {v!r}")
        base, sep, suffix = raw.partition(":")
        parts = base.split(".")
        if len(parts) < 2:
            raise ValueError(
                f"Invalid global Android process name {v!r}: must contain at least one '.' or start with ':'"
            )
        for part in parts:
            if not _ASCII_PKG_SEG_RE.match(part):
                raise ValueError(f"Invalid Android process name segment: {part!r}")
        if sep:
            if not suffix:
                raise ValueError(f"Invalid Android process name suffix: {v!r}")
            for part in suffix.split("."):
                if not _ASCII_PROC_SUFFIX_SEG_RE.match(part):
                    raise ValueError(f"Invalid Android process name suffix segment: {part!r}")
        return raw

    @field_validator("version_code")
    @classmethod
    def _validate_version_code(cls, v: int) -> int:
        if isinstance(v, bool) or v < 0 or v > _MAX_VERSION_CODE:
            raise ValueError(f"version_code must be between 0 and {_MAX_VERSION_CODE} (got {v!r})")
        return v

    @field_validator("min_sdk", "target_sdk")
    @classmethod
    def _validate_sdk_positive(cls, v: int) -> int:
        if isinstance(v, bool) or v <= 0:
            raise ValueError(f"SDK level must be a positive integer (got {v!r})")
        return v

    @model_validator(mode="after")
    def _validate_sdk_bounds(self) -> ManifestSpec:
        if self.min_sdk > self.target_sdk:
            raise ValueError(
                f"min_sdk ({self.min_sdk}) must be <= target_sdk ({self.target_sdk})"
            )
        return self

    @property
    def bootstrap_authority(self) -> str:
        return f"{self.package_name}.catdroid.bootstrap"

    @property
    def effective_sink_authority(self) -> str:
        return self.sink_authority or f"{self.package_name}.catdroid.sink"

    @property
    def effective_process_name(self) -> str:
        if not self.process_name:
            return self.package_name
        if self.process_name.startswith(":"):
            return f"{self.package_name}{self.process_name}"
        return self.process_name


def parse_intent_filter_spec(raw: str, *, default_category: bool = False) -> IntentFilterSpec:
    """Parse compact CLI intent-filter DSL.

    Example:
        "action=dev.catdroid.TEST,category=android.intent.category.DEFAULT,scheme=catdroid,host=open"
    """
    actions: list[str] = []
    categories: list[str] = []
    data_kwargs: dict[str, str] = {}
    priority: int | None = None
    auto_verify = False
    suppress_default_cat = False

    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        if "=" not in token:
            raise ValueError(f"Expected key=value in intent-filter spec, got {token!r}")
        k, v = token.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "action":
            actions.append(v)
        elif k == "category":
            categories.append(v)
        elif k == "noDefault" and v.lower() in {"1", "true", "yes"}:
            suppress_default_cat = True
        elif k == "priority":
            priority = int(v)
        elif k == "autoVerify":
            auto_verify = v.lower() in {"1", "true", "yes"}
        elif k in _FILTER_DATA_KEY_MAP:
            data_kwargs[_FILTER_DATA_KEY_MAP[k]] = v
        else:
            raise ValueError(f"Unsupported key {k!r} in intent-filter spec")

    if default_category and not categories and not suppress_default_cat:
        categories.append("android.intent.category.DEFAULT")

    data_list = [DataSpec(**data_kwargs)] if data_kwargs else []
    return IntentFilterSpec(
        actions=actions,
        categories=categories,
        data=data_list,
        priority=priority,
        auto_verify=auto_verify,
    )


def parse_meta_data_spec(raw: str) -> MetaDataSpec:
    """Parse 'name=value' into MetaDataSpec."""
    if "=" not in raw:
        raise ValueError(f"Expected name=value for meta-data, got {raw!r}")
    name, value = raw.split("=", 1)
    return MetaDataSpec(name=name.strip(), value=value)


def parse_custom_permission_spec(raw: str) -> CustomPermissionSpec:
    """Parse 'name[:protectionLevel]' into CustomPermissionSpec."""
    if ":" in raw:
        name, level = raw.rsplit(":", 1)
        return CustomPermissionSpec(name=name.strip(), protection_level=level.strip())
    return CustomPermissionSpec(name=raw.strip())


# ---------------------------------------------------------------------------
# Structured JSON/dict coercion (shared by SDK, CLI, and MCP)
# ---------------------------------------------------------------------------


def _as_string_list(val: Any, *, field_name: str) -> list[str]:
    if val is None:
        return []
    if isinstance(val, str):
        stripped = val.strip()
        return [stripped] if stripped else []
    if isinstance(val, list) and all(isinstance(x, str) for x in val):
        return [x.strip() for x in val if x.strip()]
    raise ValueError(f"intent-filter {field_name!r} must be a string or list of strings")


def coerce_custom_permission_spec(
    item: str | dict[str, Any] | CustomPermissionSpec,
    *,
    parser_fn: Callable[[str], CustomPermissionSpec] = parse_custom_permission_spec,
) -> CustomPermissionSpec:
    """Accept a DSL string, JSON object, or :class:`CustomPermissionSpec`."""
    if isinstance(item, str):
        return parser_fn(item)
    if isinstance(item, CustomPermissionSpec):
        return item
    if isinstance(item, dict):
        allowed = {"name", "protection_level", "protectionLevel", "protection"}
        unknown = set(item) - allowed
        if unknown:
            raise ValueError(f"Unsupported keys in custom_permissions object: {sorted(unknown)}")
        name = str(item.get("name") or "").strip()
        if not name:
            raise ValueError("custom_permissions object requires a non-empty 'name'")
        level = (
            item.get("protection_level")
            or item.get("protectionLevel")
            or item.get("protection")
            or "normal"
        )
        return CustomPermissionSpec(name=name, protection_level=str(level).strip())
    raise ValueError("custom_permissions items must be DSL strings or JSON objects")


def coerce_meta_data_spec(
    item: str | dict[str, Any] | MetaDataSpec,
    *,
    parser_fn: Callable[[str], MetaDataSpec] = parse_meta_data_spec,
) -> MetaDataSpec:
    """Accept a ``name=value`` string, JSON object, or :class:`MetaDataSpec`."""
    if isinstance(item, str):
        return parser_fn(item)
    if isinstance(item, MetaDataSpec):
        return item
    if isinstance(item, dict):
        allowed = {"name", "value", "resource"}
        unknown = set(item) - allowed
        if unknown:
            raise ValueError(f"Unsupported keys in meta_data object: {sorted(unknown)}")
        name = str(item.get("name") or "").strip()
        if not name:
            raise ValueError("meta_data object requires a non-empty 'name'")
        val = item.get("value")
        res = item.get("resource")
        if val is None and res is None:
            raise ValueError("meta_data object requires 'value' or 'resource'")
        return MetaDataSpec(
            name=name,
            value=None if val is None else str(val),
            resource=None if res is None else int(res),
        )
    raise ValueError("meta_data items must be 'name=value' strings or JSON objects")


def coerce_data_spec(raw_data: Any) -> DataSpec:
    """Validate and coerce an intent-filter ``data`` object into :class:`DataSpec`."""
    if isinstance(raw_data, DataSpec):
        return raw_data
    if not isinstance(raw_data, dict):
        raise ValueError("intent-filter 'data' entries must be JSON objects")
    unknown = set(raw_data) - set(_FILTER_DATA_KEY_MAP)
    if unknown:
        raise ValueError(f"Unsupported keys in intent-filter data object: {sorted(unknown)}")
    mapped: dict[str, str] = {}
    for k, v in raw_data.items():
        if v is not None:
            mapped[_FILTER_DATA_KEY_MAP[k]] = str(v)
    return DataSpec(**mapped)


def coerce_intent_filter_spec(
    item: str | dict[str, Any] | IntentFilterSpec,
    *,
    default_category: bool = False,
    parser_fn: Callable[..., IntentFilterSpec] = parse_intent_filter_spec,
) -> IntentFilterSpec:
    """Accept a CLI DSL string, structured JSON object, or :class:`IntentFilterSpec`."""
    if isinstance(item, str):
        return parser_fn(item, default_category=default_category)
    if isinstance(item, IntentFilterSpec):
        return item
    if not isinstance(item, dict):
        raise ValueError("intent-filter items must be DSL strings or JSON objects")
    unknown = set(item) - _FILTER_ALLOWED_TOP_KEYS
    if unknown:
        raise ValueError(f"Unsupported keys in intent-filter object: {sorted(unknown)}")

    actions: list[str] = []
    for tok in [
        *_as_string_list(item.get("action"), field_name="action"),
        *_as_string_list(item.get("actions"), field_name="actions"),
    ]:
        if tok not in actions:
            actions.append(tok)

    categories: list[str] = []
    for tok in [
        *_as_string_list(item.get("category"), field_name="category"),
        *_as_string_list(item.get("categories"), field_name="categories"),
    ]:
        if tok not in categories:
            categories.append(tok)

    no_default = bool(item.get("no_default") or item.get("noDefault"))
    if default_category and not categories and not no_default:
        categories.append("android.intent.category.DEFAULT")

    data_specs: list[DataSpec] = []
    inline_data: dict[str, str] = {}
    for raw_key, snake_key in _FILTER_DATA_KEY_MAP.items():
        if raw_key in item and item[raw_key] is not None:
            inline_data[snake_key] = str(item[raw_key])
    if inline_data:
        data_specs.append(DataSpec(**inline_data))

    nested_data = item.get("data")
    if isinstance(nested_data, dict):
        data_specs.append(coerce_data_spec(nested_data))
    elif isinstance(nested_data, list):
        data_specs.extend(coerce_data_spec(entry) for entry in nested_data)
    elif nested_data is not None:
        raise ValueError("intent-filter 'data' must be an object or list of objects")

    priority_raw = item.get("priority")
    priority = None if priority_raw is None else int(priority_raw)
    auto_verify = bool(
        item["auto_verify"] if "auto_verify" in item else item.get("autoVerify", False)
    )
    return IntentFilterSpec(
        actions=actions,
        categories=categories,
        data=data_specs,
        priority=priority,
        auto_verify=auto_verify,
    )
