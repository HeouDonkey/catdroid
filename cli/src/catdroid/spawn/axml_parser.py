"""Pure-Python decoder for Android binary XML (AXML): manifests and FileProvider path tables.

Zero third-party dependencies. Understands UTF-8 and UTF-16LE string pools, resource maps,
namespaces, typed attribute values, and resolves ``android:*`` attribute names from their
resource IDs when the string pool entry has been stripped.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any

from catdroid.spawn.axml import (
    ANDROID_ATTR_IDS,
    ANDROID_NS,
    RES_STRING_POOL_TYPE,
    RES_XML_END_ELEMENT_TYPE,
    RES_XML_END_NAMESPACE_TYPE,
    RES_XML_RESOURCE_MAP_TYPE,
    RES_XML_START_ELEMENT_TYPE,
    RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE,
    TYPE_INT_BOOLEAN,
    TYPE_INT_DEC,
    TYPE_INT_HEX,
    TYPE_REFERENCE,
    TYPE_STRING,
)

RES_XML_CDATA_TYPE = 0x0104
UTF8_FLAG = 1 << 8

# Res_value data types not needed by the encoder (see ResTypes.h / Res_value.dataType).
TYPE_NULL = 0x00
TYPE_FLOAT = 0x04
TYPE_INT_COLOR_ARGB8 = 0x1C

ANDROID_ATTR_NAMES: dict[int, str] = {res_id: name for name, res_id in ANDROID_ATTR_IDS.items()}

PROTECTION_BASE_NAMES: dict[int, str] = {
    0x0: "normal",
    0x1: "dangerous",
    0x2: "signature",
    0x3: "signatureOrSystem",
}
PROTECTION_FLAG_NAMES: dict[int, str] = {
    0x10: "privileged",
    0x20: "development",
    0x40: "appop",
    0x80: "vendorPrivileged",
    0x100: "systemTextClassifier",
    0x200: "wellbeing",
    0x400: "documenter",
    0x800: "configurator",
    0x1000: "incidentReportApprover",
    0x2000: "oemDataSigner",
    0x4000: "companion",
    0x8000: "retailDemo",
    0x10000: "recents",
    0x20000: "vendorRetailDemo",
    0x40000: "system",
    0x80000: "oem",
}

LAUNCH_MODE_NAMES: dict[int, str] = {
    0: "standard",
    1: "singleTop",
    2: "singleTask",
    3: "singleInstance",
    4: "singleInstancePerTask",
}

PATH_KEYS = (
    "path",
    "path_prefix",
    "path_pattern",
    "path_suffix",
    "path_advanced_pattern",
    "ssp",
    "ssp_prefix",
    "ssp_pattern",
)
# AXML attribute names (camelCase) -> snake_case keys used by DataSpec and the surface output.
DATA_ATTR_NAMES = {
    "scheme": "scheme",
    "host": "host",
    "port": "port",
    "path": "path",
    "pathPrefix": "path_prefix",
    "pathPattern": "path_pattern",
    "pathSuffix": "path_suffix",
    "pathAdvancedPattern": "path_advanced_pattern",
    "ssp": "ssp",
    "sspPrefix": "ssp_prefix",
    "sspPattern": "ssp_pattern",
    "mimeType": "mime_type",
}
DEEPLINK_KEYS = ("component", "scheme", "host", "port", *PATH_KEYS, "mime_type", "auto_verify")
COMPONENT_BUCKETS = {
    "activity": "activities",
    "activity-alias": "activity_aliases",
    "service": "services",
    "receiver": "receivers",
    "provider": "providers",
}

__all__ = ["ParsedElement", "parse_axml", "parse_file_provider_paths_axml", "parse_manifest_axml"]


# ---------------------------------------------------------------------------
# Tree model
# ---------------------------------------------------------------------------


@dataclass
class ParsedAttribute:
    ns: str | None
    name: str
    raw: str | None
    value_type: int
    data: int
    value: str | int | bool | float | None
    resource_id: int | None = None


@dataclass
class ParsedElement:
    tag: str
    ns: str | None
    line: int
    attributes: list[ParsedAttribute] = field(default_factory=list)
    children: list[ParsedElement] = field(default_factory=list)
    attrs: dict[str, Any] = field(default_factory=dict)

    def get(self, name: str, default: Any = None) -> Any:
        return self.attrs.get(name, default)

    def has(self, name: str) -> bool:
        return name in self.attrs

    def child(self, tag: str) -> ParsedElement | None:
        for c in self.children:
            if c.tag == tag:
                return c
        return None

    def find_all(self, tag: str) -> list[ParsedElement]:
        return [c for c in self.children if c.tag == tag]

    def walk(self) -> list[ParsedElement]:
        out: list[ParsedElement] = []
        stack: list[ParsedElement] = [self]
        while stack:
            node = stack.pop()
            out.append(node)
            if node.children:
                stack.extend(reversed(node.children))
        return out


# ---------------------------------------------------------------------------
# Low-level decoding helpers
# ---------------------------------------------------------------------------


def _read_len16(data: bytes, pos: int, limit: int) -> tuple[int, int]:
    if pos < 0 or pos + 2 > limit:
        raise ValueError("truncated AXML UTF-16 string length")
    (length,) = struct.unpack_from("<H", data, pos)
    pos += 2
    if length & 0x8000:
        if pos + 2 > limit:
            raise ValueError("truncated AXML extended UTF-16 string length")
        (low,) = struct.unpack_from("<H", data, pos)
        pos += 2
        length = ((length & 0x7FFF) << 16) | low
    return length, pos


def _read_len8(data: bytes, pos: int, limit: int) -> tuple[int, int]:
    if pos < 0 or pos >= limit:
        raise ValueError("truncated AXML UTF-8 string length")
    first = data[pos]
    pos += 1
    length = first & 0x7F
    if first & 0x80:
        if pos >= limit:
            raise ValueError("truncated AXML extended UTF-8 string length")
        length = (length << 8) | data[pos]
        pos += 1
    return length, pos


def _decode_pool_string(data: bytes, pos: int, utf8: bool, limit: int) -> str:
    if pos < 0 or pos >= limit:
        raise ValueError("AXML string offset out of bounds")
    if utf8:
        _char_len, pos = _read_len8(data, pos, limit)
        byte_len, pos = _read_len8(data, pos, limit)
        if pos + byte_len > limit:
            raise ValueError("truncated AXML UTF-8 string entry")
        return data[pos : pos + byte_len].decode("utf-8", errors="replace")
    char_len, pos = _read_len16(data, pos, limit)
    byte_len = 2 * char_len
    if pos + byte_len > limit:
        raise ValueError("truncated AXML UTF-16 string entry")
    return data[pos : pos + byte_len].decode("utf-16-le", errors="replace")


def _parse_string_pool(data: bytes, offset: int, chunk_end: int | None = None) -> list[str]:
    max_end = len(data) if chunk_end is None else min(len(data), chunk_end)
    if offset < 0 or offset + 28 > max_end:
        raise ValueError("truncated AXML string pool header")
    chunk_type, header_size, size = struct.unpack_from("<HHI", data, offset)
    if chunk_type != RES_STRING_POOL_TYPE:
        raise ValueError(f"expected string pool chunk, got 0x{chunk_type:04x}")
    if size < 28 or offset + size > max_end:
        raise ValueError("invalid AXML string pool size")
    pool_end = offset + size
    if header_size < 28 or offset + header_size > pool_end:
        raise ValueError("invalid AXML string pool header size")
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, offset + 8
    )
    offsets_start = offset + header_size
    offsets_end = offsets_start + 4 * string_count
    if offsets_end > pool_end:
        raise ValueError("AXML string pool offset table exceeds chunk bounds")
    if string_count == 0:
        return []
    base = offset + strings_start
    if strings_start < header_size or base < offsets_end or base > pool_end:
        raise ValueError("invalid AXML string pool strings_start offset")
    utf8 = bool(flags & UTF8_FLAG)
    offsets = struct.unpack_from(f"<{string_count}I", data, offsets_start)
    return [_decode_pool_string(data, base + off, utf8, pool_end) for off in offsets]


def _signed32(value: int) -> int:
    return struct.unpack("<i", struct.pack("<I", value & 0xFFFFFFFF))[0]


def _to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip(), 0)
        except ValueError:
            return None
    return None


def _to_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return default


def decode_protection_level(raw: int) -> str:
    """Render a ``protectionLevel`` bitmask as the ``base|flag|...`` DSL used by ``catdroid spawn``."""
    if raw == 0:
        return "normal"
    parts: list[str] = []
    base = raw & 0x0F
    if base:
        parts.append(PROTECTION_BASE_NAMES.get(base, hex(base)))
    remaining = raw & ~0x0F
    for bit, name in PROTECTION_FLAG_NAMES.items():
        if remaining & bit:
            parts.append(name)
            remaining &= ~bit
    if remaining:
        parts.append(hex(remaining))
    return "|".join(parts)


# ---------------------------------------------------------------------------
# Binary XML parser
# ---------------------------------------------------------------------------


class _AxmlReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.strings: list[str] = []
        self.resource_map: list[int] = []
        self.prefix_by_uri: dict[str, str] = {}

    def _str(self, idx: int) -> str | None:
        return self.strings[idx] if 0 <= idx < len(self.strings) else None

    def _ns_uri(self, idx: int) -> str | None:
        return self._str(idx) if idx >= 0 else None

    def _attr_key(self, ns: str | None, name: str) -> str:
        if ns is None or ns == ANDROID_NS:
            return name
        prefix = self.prefix_by_uri.get(ns)
        return f"{prefix}:{name}" if prefix else f"{{{ns}}}{name}"

    def _attr_name(self, name_idx: int) -> tuple[str, int | None]:
        name = self._str(name_idx) if name_idx >= 0 else None
        res_id = self.resource_map[name_idx] if 0 <= name_idx < len(self.resource_map) else None
        if not name and res_id is not None:
            name = ANDROID_ATTR_NAMES.get(res_id)
        if not name and res_id is not None:
            name = f"attr_{res_id:08x}"
        return name or f"attr_{name_idx}", res_id

    def _decode_value(self, value_type: int, raw_idx: int, data: int) -> tuple[Any, str | None]:
        raw = self._str(raw_idx) if raw_idx >= 0 else None
        if value_type == TYPE_STRING:
            text = raw if raw is not None else self._str(data)
            return text, raw
        if value_type == TYPE_NULL:
            return None, raw
        if value_type == TYPE_INT_BOOLEAN:
            return data != 0, raw
        if value_type in (TYPE_INT_DEC, TYPE_INT_HEX):
            return _signed32(data), raw
        if value_type == TYPE_REFERENCE:
            return data, raw
        if value_type == TYPE_FLOAT:
            return struct.unpack("<f", struct.pack("<I", data))[0], raw
        if value_type == TYPE_INT_COLOR_ARGB8:
            return f"#{data & 0xFFFFFFFF:08x}", raw
        return data, raw

    def parse(self) -> ParsedElement:
        data = self.data
        if len(data) < 8:
            raise ValueError("AXML document is too short")
        chunk_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
        if chunk_type != RES_XML_TYPE:
            raise ValueError(f"not a binary XML document (chunk type 0x{chunk_type:04x})")
        end = min(total_size, len(data)) if total_size else len(data)
        if header_size < 8 or header_size > end:
            raise ValueError(f"invalid AXML document header size: {header_size}")
        root: ParsedElement | None = None
        stack: list[ParsedElement] = []
        ns_stack: list[str] = []
        off = header_size
        try:
            while off + 8 <= end:
                chunk_type, chunk_header, chunk_size = struct.unpack_from("<HHI", data, off)
                if chunk_size < 8 or off + chunk_size > end:
                    break
                if chunk_header < 8 or chunk_header > chunk_size:
                    raise ValueError(f"invalid AXML chunk header size: {chunk_header}")
                chunk_end = off + chunk_size
                body = off + chunk_header
                if chunk_type == RES_STRING_POOL_TYPE:
                    self.strings = _parse_string_pool(data, off, chunk_end)
                elif chunk_type == RES_XML_RESOURCE_MAP_TYPE:
                    count = (chunk_end - body) // 4
                    self.resource_map = list(struct.unpack_from(f"<{count}I", data, body)) if count > 0 else []
                elif chunk_type == RES_XML_START_NAMESPACE_TYPE:
                    if body + 8 > chunk_end:
                        raise ValueError("truncated AXML start-namespace chunk")
                    prefix_idx, uri_idx = struct.unpack_from("<ii", data, body)
                    uri = self._str(uri_idx)
                    if uri is not None:
                        self.prefix_by_uri[uri] = self._str(prefix_idx) or ""
                        ns_stack.append(uri)
                elif chunk_type == RES_XML_END_NAMESPACE_TYPE:
                    if ns_stack:
                        self.prefix_by_uri.pop(ns_stack.pop(), None)
                elif chunk_type == RES_XML_START_ELEMENT_TYPE:
                    if off + 12 > chunk_end or body + 20 > chunk_end:
                        raise ValueError("truncated AXML start-element chunk")
                    line = struct.unpack_from("<i", data, off + 8)[0]
                    ns_idx, name_idx = struct.unpack_from("<ii", data, body)
                    attr_start, attr_size, attr_count, _id_idx, _class_idx, _style_idx = struct.unpack_from(
                        "<HHHHHH", data, body + 8
                    )
                    attr_off = body + attr_start
                    if attr_size < 20:
                        raise ValueError(f"invalid AXML attribute size: {attr_size}")
                    if attr_off > chunk_end or attr_off + attr_count * attr_size > chunk_end:
                        raise ValueError("AXML attributes exceed chunk bounds")
                    attrs: list[ParsedAttribute] = []
                    for _ in range(attr_count):
                        a_ns, a_name, a_raw = struct.unpack_from("<iii", data, attr_off)
                        _v_size, _res0, v_type, v_data = struct.unpack_from("<HBBI", data, attr_off + 12)
                        attr_off += attr_size
                        ns_uri = self._ns_uri(a_ns)
                        name, res_id = self._attr_name(a_name)
                        value, raw = self._decode_value(v_type, a_raw, v_data)
                        attrs.append(ParsedAttribute(ns_uri, name, raw, v_type, v_data, value, res_id))
                    elem = ParsedElement(
                        tag=self._str(name_idx) or f"elem_{name_idx}",
                        ns=self._ns_uri(ns_idx),
                        line=line,
                        attributes=attrs,
                    )
                    for attr in attrs:
                        elem.attrs.setdefault(self._attr_key(attr.ns, attr.name), attr.value)
                        elem.attrs.setdefault(attr.name, attr.value)
                    if stack:
                        stack[-1].children.append(elem)
                    elif root is None:
                        root = elem
                    stack.append(elem)
                elif chunk_type == RES_XML_END_ELEMENT_TYPE:
                    if stack:
                        stack.pop()
                elif chunk_type == RES_XML_CDATA_TYPE:
                    pass  # character data carries no manifest semantics
                off = chunk_end
        except (struct.error, IndexError) as exc:
            raise ValueError(f"malformed AXML binary data: {exc}") from exc
        if root is None:
            raise ValueError("AXML document contains no root element")
        return root


def parse_axml(data: bytes) -> ParsedElement:
    """Decode a binary XML document and return its root :class:`ParsedElement`."""
    return _AxmlReader(bytes(data)).parse()


# ---------------------------------------------------------------------------
# AndroidManifest.xml
# ---------------------------------------------------------------------------


def _intent_filters(elem: ParsedElement) -> list[dict[str, Any]]:
    filters: list[dict[str, Any]] = []
    for flt in elem.find_all("intent-filter"):
        data: list[dict[str, str]] = []
        for d in flt.find_all("data"):
            entry = {
                key: str(d.get(attr))
                for attr, key in DATA_ATTR_NAMES.items()
                if d.get(attr) is not None
            }
            if entry:
                data.append(entry)
        filters.append(
            {
                "actions": [str(a.get("name")) for a in flt.find_all("action") if a.get("name")],
                "categories": [str(c.get("name")) for c in flt.find_all("category") if c.get("name")],
                "data": data,
                "priority": _to_int(flt.get("priority")),
                "auto_verify": _to_bool(flt.get("autoVerify"), False),
            }
        )
    return filters


def _meta_data(elem: ParsedElement) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for md in elem.find_all("meta-data"):
        name = md.get("name")
        if name is None:
            continue
        if md.has("value"):
            out[str(name)] = md.get("value")
        elif md.has("resource"):
            out[str(name)] = {"resource": md.get("resource")}
        else:
            out[str(name)] = None
    return out


_PATH_PERMISSION_MATCH_ATTRS: tuple[tuple[str, str], ...] = (
    ("path", "path"),
    ("pathPrefix", "path_prefix"),
    ("pathPattern", "path_pattern"),
    ("pathSuffix", "path_suffix"),
    ("pathAdvancedPattern", "path_advanced_pattern"),
)
_GRANT_URI_PATTERN_PREFIXES: tuple[tuple[str, str], ...] = (
    ("path", ""),
    ("pathPrefix", "prefix:"),
    ("pathPattern", "pattern:"),
    ("pathSuffix", "suffix:"),
    ("pathAdvancedPattern", "advanced:"),
)


def _parse_path_permission(pp: ParsedElement) -> dict[str, Any]:
    """Decode one ``<path-permission>`` into snake_case keys with ``match_type``/``pattern``."""
    out: dict[str, Any] = {key: None for _, key in _PATH_PERMISSION_MATCH_ATTRS}
    match_type: str | None = None
    pattern: str | None = None
    for attr, key in _PATH_PERMISSION_MATCH_ATTRS:
        val = pp.get(attr)
        if val is not None:
            out[key] = str(val)
            if match_type is None:
                match_type = key
                pattern = str(val)
    permission = pp.get("permission")
    read_permission = pp.get("readPermission") or permission
    write_permission = pp.get("writePermission") or permission
    out.update(
        {
            "match_type": match_type,
            "pattern": pattern,
            "permission": None if permission is None else str(permission),
            "read_permission": None if read_permission is None else str(read_permission),
            "write_permission": None if write_permission is None else str(write_permission),
        }
    )
    return out


def _component(elem: ParsedElement, kind: str) -> dict[str, Any]:
    filters = _intent_filters(elem)
    explicit = elem.get("exported")
    if explicit is not None:
        exported = _to_bool(explicit, False)
    elif kind == "provider":
        exported = False
    else:
        exported = bool(filters)
    comp: dict[str, Any] = {
        "kind": kind,
        "name": elem.get("name"),
        "exported": exported,
        "exported_explicit": None if explicit is None else exported,
        "enabled": _to_bool(elem.get("enabled"), True),
        "permission": elem.get("permission"),
        "process": elem.get("process"),
        "intent_filters": filters,
        "meta_data": _meta_data(elem),
    }
    if kind in {"activity", "activity-alias"}:
        launch_mode = elem.get("launchMode")
        comp["task_affinity"] = elem.get("taskAffinity")
        comp["launch_mode"] = (
            LAUNCH_MODE_NAMES.get(launch_mode, launch_mode) if isinstance(launch_mode, int) else launch_mode
        )
        comp["exclude_from_recents"] = _to_bool(elem.get("excludeFromRecents"), False)
        comp["no_history"] = _to_bool(elem.get("noHistory"), False)
        if kind == "activity-alias":
            comp["target_activity"] = elem.get("targetActivity")
    if kind == "provider":
        authorities = elem.get("authorities")
        comp["authorities"] = (
            [a for a in str(authorities).split(";") if a] if authorities is not None else []
        )
        comp["read_permission"] = elem.get("readPermission")
        comp["write_permission"] = elem.get("writePermission")
        comp["grant_uri_permissions"] = _to_bool(elem.get("grantUriPermissions"), False)
        grant_patterns: list[str] = []
        for gu in elem.find_all("grant-uri-permission"):
            for attr, prefix in _GRANT_URI_PATTERN_PREFIXES:
                val = gu.get(attr)
                if val is not None:
                    grant_patterns.append(f"{prefix}{val}")
        comp["grant_uri_permission_patterns"] = grant_patterns
        comp["path_permissions"] = [_parse_path_permission(pp) for pp in elem.find_all("path-permission")]
        comp["init_order"] = _to_int(elem.get("initOrder"))
        comp["syncable"] = _to_bool(elem.get("syncable"), False)
    return comp


def _deeplink_rows(component: str, flt: dict[str, Any]) -> list[dict[str, Any]]:
    data: list[dict[str, str]] = flt["data"]
    if not data:
        return []

    def _row(over: dict[str, str]) -> dict[str, Any]:
        row: dict[str, Any] = {key: "" for key in DEEPLINK_KEYS}
        row.update(over)
        row["component"] = component
        row["auto_verify"] = bool(flt["auto_verify"])
        return row

    key_sets = {frozenset(d) for d in data}
    if len(key_sets) == 1:
        return [_row(dict(d)) for d in data]

    def _unique(key: str) -> list[str]:
        return list(dict.fromkeys(d[key] for d in data if key in d))

    schemes = _unique("scheme") or [""]
    hosts = _unique("host") or [""]
    ports = _unique("port") or [""]
    mimes = _unique("mime_type") or [""]
    path_specs = [{k: d[k] for k in PATH_KEYS if k in d} for d in data if any(k in d for k in PATH_KEYS)] or [{}]
    rows: list[dict[str, Any]] = []
    for scheme in schemes:
        for host in hosts:
            for port in ports:
                for spec in path_specs:
                    for mime in mimes:
                        rows.append(_row({"scheme": scheme, "host": host, "port": port, "mime_type": mime, **spec}))
    return rows


def _application(elem: ParsedElement, out: dict[str, Any]) -> None:
    out["application_name"] = elem.get("name")
    out["process_name"] = elem.get("process")
    out["debuggable"] = _to_bool(elem.get("debuggable"), False)
    out["allow_backup"] = _to_bool(elem.get("allowBackup"), True)
    out["uses_cleartext_traffic"] = _to_bool(elem.get("usesCleartextTraffic"), True)
    out["network_security_config"] = elem.get("networkSecurityConfig")
    out["meta_data"] = _meta_data(elem)
    out["deeplinks"] = []
    seen_links: set[tuple[Any, ...]] = set()
    for child in elem.children:
        kind = child.tag
        bucket = COMPONENT_BUCKETS.get(kind)
        if bucket is None:
            continue
        comp = _component(child, kind)
        out[bucket].append(comp)
        if kind in {"activity", "activity-alias"}:
            for flt in comp["intent_filters"]:
                for row in _deeplink_rows(str(comp["name"]), flt):
                    key = tuple(row[k] for k in DEEPLINK_KEYS)
                    if key not in seen_links:
                        seen_links.add(key)
                        out["deeplinks"].append(row)


def parse_manifest_axml(data: bytes) -> dict[str, Any]:
    """Decode ``AndroidManifest.xml`` into a structured attack-surface oriented summary."""
    root = parse_axml(data)
    manifest = root if root.tag == "manifest" else root.child("manifest")
    if manifest is None:
        raise ValueError("AXML document is not an AndroidManifest.xml")

    out: dict[str, Any] = {
        "package_name": manifest.get("package"),
        "version_code": _to_int(manifest.get("versionCode")),
        "version_name": manifest.get("versionName"),
        "shared_user_id": manifest.get("sharedUserId"),
        "min_sdk": None,
        "target_sdk": None,
        "process_name": None,
        "debuggable": False,
        "allow_backup": True,
        "uses_permissions": [],
        "defined_permissions": [],
        "queries": {"packages": [], "actions": [], "authorities": []},
        "meta_data": {},
        "activities": [],
        "activity_aliases": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "deeplinks": [],
    }

    for child in manifest.children:
        tag = child.tag
        if tag == "uses-sdk":
            out["min_sdk"] = _to_int(child.get("minSdkVersion"))
            out["target_sdk"] = _to_int(child.get("targetSdkVersion"))
        elif tag.startswith("uses-permission"):
            if child.get("name") is not None:
                out["uses_permissions"].append(str(child.get("name")))
        elif tag == "permission":
            raw_level = child.get("protectionLevel")
            raw_int = _to_int(raw_level)
            out["defined_permissions"].append(
                {
                    "name": child.get("name"),
                    "protection_level": (
                        decode_protection_level(raw_int) if raw_int is not None else str(raw_level or "normal")
                    ),
                    "protection_level_raw": raw_int,
                    "permission_group": child.get("permissionGroup"),
                    "label": child.get("label"),
                }
            )
        elif tag == "queries":
            out["queries"] = {
                "packages": [str(p.get("name")) for p in child.find_all("package") if p.get("name")],
                "actions": [
                    str(a.get("name")) for i in child.find_all("intent") for a in i.find_all("action") if a.get("name")
                ],
                "authorities": [
                    str(a) for p in child.find_all("provider") if p.get("authorities") for a in str(p.get("authorities")).split(";") if a
                ],
            }
        elif tag == "application":
            _application(child, out)

    return out


# ---------------------------------------------------------------------------
# FileProvider path tables (res/xml/*.xml compiled to binary XML)
# ---------------------------------------------------------------------------


def parse_file_provider_paths_axml(data: bytes) -> list[dict[str, str]]:
    """Decode a ``<paths>`` table into ``[{tag, name, path}]`` rows."""
    root = parse_axml(data)
    if root.tag != "paths":
        return []
    rows: list[dict[str, str]] = []
    for child in root.children:
        rows.append(
            {
                "tag": child.tag,
                "name": "" if child.get("name") is None else str(child.get("name")),
                "path": "" if child.get("path") is None else str(child.get("path")),
            }
        )
    return rows
