"""Pure-Python Android binary XML (AXML) compiler for CatDroid probe manifests."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from catdroid.spawn.manifest_spec import LAUNCH_MODE_CODES, DataSpec, IntentFilterSpec, ManifestSpec

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ANDROID_PREFIX = "android"

# Chunk types (ResourceTypes.h)
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_RESOURCE_MAP_TYPE = 0x0180

# Res_value data types
TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

THEME_TRANSLUCENT_NO_TITLE_BAR = 0x01030010

# Verified android.R$attr resource IDs from android-37.0/android.jar
ANDROID_ATTR_IDS: dict[str, int] = {
    "theme": 0x01010000,
    "label": 0x01010001,
    "name": 0x01010003,
    "permission": 0x01010006,
    "readPermission": 0x01010007,
    "writePermission": 0x01010008,
    "protectionLevel": 0x01010009,
    "sharedUserId": 0x0101000B,
    "enabled": 0x0101000E,
    "debuggable": 0x0101000F,
    "exported": 0x01010010,
    "process": 0x01010011,
    "taskAffinity": 0x01010012,
    "multiprocess": 0x01010013,
    "finishOnTaskLaunch": 0x01010014,
    "excludeFromRecents": 0x01010017,
    "authorities": 0x01010018,
    "initOrder": 0x0101001A,
    "grantUriPermissions": 0x0101001B,
    "priority": 0x0101001C,
    "launchMode": 0x0101001D,
    "value": 0x01010024,
    "resource": 0x01010025,
    "mimeType": 0x01010026,
    "scheme": 0x01010027,
    "host": 0x01010028,
    "port": 0x01010029,
    "path": 0x0101002A,
    "pathPrefix": 0x0101002B,
    "pathPattern": 0x0101002C,
    "minSdkVersion": 0x0101020C,
    "versionCode": 0x0101021B,
    "versionName": 0x0101021C,
    "noHistory": 0x0101022D,
    "targetSdkVersion": 0x01010270,
    "maxSdkVersion": 0x01010271,
    "allowBackup": 0x01010280,
    "ssp": 0x010103E3,
    "sspPrefix": 0x010103E4,
    "sspPattern": 0x010103E5,
    "extractNativeLibs": 0x010104EA,
    "autoVerify": 0x010104EE,
    "directBootAware": 0x01010505,
    "pathSuffix": 0x0101061E,
    "pathAdvancedPattern": 0x01010620,
}

PROTECTION_LEVEL_FLAGS: dict[str, int] = {
    "normal": 0x00,
    "dangerous": 0x01,
    "signature": 0x02,
    "signatureOrSystem": 0x03,
    "privileged": 0x10,
    "system": 0x10,
    "development": 0x20,
    "appop": 0x40,
}


@dataclass(frozen=True)
class Attr:
    ns: str | None
    name: str
    value_type: int
    value: int | str


@dataclass
class Element:
    tag: str
    attrs: list[Attr]
    children: list[Element]
    line: int = 1


def _parse_protection_level(spec: str) -> int:
    if spec.startswith("0x") or spec.isdigit():
        return int(spec, 0)
    flags = 0
    for part in spec.split("|"):
        p = part.strip()
        if p not in PROTECTION_LEVEL_FLAGS:
            raise ValueError(f"Unsupported protectionLevel token: {p!r}")
        flags |= PROTECTION_LEVEL_FLAGS[p]
    return flags


def _android_str(name: str, val: str) -> Attr:
    return Attr(ANDROID_NS, name, TYPE_STRING, val)


def _android_bool(name: str, val: bool) -> Attr:
    return Attr(ANDROID_NS, name, TYPE_INT_BOOLEAN, -1 if val else 0)


def _android_int(name: str, val: int) -> Attr:
    return Attr(ANDROID_NS, name, TYPE_INT_DEC, val)


def _android_hex(name: str, val: int) -> Attr:
    return Attr(ANDROID_NS, name, TYPE_INT_HEX, val)


def _android_ref(name: str, res_id: int) -> Attr:
    return Attr(ANDROID_NS, name, TYPE_REFERENCE, res_id)


def _build_data_element(d: DataSpec) -> Element:
    attrs: list[Attr] = []
    mapping = [
        ("scheme", d.scheme),
        ("host", d.host),
        ("port", d.port),
        ("path", d.path),
        ("pathPrefix", d.path_prefix),
        ("pathPattern", d.path_pattern),
        ("pathSuffix", d.path_suffix),
        ("pathAdvancedPattern", d.path_advanced_pattern),
        ("ssp", d.ssp),
        ("sspPrefix", d.ssp_prefix),
        ("sspPattern", d.ssp_pattern),
        ("mimeType", d.mime_type),
    ]
    for attr_name, val in mapping:
        if val is not None:
            attrs.append(_android_str(attr_name, val))
    return Element("data", attrs, [])


def _build_intent_filter_element(flt: IntentFilterSpec) -> Element:
    attrs: list[Attr] = []
    if flt.priority is not None:
        attrs.append(_android_int("priority", flt.priority))
    if flt.auto_verify:
        attrs.append(_android_bool("autoVerify", True))

    children: list[Element] = []
    for action in flt.actions:
        children.append(Element("action", [_android_str("name", action)], []))
    for cat in flt.categories:
        children.append(Element("category", [_android_str("name", cat)], []))
    for data in flt.data:
        children.append(_build_data_element(data))
    return Element("intent-filter", attrs, children)


def build_manifest_tree(spec: ManifestSpec) -> Element:
    root_attrs: list[Attr] = [
        Attr(None, "package", TYPE_STRING, spec.package_name),
        _android_int("versionCode", spec.version_code),
        _android_str("versionName", spec.version_name),
    ]
    if spec.shared_user_id:
        root_attrs.append(_android_str("sharedUserId", spec.shared_user_id))

    root_children: list[Element] = [
        Element(
            "uses-sdk",
            [
                _android_int("minSdkVersion", spec.min_sdk),
                _android_int("targetSdkVersion", spec.target_sdk),
            ],
            [],
        )
    ]

    for perm in spec.permissions:
        root_children.append(Element("uses-permission", [_android_str("name", perm)], []))

    for cperm in spec.custom_permissions:
        root_children.append(
            Element(
                "permission",
                [
                    _android_str("name", cperm.name),
                    _android_hex("protectionLevel", _parse_protection_level(cperm.protection_level)),
                ],
                [],
            )
        )

    if spec.queries_packages or spec.queries_actions or spec.queries_authorities:
        q_children: list[Element] = []
        for qpkg in spec.queries_packages:
            q_children.append(Element("package", [_android_str("name", qpkg)], []))
        for qact in spec.queries_actions:
            q_children.append(
                Element("intent", [], [Element("action", [_android_str("name", qact)], [])])
            )
        for qauth in spec.queries_authorities:
            q_children.append(Element("provider", [_android_str("authorities", qauth)], []))
        root_children.append(Element("queries", [], q_children))

    app_attrs: list[Attr] = [
        _android_str("label", spec.label),
        _android_bool("allowBackup", False),
        _android_bool("extractNativeLibs", False),
    ]
    if spec.debuggable:
        app_attrs.append(_android_bool("debuggable", True))
    if spec.process_name:
        app_attrs.append(_android_str("process", spec.process_name))

    app_children: list[Element] = []

    for md in spec.meta_data:
        md_attrs = [_android_str("name", md.name)]
        if md.value is not None:
            md_attrs.append(_android_str("value", md.value))
        elif md.resource is not None:
            md_attrs.append(_android_ref("resource", md.resource))
        app_children.append(Element("meta-data", md_attrs, []))

    # 1. Silent wakeup BootstrapProvider (always exported=true, guarded by Binder.getCallingUid)
    app_children.append(
        Element(
            "provider",
            [
                _android_str("name", "dev.catdroid.agent.BootstrapProvider"),
                _android_str("authorities", spec.bootstrap_authority),
                _android_bool("exported", True),
                _android_bool("enabled", True),
                _android_int("initOrder", 100),
            ],
            [],
        )
    )

    # 2. Passive/Active sink ProbeProvider
    provider_attrs = [
        _android_str("name", "dev.catdroid.agent.sink.ProbeProvider"),
        _android_str("authorities", spec.effective_sink_authority),
        _android_bool("exported", spec.sink_exported),
        _android_bool("enabled", True),
        _android_bool("grantUriPermissions", spec.sink_grant_uri_permissions),
    ]
    if spec.sink_read_permission:
        provider_attrs.append(_android_str("readPermission", spec.sink_read_permission))
    if spec.sink_write_permission:
        provider_attrs.append(_android_str("writePermission", spec.sink_write_permission))
    app_children.append(Element("provider", provider_attrs, []))

    # 3. Foreground BAL-bypass TrampolineActivity (NO screenOrientation!)
    app_children.append(
        Element(
            "activity",
            [
                _android_str("name", "dev.catdroid.agent.TrampolineActivity"),
                _android_ref("theme", THEME_TRANSLUCENT_NO_TITLE_BAR),
                _android_bool("exported", True),
                _android_bool("excludeFromRecents", True),
                # noHistory MUST be false: the trampoline has to survive startActivityForResult
                # so onActivityResult can deliver the target's result intent back to CatDroid.
                _android_bool("noHistory", False),
                _android_str("taskAffinity", ""),
            ],
            [],
        )
    )

    # 4. Sink ProbeActivity (exported=true whenever intent-filters exist or by default)
    probe_act_exported = True
    probe_act_children = [_build_intent_filter_element(f) for f in spec.activity_filters]
    probe_act_attrs = [
        _android_str("name", "dev.catdroid.agent.sink.ProbeActivity"),
        _android_ref("theme", THEME_TRANSLUCENT_NO_TITLE_BAR),
        _android_bool("exported", probe_act_exported),
        _android_bool("excludeFromRecents", True),
        # noHistory must stay false: a noHistory activity that finishes from onCreate is
        # torn down before it can hand its setResult() data back to the caller.
        _android_bool("noHistory", False),
    ]
    if spec.probe_activity_task_affinity is not None:
        probe_act_attrs.append(_android_str("taskAffinity", spec.probe_activity_task_affinity))
    if spec.probe_activity_launch_mode is not None:
        probe_act_attrs.append(
            _android_int("launchMode", LAUNCH_MODE_CODES[spec.probe_activity_launch_mode])
        )
    app_children.append(Element("activity", probe_act_attrs, probe_act_children))

    # 5. Sink ProbeReceiver
    probe_rcv_children = [_build_intent_filter_element(f) for f in spec.receiver_filters]
    app_children.append(
        Element(
            "receiver",
            [
                _android_str("name", "dev.catdroid.agent.sink.ProbeReceiver"),
                _android_bool("exported", True),
                _android_bool("enabled", True),
            ],
            probe_rcv_children,
        )
    )

    # 6. Exported Messenger ProbeService (bait for bind/msg/service-start probes).
    app_children.append(
        Element(
            "service",
            [
                _android_str("name", "dev.catdroid.agent.sink.ProbeService"),
                _android_bool("exported", True),
                _android_bool("enabled", True),
            ],
            [_build_intent_filter_element(f) for f in spec.service_filters],
        )
    )

    root_children.append(Element("application", app_attrs, app_children))
    tree = Element("manifest", root_attrs, root_children)
    _assign_lines(tree, [1])
    return tree


def _assign_lines(elem: Element, counter: list[int]) -> None:
    elem.line = counter[0]
    counter[0] += 1
    for child in elem.children:
        _assign_lines(child, counter)


class _StringTable:
    """Maintains AXML invariant: resource-backed attr names occupy [0 .. K-1] matching 0x0180 map."""

    def __init__(self) -> None:
        self.resource_attrs: dict[str, int] = {}
        self.other_strings: dict[str, int] = {}
        self._sealed = False
        self._final_index: dict[str, int] = {}
        self.strings: list[str] = []
        self.resource_ids: list[int] = []

    def register_attr(self, attr: Attr) -> None:
        if attr.ns == ANDROID_NS:
            if attr.name not in ANDROID_ATTR_IDS:
                raise KeyError(f"Unknown android:* attribute: {attr.name!r}")
            self.resource_attrs[attr.name] = ANDROID_ATTR_IDS[attr.name]
        else:
            self.other_strings.setdefault(attr.name, 0)
        if attr.ns is not None:
            self.other_strings.setdefault(attr.ns, 0)
        if attr.value_type == TYPE_STRING:
            assert isinstance(attr.value, str)
            self.other_strings.setdefault(attr.value, 0)

    def register_string(self, s: str) -> None:
        self.other_strings.setdefault(s, 0)

    def collect_tree(self, elem: Element) -> None:
        self.register_string(elem.tag)
        for attr in elem.attrs:
            self.register_attr(attr)
        for child in elem.children:
            self.collect_tree(child)

    def seal(self) -> None:
        if self._sealed:
            return
        # Sort resource attributes deterministically by resource ID ascending
        sorted_res = sorted(self.resource_attrs.items(), key=lambda kv: kv[1])
        self.strings = [name for name, _ in sorted_res]
        self.resource_ids = [res_id for _, res_id in sorted_res]

        for idx, name in enumerate(self.strings):
            self._final_index[name] = idx

        # Remove any resource attr name from other_strings to avoid duplicate entries
        for s in sorted(k for k in self.other_strings if k not in self._final_index):
            self._final_index[s] = len(self.strings)
            self.strings.append(s)

        self._sealed = True

    def idx(self, s: str) -> int:
        return self._final_index[s]


def _encode_utf16le_entry(s: str) -> bytes:
    encoded = s.encode("utf-16-le")
    char_len = len(encoded) // 2
    if char_len < 0x8000:
        header = struct.pack("<H", char_len)
    else:
        header = struct.pack("<HH", 0x8000 | (char_len >> 16), char_len & 0xFFFF)
    return header + encoded + b"\x00\x00"


def _build_string_pool_chunk(strings: list[str]) -> bytes:
    count = len(strings)
    offsets: list[int] = []
    entries = bytearray()
    for s in strings:
        offsets.append(len(entries))
        entries.extend(_encode_utf16le_entry(s))

    header_size = 28
    strings_start = header_size + 4 * count
    raw_len = strings_start + len(entries)
    pad = (-raw_len) % 4
    total_size = raw_len + pad

    out = bytearray()
    out.extend(
        struct.pack(
            "<HHIIIII",
            RES_STRING_POOL_TYPE,
            header_size,
            total_size,
            count,
            0,  # styleCount
            0,  # flags: UTF-16LE
            strings_start,
        )
    )
    out.extend(struct.pack("<I", 0))  # stylesStart
    for off in offsets:
        out.extend(struct.pack("<I", off))
    out.extend(entries)
    out.extend(b"\x00" * pad)
    return bytes(out)


def _build_resource_map_chunk(resource_ids: list[int]) -> bytes:
    total_size = 8 + 4 * len(resource_ids)
    out = bytearray(struct.pack("<HHI", RES_XML_RESOURCE_MAP_TYPE, 8, total_size))
    for rid in resource_ids:
        out.extend(struct.pack("<I", rid))
    return bytes(out)


def _node_header(chunk_type: int, total_size: int, line: int) -> bytes:
    return struct.pack("<HHIiI", chunk_type, 16, total_size, line, 0xFFFFFFFF)


def _ns_chunk(chunk_type: int, prefix_idx: int, uri_idx: int, line: int) -> bytes:
    return _node_header(chunk_type, 24, line) + struct.pack("<ii", prefix_idx, uri_idx)


def _attr_sort_key(attr: Attr) -> tuple[int, int, str]:
    if attr.ns == ANDROID_NS:
        return (0, ANDROID_ATTR_IDS[attr.name], attr.name)
    return (1, 0, attr.name)


def _emit_element_chunks(elem: Element, st: _StringTable, out: bytearray) -> None:
    sorted_attrs = sorted(elem.attrs, key=_attr_sort_key)
    attr_count = len(sorted_attrs)
    chunk_size = 16 + 20 + 20 * attr_count

    out.extend(_node_header(RES_XML_START_ELEMENT_TYPE, chunk_size, elem.line))
    out.extend(
        struct.pack(
            "<iiHHHHHH",
            -1,  # element namespace
            st.idx(elem.tag),
            20,  # attributeStart
            20,  # attributeSize
            attr_count,
            0,  # idIndex
            0,  # classIndex
            0,  # styleIndex
        )
    )

    for attr in sorted_attrs:
        ns_idx = st.idx(attr.ns) if attr.ns is not None else -1
        name_idx = st.idx(attr.name)
        if attr.value_type == TYPE_STRING:
            assert isinstance(attr.value, str)
            val_idx = st.idx(attr.value)
            raw_val = val_idx
            data_word = val_idx & 0xFFFFFFFF
        else:
            assert isinstance(attr.value, int)
            raw_val = -1
            data_word = attr.value & 0xFFFFFFFF

        out.extend(
            struct.pack(
                "<iiiHBBI",
                ns_idx,
                name_idx,
                raw_val,
                8,  # Res_value size
                0,  # res0
                attr.value_type,
                data_word,
            )
        )

    for child in elem.children:
        _emit_element_chunks(child, st, out)

    out.extend(_node_header(RES_XML_END_ELEMENT_TYPE, 24, elem.line))
    out.extend(struct.pack("<ii", -1, st.idx(elem.tag)))


def compile_manifest(spec: ManifestSpec) -> bytes:
    """Compile ManifestSpec into a binary AndroidManifest.xml (AXML)."""
    tree = build_manifest_tree(spec)

    st = _StringTable()
    st.register_string(ANDROID_PREFIX)
    st.register_string(ANDROID_NS)
    st.collect_tree(tree)
    st.seal()

    sp_chunk = _build_string_pool_chunk(st.strings)
    rmap_chunk = _build_resource_map_chunk(st.resource_ids)

    body = bytearray()
    prefix_idx = st.idx(ANDROID_PREFIX)
    uri_idx = st.idx(ANDROID_NS)
    body.extend(_ns_chunk(RES_XML_START_NAMESPACE_TYPE, prefix_idx, uri_idx, 1))
    _emit_element_chunks(tree, st, body)
    body.extend(_ns_chunk(RES_XML_END_NAMESPACE_TYPE, prefix_idx, uri_idx, tree.line))

    total_size = 8 + len(sp_chunk) + len(rmap_chunk) + len(body)
    return struct.pack("<HHI", RES_XML_TYPE, 8, total_size) + sp_chunk + rmap_chunk + bytes(body)
