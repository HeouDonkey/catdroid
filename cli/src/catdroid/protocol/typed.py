"""Shorthand typed-value parser for CatDroid Intent extras, Bundle data, and ContentValues.

Wire format mirrors the Java ``TypedValueCodec`` typed envelopes::

    {"t": "s", "v": "hello"}
    {"t": "b64", "v": "AAECAw=="}

Shorthands keep the CLI ergonomic::

    s:hello  i:42  l:9000000000  z:true  f:1.5  d:2.5  b64:AAEC
    uri:content://x/y  comp:pkg/.Cls  ia:1,2,3  la:1,2  sa:a,b  sal:a,b
    ial:1,2  binder:b_001  bundle:{"k":1}  intent:{"action":"x"}
    pending_intent:{"kind":"activity","intent":{"action":"x"}}

Untyped values fall back to JSON (bool/int/float/object/array) and finally to strings.
"""

from __future__ import annotations

import json
from typing import Any

_JSON_SCALARS = {"true", "false", "null"}


def _split_list(raw: str) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",")]


def _parse_ints(raw: str) -> list[int]:
    return [int(item) for item in _split_list(raw) if item]


def _parse_longs(raw: str) -> list[int]:
    return [int(item) for item in _split_list(raw) if item]


def _parse_bool(raw: str) -> bool:
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off", ""}:
        return False
    raise ValueError(f"Invalid boolean shorthand value: {raw!r}")


def _load_json(raw: str, *, what: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {what} shorthand: {exc}") from exc


def _untyped(raw: str) -> Any:
    text = raw.strip()
    lowered = text.lower()
    if lowered in _JSON_SCALARS:
        return _load_json(lowered, what="value")
    if text and (text.lstrip("-").isdigit()):
        try:
            return int(text)
        except ValueError:
            pass
    try:
        if text and any(ch in text for ch in ".eE") and text.lstrip("-+").replace(".", "", 1).isdigit():
            return float(text)
    except ValueError:
        pass
    if text.startswith(("{", "[")):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return raw
    return raw


_SHORTHANDS: dict[str, Any] = {
    "s": lambda v: {"t": "s", "v": v},
    "string": lambda v: {"t": "s", "v": v},
    "i": lambda v: {"t": "i", "v": int(v)},
    "int": lambda v: {"t": "i", "v": int(v)},
    "l": lambda v: {"t": "l", "v": int(v)},
    "long": lambda v: {"t": "l", "v": int(v)},
    "z": lambda v: {"t": "z", "v": _parse_bool(v)},
    "bool": lambda v: {"t": "z", "v": _parse_bool(v)},
    "f": lambda v: {"t": "f", "v": float(v)},
    "float": lambda v: {"t": "f", "v": float(v)},
    "d": lambda v: {"t": "d", "v": float(v)},
    "double": lambda v: {"t": "d", "v": float(v)},
    "b64": lambda v: {"t": "b64", "v": v},
    "bytes": lambda v: {"t": "b64", "v": v},
    "uri": lambda v: {"t": "uri", "v": v},
    "comp": lambda v: {"t": "comp", "v": v},
    "component": lambda v: {"t": "comp", "v": v},
    "ia": lambda v: {"t": "ia", "v": _parse_ints(v)},
    "la": lambda v: {"t": "la", "v": _parse_longs(v)},
    "sa": lambda v: {"t": "sa", "v": _split_list(v)},
    "sal": lambda v: {"t": "sal", "v": _split_list(v)},
    "ial": lambda v: {"t": "ial", "v": _parse_ints(v)},
    "binder": lambda v: {"t": "binder", "v": v},
    "bundle": lambda v: {"t": "bundle", "v": _load_json(v, what="bundle")},
    "intent": lambda v: {"t": "intent", "v": _load_json(v, what="intent")},
    "pending_intent": lambda v: {"t": "pending_intent", "v": _load_json(v, what="pending_intent")},
}


def parse_shorthand(raw: str) -> Any:
    """Parse a single ``prefix:value`` shorthand, falling back to untyped JSON/scalar parsing."""
    text = raw if isinstance(raw, str) else str(raw)
    prefix, sep, rest = text.partition(":")
    if sep:
        handler = _SHORTHANDS.get(prefix.strip().lower())
        if handler is not None:
            return handler(rest)
    return _untyped(text)


def parse_extras(pairs: list[str] | None) -> dict[str, Any]:
    """Parse repeated ``key=value`` extras into a JSON object of typed values."""
    extras: dict[str, Any] = {}
    for raw in pairs or []:
        if "=" not in raw:
            raise ValueError(f"Expected key=value for extra, got {raw!r}")
        key, value = raw.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"Empty extra key in {raw!r}")
        extras[key] = parse_shorthand(value)
    return extras


def parse_json_object(raw: str | None, *, what: str = "JSON object") -> dict[str, Any] | None:
    if raw is None or raw.strip() == "":
        return None
    parsed = _load_json(raw, what=what)
    if not isinstance(parsed, dict):
        raise ValueError(f"{what} must be a JSON object")
    return parsed


def parse_json_array(raw: str | None, *, what: str = "JSON array") -> list[Any] | None:
    if raw is None or raw.strip() == "":
        return None
    parsed = _load_json(raw, what=what)
    if not isinstance(parsed, list):
        raise ValueError(f"{what} must be a JSON array")
    return parsed


def build_intent_spec(
    *,
    action: str = "",
    data_uri: str = "",
    mime_type: str = "",
    categories: list[str] | None = None,
    target_pkg: str = "",
    component: str = "",
    flags: list[str] | None = None,
    extras: list[str] | None = None,
    clip_uris: list[str] | None = None,
    selector: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble an Intent spec object matching the Java ``buildIntent`` schema."""
    spec: dict[str, Any] = {}
    if action:
        spec["action"] = action
    if data_uri:
        spec["data_uri"] = data_uri
    if mime_type:
        spec["mime_type"] = mime_type
    if categories:
        spec["categories"] = list(categories)
    if target_pkg:
        spec["package"] = target_pkg
    if component:
        spec["component"] = component
    if flags:
        spec["flags"] = list(flags)
    parsed_extras = parse_extras(extras)
    if parsed_extras:
        spec["extras"] = parsed_extras
    if clip_uris:
        spec["clip_data_uris"] = list(clip_uris)
    if selector:
        spec["selector"] = selector
    return spec

# --------------------------------------------------------------------------- Parcel args

_PARCEL_SCALARS: dict[str, Any] = {
    "i": lambda v: {"t": "i32", "v": int(v)},
    "int": lambda v: {"t": "i32", "v": int(v)},
    "i32": lambda v: {"t": "i32", "v": int(v)},
    "l": lambda v: {"t": "i64", "v": int(v)},
    "long": lambda v: {"t": "i64", "v": int(v)},
    "i64": lambda v: {"t": "i64", "v": int(v)},
    "f": lambda v: {"t": "f32", "v": float(v)},
    "float": lambda v: {"t": "f32", "v": float(v)},
    "f32": lambda v: {"t": "f32", "v": float(v)},
    "d": lambda v: {"t": "f64", "v": float(v)},
    "double": lambda v: {"t": "f64", "v": float(v)},
    "f64": lambda v: {"t": "f64", "v": float(v)},
    "z": lambda v: {"t": "bool", "v": _parse_bool(v)},
    "bool": lambda v: {"t": "bool", "v": _parse_bool(v)},
    "boolean": lambda v: {"t": "bool", "v": _parse_bool(v)},
    "byte": lambda v: {"t": "byte", "v": int(v)},
    "s": lambda v: {"t": "str", "v": v},
    "string": lambda v: {"t": "str", "v": v},
    "str": lambda v: {"t": "str", "v": v},
    "str8": lambda v: {"t": "str8", "v": v},
    "b64": lambda v: {"t": "bytes", "v": v},
    "bytes": lambda v: {"t": "bytes", "v": v},
    "token": lambda v: {"t": "token", "v": v},
    "binder": lambda v: {"t": "binder", "v": v},
    "ia": lambda v: {"t": "i32a", "v": _parse_ints(v)},
    "i32a": lambda v: {"t": "i32a", "v": _parse_ints(v)},
    "la": lambda v: {"t": "i64a", "v": _parse_longs(v)},
    "i64a": lambda v: {"t": "i64a", "v": _parse_longs(v)},
    "sa": lambda v: {"t": "stra", "v": _split_list(v)},
    "stra": lambda v: {"t": "stra", "v": _split_list(v)},
    "sal": lambda v: {"t": "strl", "v": _split_list(v)},
    "strl": lambda v: {"t": "strl", "v": _split_list(v)},
}


def _parse_parcel_ops(raw: str, *, what: str) -> list[dict[str, Any]]:
    parsed = _load_json(raw, what=what)
    if not isinstance(parsed, list):
        raise ValueError(f"{what} must be a JSON array of typed ops")
    ops: list[dict[str, Any]] = []
    for item in parsed:
        if isinstance(item, str):
            ops.append(parse_parcel_arg(item))
        elif isinstance(item, dict) and "t" in item:
            ops.append(item)
        else:
            raise ValueError(f"{what} entries must be typed objects or shorthand strings")
    return ops


def _parcelable_spec_or_text(payload: str, *, kind: str) -> Any:
    """Return a JSON object when ``payload`` starts with ``{``, otherwise the raw string shorthand."""
    text = payload.strip()
    if text.startswith("{"):
        spec = _load_json(text, what=f"parcelable:{kind}")
        if not isinstance(spec, dict):
            raise ValueError(f"parcelable:{kind} must be a JSON object")
        return spec
    if not text:
        raise ValueError(f"Parcelable {kind!r} requires a JSON object or a string value")
    return text


def parse_parcel_arg(raw: str) -> dict[str, Any]:
    """Parse one binder.transact ``--arg`` / ``--reply`` typed value.

    Covers every ``ParcelCodec`` writer: primitives, strings, byte arrays, primitive arrays,
    binders/tokens, AIDL parcelables, nested ``parcel_blob`` sub-parcels, ``clip_data``,
    ``pending_intent`` (registered ``pi_*`` id or inline spec), and pipe-backed ``pfd`` payloads.
    """
    text = raw if isinstance(raw, str) else str(raw)
    if not text:
        raise ValueError("Empty parcel argument")

    prefix_raw, sep, rest = text.partition(":")
    key = prefix_raw.strip().lower()
    if not sep:
        if key == "null":
            return {"t": "null"}
        if key == "binder_null":
            return {"t": "binder_null"}
        raise ValueError(f"Expected prefix:value parcel argument, got {raw!r}")

    if key == "null":
        return {"t": "null"}
    if key == "binder_null":
        return {"t": "binder_null"}

    handler = _PARCEL_SCALARS.get(key)
    if handler is not None:
        return handler(rest)

    if key == "parcelable":
        kind_raw, sep2, payload = rest.partition(":")
        kind = kind_raw.strip().lower()
        if not sep2 and kind not in {"attribution_source"}:
            raise ValueError(f"Parcelable {raw!r} requires a value after 'parcelable:{kind}:'")
        if kind in {"intent", "bundle", "work_source"}:
            spec = _load_json(payload, what=f"parcelable:{kind}")
            if not isinstance(spec, dict):
                raise ValueError(f"parcelable:{kind} must be a JSON object")
            return {"t": f"parcelable:{kind}", "v": spec}
        if kind in {"uri", "component"}:
            return {"t": f"parcelable:{kind}", "v": payload}
        if kind == "user_handle":
            return {"t": "parcelable:user_handle", "v": int(payload)}
        if kind == "attribution_source":
            tag = payload.strip() if sep2 and payload.strip() else None
            return {"t": "parcelable:attribution_source", "v": tag}
        if kind == "clip_data":
            spec = _parcelable_spec_or_text(payload, kind=kind)
            return {"t": "parcelable:clip_data", "v": spec}
        if kind == "pending_intent":
            value: Any = payload.strip()
            if value.startswith("{"):
                value = _load_json(value, what="parcelable:pending_intent")
                if not isinstance(value, dict):
                    raise ValueError("parcelable:pending_intent must be a JSON object or a pi_* id")
            elif not value:
                raise ValueError("parcelable:pending_intent requires a pi_* id or a JSON object")
            return {"t": "parcelable:pending_intent", "v": value}
        if kind == "pfd":
            spec = _load_json(payload, what="parcelable:pfd")
            if not isinstance(spec, dict):
                raise ValueError("parcelable:pfd must be a JSON object")
            return {"t": "parcelable:pfd", "v": spec}
        raise ValueError(f"Unknown parcelable kind: {kind!r}")

    if key == "parcel_blob":
        if not rest.strip():
            raise ValueError("parcel_blob requires a JSON ops array")
        parsed = _load_json(rest, what="parcel_blob")
        if isinstance(parsed, list):
            return {
                "t": "parcel_blob",
                "v": _parse_parcel_ops(json.dumps(parsed), what="parcel_blob"),
                "include_header_size": True,
            }
        if isinstance(parsed, dict) and "ops" in parsed:
            ops = _parse_parcel_ops(json.dumps(parsed["ops"]), what="parcel_blob.ops")
            return {
                "t": "parcel_blob",
                "v": ops,
                "include_header_size": bool(parsed.get("include_header_size", True)),
            }
        raise ValueError("parcel_blob must be a JSON array or {'ops': [...], 'include_header_size': bool}")

    raise ValueError(f"Unknown parcel argument prefix: {key!r}")


def parse_invoke_arg(raw: Any) -> Any:
    """Parse one ``binder.invoke`` argument: typed shorthand, JSON scalar/container, or plain string."""
    if not isinstance(raw, str):
        return raw
    prefix, sep, _ = raw.partition(":")
    key = prefix.strip().lower()
    if not sep and key == "binder_null":
        return parse_parcel_arg(raw)
    if sep and (key in _PARCEL_SCALARS or key in {"binder_null", "parcelable"}):
        return parse_parcel_arg(raw)
    return _untyped(raw)
