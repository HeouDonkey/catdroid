"""NDJSON protocol transport and typed-value shorthands for CatDroid device probes."""

from catdroid.protocol.client import IDEMPOTENT_OPS, AgentClient, ProtocolError, format_tool_error
from catdroid.protocol.typed import (
    build_intent_spec,
    parse_extras,
    parse_invoke_arg,
    parse_json_array,
    parse_json_object,
    parse_parcel_arg,
    parse_shorthand,
)

__all__ = [
    "IDEMPOTENT_OPS",
    "AgentClient",
    "ProtocolError",
    "format_tool_error",
    "build_intent_spec",
    "parse_extras",
    "parse_invoke_arg",
    "parse_json_array",
    "parse_json_object",
    "parse_parcel_arg",
    "parse_shorthand",
]
