"""Thin, token-budgeted stdio MCP server exposing CatDroid's probe surface to AI agents.

Design rules:

* **stdout is sacred.** Only the MCP JSON-RPC transport may write to stdout. Every
  diagnostic in this module goes through ``sys.stderr`` (or nowhere at all), so a client
  never sees a stray banner corrupting the protocol stream.
* **Never crash.** Every tool wraps the SDK call and converts exceptions into the canonical
  ``format_tool_error`` JSON payload (``ok: false``) instead of raising.
* **Never flood context.** Every result passes through :func:`truncate_for_llm` first.
* **Orthogonal tools.** Sixteen high-cohesion tools map 1:1 onto CatDroid subsystems, plus three
  read-only MCP resources for cheap state inspection.

The tools live in ``tools_core`` (devices/device/spawn/perm/recon), ``tools_ui`` (ui),
``tools_ipc`` (activity/broadcast/provider/service/sink_bait), ``tools_lowlevel``
(binder/socket/dex_run), ``tools_campaign`` (campaign + the ``catdroid://devices|presets|probes``
resources), and ``tools_demo`` (demo); shared plumbing lives in ``_core``. This module is the
facade: importing it registers every tool, and it re-exports the SDK-facing names the tools
resolve dynamically so monkeypatching ``catdroid.mcp.server.<name>`` keeps working.
"""

from __future__ import annotations

from catdroid.adb import list_devices
from catdroid.mcp._core import (  # noqa: F401 - facade re-exports
    _DEFAULT_PKG,
    _HANDLED_ERRORS,
    _bait_rows,
    _guard,
    _intent_spec,
    _parcel_args,
    _session,
    mcp_server,
)
from catdroid.mcp.tools_campaign import (  # noqa: F401 - importing registers the tool/resources
    catdroid_campaign,
    resource_devices,
    resource_presets,
    resource_probes,
)
from catdroid.mcp.tools_core import (  # noqa: F401 - importing registers the tools
    catdroid_device,
    catdroid_devices,
    catdroid_perm,
    catdroid_recon,
    catdroid_spawn,
)
from catdroid.mcp.tools_demo import (  # noqa: F401 - importing registers the tool
    catdroid_demo,
)
from catdroid.mcp.tools_ipc import (  # noqa: F401 - importing registers the tools
    catdroid_activity,
    catdroid_broadcast,
    catdroid_provider,
    catdroid_service,
    catdroid_sink_bait,
)
from catdroid.mcp.tools_lowlevel import (  # noqa: F401 - importing registers the tools
    catdroid_binder,
    catdroid_dex_run,
    catdroid_socket,
)
from catdroid.mcp.tools_ui import (  # noqa: F401 - importing registers the tool
    catdroid_ui,
)
from catdroid.protocol import format_tool_error, parse_parcel_arg
from catdroid.sdk import CatDroidSession
from catdroid.spawn import (
    ManifestSpec,
    build_probe_apk,
    derive_package_for_alias,
    parse_custom_permission_spec,
    parse_intent_filter_spec,
    parse_meta_data_spec,
    resolve_permissions,
)
from catdroid.spawn.apk_builder import load_agent_dex
from catdroid.toolchain import inspect_toolchain

__all__ = [
    "_DEFAULT_PKG",
    "_HANDLED_ERRORS",
    "_bait_rows",
    "_guard",
    "_intent_spec",
    "_parcel_args",
    "_session",
    "CatDroidSession",
    "ManifestSpec",
    "build_probe_apk",
    "catdroid_activity",
    "catdroid_binder",
    "catdroid_broadcast",
    "catdroid_campaign",
    "catdroid_demo",
    "catdroid_device",
    "catdroid_devices",
    "catdroid_dex_run",
    "catdroid_perm",
    "catdroid_provider",
    "catdroid_recon",
    "catdroid_service",
    "catdroid_sink_bait",
    "catdroid_socket",
    "catdroid_spawn",
    "catdroid_ui",
    "derive_package_for_alias",
    "format_tool_error",
    "inspect_toolchain",
    "list_devices",
    "load_agent_dex",
    "mcp_server",
    "parse_custom_permission_spec",
    "parse_intent_filter_spec",
    "parse_meta_data_spec",
    "parse_parcel_arg",
    "resolve_permissions",
    "resource_devices",
    "resource_presets",
    "resource_probes",
    "run_stdio_server",
]


def run_stdio_server() -> None:
    """Run the MCP server over stdio. Never write to stdout outside the transport."""
    mcp_server.run(transport="stdio")
