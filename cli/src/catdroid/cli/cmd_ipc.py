"""Compatibility facade re-exporting all split IPC Typer sub-apps."""

from catdroid.cli.cmd_activity import activity_app
from catdroid.cli.cmd_broadcast import broadcast_app
from catdroid.cli.cmd_provider import provider_app
from catdroid.cli.cmd_service import handle_app, service_app
from catdroid.cli.cmd_sink_bait import bait_app, sink_app

__all__ = [
    "activity_app",
    "bait_app",
    "broadcast_app",
    "handle_app",
    "provider_app",
    "service_app",
    "sink_app",
]
