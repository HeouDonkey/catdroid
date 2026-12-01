"""Campaign mixin: bounded surface sweeps, cross-session diffs, and evidence export.

The heavy lifting lives in :mod:`catdroid.campaign`; this mixin only binds it to a live session so
the same campaigns are available from Python, the CLI, and the MCP server.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


class _CampaignMixin:
    """Sweep exported components, diff two probe personas, and export audit evidence."""

    def sweep(
        self,
        target_pkg: str,
        *,
        kinds: list[str] | None = None,
        limit: int = 30,
        active: bool = False,
        launch_activities: bool = False,
        include_protected: bool = False,
        observe: bool = False,
    ) -> dict[str, Any]:
        """Probe every exported component of ``target_pkg`` within a bounded budget."""
        import catdroid.campaign as _campaign

        return _campaign.sweep_surface(
            self,
            target_pkg,
            kinds=kinds,
            limit=limit,
            active=active,
            launch_activities=launch_activities,
            include_protected=include_protected,
            observe=observe,
        )

    def diff_with(
        self,
        other_session: Any,
        target_pkg: str,
        *,
        mode: str = "surface",
        op: str | None = None,
        params: dict[str, Any] | None = None,
        kinds: list[str] | None = None,
        limit: int = 30,
        active: bool = False,
        launch_activities: bool = False,
        include_protected: bool = False,
    ) -> dict[str, Any]:
        """Diff this session's view of ``target_pkg`` against another probe session."""
        import catdroid.campaign as _campaign

        return _campaign.run_diff(
            self,
            other_session,
            target_pkg,
            mode=mode,
            op=op,
            params=params,
            kinds=kinds,
            limit=limit,
            active=active,
            launch_activities=launch_activities,
            include_protected=include_protected,
        )

    def export_report(
        self,
        payload: dict[str, Any],
        out_dir: str | Path,
        *,
        title: str | None = None,
    ) -> dict[str, Any]:
        """Write ``evidence.json`` and a defensive ``report.md`` for an evidence payload."""
        import catdroid.campaign as _campaign

        return _campaign.export_evidence_report(payload, out_dir, title=title)
