"""Campaign mixin: bounded surface sweeps, cross-session diffs, batch ops, and evidence export.

The heavy lifting lives in :mod:`catdroid.campaign`; this mixin only binds it to a live session so
the same campaigns are available from Python, the CLI, and the MCP server.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

_BATCH_LIMIT = 25


class _CampaignMixin:
    """Sweep exported components, diff two probe personas, run op batches, and export audit evidence."""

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
        include_raw: bool = False,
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
            include_raw=include_raw,
        )

    def batch(
        self,
        ops: list[dict[str, Any]],
        *,
        stop_on_error: bool = False,
    ) -> dict[str, Any]:
        """Execute 1..25 probe operations sequentially on this session's keep-alive connection.

        Accepts both public SDK/CLI op aliases (``env``, ``vis_packages``, ``fs``, ``binder_list``,
        etc.) and internal NDJSON wire op names. Reports ``failed_count`` in ``data`` and sets
        top-level ``ok=False`` when every executed item fails.
        """
        from catdroid.campaign.diff import normalize_agent_op
        from catdroid.core.errors import format_tool_error

        if not isinstance(ops, list) or not 1 <= len(ops) <= _BATCH_LIMIT:
            raise ValueError("batch requires 1..25 ops")

        started = time.monotonic()
        results: list[Any] = []
        stopped_early = False
        for idx, item in enumerate(ops):
            op_label = ""
            if not isinstance(item, dict) or not isinstance(item.get("op"), str) or not item["op"].strip():
                raw_entry: Any = format_tool_error(
                    ValueError("each batch op requires a non-empty string 'op'")
                )
            else:
                op_label = item["op"].strip()
                params = item.get("params")
                if params is not None and not isinstance(params, dict):
                    raw_entry = format_tool_error(
                        ValueError("batch op 'params' must be an object when provided")
                    )
                else:
                    resolved_op, resolved_params = normalize_agent_op(item["op"], params)
                    op_label = resolved_op
                    try:
                        raw_entry = self._call(resolved_op, resolved_params)
                    except Exception as exc:  # noqa: BLE001 - one failing op must not abort the batch
                        raw_entry = format_tool_error(exc)
            entry = (
                dict(raw_entry)
                if isinstance(raw_entry, dict)
                else {"ok": False, "outcome": "error", "data": raw_entry}
            )
            entry["index"] = idx
            entry["op"] = op_label
            results.append(entry)
            if stop_on_error and not entry.get("ok", False):
                stopped_early = True
                break

        failed_count = sum(
            1 for r in results if not (isinstance(r, dict) and r.get("ok", False))
        )
        succeeded_count = len(results) - failed_count
        all_failed = len(results) > 0 and failed_count == len(results)
        top_error = (
            {
                "code": "ERR_BATCH_FAILED",
                "message": f"All {failed_count} batch operation(s) failed",
                "details": {"failed_count": failed_count, "requested": len(ops)},
            }
            if all_failed
            else None
        )
        return {
            "ok": not all_failed,
            "outcome": "error" if all_failed else "allowed",
            "serial": getattr(self, "serial", None),
            "duration_ms": int((time.monotonic() - started) * 1000),
            "count": len(results),
            "requested": len(ops),
            "failed_count": failed_count,
            "stopped_early": stopped_early,
            "results": results,
            "data": {
                "count": len(results),
                "requested": len(ops),
                "succeeded_count": succeeded_count,
                "failed_count": failed_count,
                "stopped_early": stopped_early,
                "results": results,
            },
            "error": top_error,
        }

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
