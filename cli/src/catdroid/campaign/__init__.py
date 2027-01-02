"""Campaign tooling: bounded surface sweeps, cross-session diffs, and evidence reports."""

from catdroid.campaign.diff import PUBLIC_OP_ALIASES, normalize_agent_op, run_diff
from catdroid.campaign.report import export_evidence_report
from catdroid.campaign.sweeper import collect_exported_components, normalize_kinds, sweep_surface

__all__ = [
    "PUBLIC_OP_ALIASES",
    "collect_exported_components",
    "export_evidence_report",
    "normalize_agent_op",
    "normalize_kinds",
    "run_diff",
    "sweep_surface",
]
