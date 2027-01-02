"""Wave 2 / Task B2: bounded surface sweeps, cross-session diffs, and evidence reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.campaign import (
    collect_exported_components,
    export_evidence_report,
    normalize_kinds,
    run_diff,
    sweep_surface,
)
from catdroid.protocol import ProtocolError

TARGET = "com.target.app"
PROBE = "dev.catdroid.agent"


def _surface(
    *,
    visible: bool = True,
    exported: dict[str, list[dict[str, Any]]] | None = None,
    manifest: dict[str, list[dict[str, Any]]] | None = None,
    exists: bool = True,
) -> dict[str, Any]:
    return {
        "package_name": TARGET,
        "exists_on_device": exists,
        "sandbox_comparison": {
            "visible_from_sandbox": visible,
            "exported_components_sandbox": exported
            if exported is not None
            else {
                "activities": [{"name": f"{TARGET}/.Main"}],
                "services": [{"name": f"{TARGET}/.Svc"}],
                "receivers": [{"name": f"{TARGET}/.Rcv"}],
                "providers": [{"name": f"{TARGET}/.Prov", "authority": "com.target.provider"}],
            },
        },
        "manifest_components": manifest or {},
    }


class _SweepSession:
    """Minimal CatDroidSession double recording every probe call in order."""

    serial = "EMU-B2"
    alias = "default"
    pkg = PROBE
    user_id = None

    def __init__(
        self,
        surface_data: dict[str, Any],
        *,
        outcomes: dict[tuple[str, str], str] | None = None,
        raising: dict[tuple[str, str], BaseException] | None = None,
    ) -> None:
        self.surface_data = surface_data
        self.outcomes = outcomes or {}
        self.raising = raising or {}
        self.calls: list[tuple[Any, ...]] = []

    def _outcome(self, key: tuple[str, str]) -> str:
        if key in self.raising:
            raise self.raising[key]
        return self.outcomes.get(key, "allowed")

    def surface(self, target_pkg: str, *, with_agent: bool = True, with_manifest: bool = True) -> dict[str, Any]:
        self.calls.append(("surface", target_pkg, with_agent, with_manifest))
        return {"ok": True, "outcome": "allowed", "serial": self.serial, "data": self.surface_data, "error": None}

    def vis_resolve(self, **kwargs: Any) -> dict[str, Any]:
        key = (str(kwargs.get("kind")), str(kwargs.get("component")))
        self.calls.append(("vis_resolve", key))
        outcome = self._outcome(key)
        return {
            "ok": True,
            "outcome": outcome,
            "data": {"count": 1 if outcome == "allowed" else 0, "matches": [{"name": key[1], "exported": True}]},
            "error": None if outcome == "allowed" else {"code": "ERR_RESOLVE", "message": outcome},
        }

    def activity_start(self, intent_spec: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        key = ("activity", str(intent_spec.get("component")))
        self.calls.append(("activity_start", key, kwargs.get("mode")))
        outcome = self._outcome(key)
        return {"ok": True, "outcome": outcome, "data": {"launch_id": "x"}, "error": None}

    def service_bind(self, intent_spec: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        key = ("service", str(intent_spec.get("component")))
        self.calls.append(("service_bind", key))
        outcome = self._outcome(key)
        data: dict[str, Any] = {}
        if outcome == "allowed":
            data["handle_id"] = "handle-1"
        return {"ok": True, "outcome": outcome, "data": data, "error": None}

    def handle_release(self, handle_id: str = "", **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("handle_release", handle_id))
        return {"ok": True, "outcome": "allowed", "data": {}, "error": None}

    def broadcast_send(self, intent_spec: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        key = ("receiver", str(intent_spec.get("component")))
        self.calls.append(("broadcast_send", key))
        return {"ok": True, "outcome": self._outcome(key), "data": {}, "error": None}

    def provider_query(self, uri: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("provider_query", uri, kwargs.get("limit")))
        outcome = self._outcome(("provider", uri))
        return {
            "ok": True,
            "outcome": outcome,
            "data": {"rows": [{"_id": "1"}], "columns": ["_id"]},
            "error": None if outcome == "allowed" else {"code": "ERR_PROVIDER_DENIED", "message": outcome},
        }

    def ops(self) -> list[str]:
        return [call[0] for call in self.calls]


# ---------------------------------------------------------------------------
# Sweeper
# ---------------------------------------------------------------------------


def test_normalize_kinds_accepts_singular_plural_and_commas() -> None:
    assert normalize_kinds(None) == ["activities", "services", "receivers", "providers"]
    assert normalize_kinds([]) == ["activities", "services", "receivers", "providers"]
    assert normalize_kinds(["activity", "service"]) == ["activities", "services"]
    assert normalize_kinds(["receiver,provider", "activities"]) == [
        "receivers",
        "providers",
        "activities",
    ]
    with pytest.raises(ValueError):
        normalize_kinds(["intents"])


def test_collect_exported_components_merges_and_filters() -> None:
    data = _surface(
        exported={
            "activities": [
                {"name": f"{TARGET}/.Main"},
                {"name": f"{TARGET}/.Guarded", "permission": "android.permission.GUARDED"},
            ],
            "providers": [
                {"name": f"{TARGET}/.Prov"},
                {"name": f"{TARGET}/.RwProv", "read_permission": "a.R", "write_permission": "a.W"},
                {"name": f"{TARGET}/.ReadOnlyProv", "read_permission": "a.R"},
            ],
        },
        manifest={
            "activities": [
                {"name": f"{TARGET}/.Main", "exported": True},
                {"name": f"{TARGET}/.Internal", "exported": False},
            ],
            "providers": [{"name": f"{TARGET}/.Prov", "exported": True, "authorities": ["com.target.provider"]}],
        },
    )
    collected = collect_exported_components(data, TARGET)
    activity_names = [entry["component"] for entry in collected["activities"]]
    assert activity_names == [f"{TARGET}/.Main"]  # deduped across sandbox + manifest
    assert f"{TARGET}/.Guarded" not in activity_names  # permission-protected, excluded by default
    provider_names = [entry["component"] for entry in collected["providers"]]
    assert f"{TARGET}/.Prov" in provider_names
    assert f"{TARGET}/.RwProv" not in provider_names
    assert f"{TARGET}/.ReadOnlyProv" in provider_names

    collected_all = collect_exported_components(data, TARGET, include_protected=True)
    assert f"{TARGET}/.Guarded" in [entry["component"] for entry in collected_all["activities"]]
    assert f"{TARGET}/.RwProv" in [entry["component"] for entry in collected_all["providers"]]


def test_collect_exported_components_falls_back_to_dumpsys_rows() -> None:
    data = {
        "exists_on_device": True,
        "resolver_components": {
            "activities": [{"component": f"{TARGET}/.FromDumpsys", "intent_filters": []}],
            "services": [],
            "receivers": [],
            "providers": [],
        },
        "content_provider_authorities": [
            {"authority": "com.target.dump", "provider": f"{TARGET}.DumpProvider"}
        ],
    }
    collected = collect_exported_components(data, TARGET)
    assert [entry["component"] for entry in collected["activities"]] == [f"{TARGET}/.FromDumpsys"]
    providers = collected["providers"]
    assert providers[0]["authorities"] == ["com.target.dump"]


def test_sweep_resolves_activities_services_and_receivers() -> None:
    session = _SweepSession(_surface())
    result = sweep_surface(session, TARGET)

    assert result["ok"] is True
    assert result["outcome"] == "allowed"
    assert result["serial"] == "EMU-B2"
    assert result["probe_package"] == PROBE
    data = result["data"]
    assert data["target_pkg"] == TARGET
    assert data["sandbox_visible"] is True
    assert data["total_probed"] == 4
    assert data["summary"]["accessible"]["count"] == 4

    resolve_calls = [c for c in session.calls if c[0] == "vis_resolve"]
    assert ("vis_resolve", ("activity", f"{TARGET}/.Main")) in resolve_calls
    assert ("vis_resolve", ("service", f"{TARGET}/.Svc")) in resolve_calls
    assert ("vis_resolve", ("receiver", f"{TARGET}/.Rcv")) in resolve_calls
    assert ("provider_query", "content://com.target.provider", 5) in session.calls
    assert "service_bind" not in session.ops()


def test_sweep_active_services_release_every_handle() -> None:
    session = _SweepSession(_surface())
    result = sweep_surface(session, TARGET, kinds=["service"], active=True)

    assert result["data"]["total_probed"] == 1
    assert session.ops() == ["surface", "service_bind", "handle_release"]
    bind_index = session.ops().index("service_bind")
    release_index = session.ops().index("handle_release")
    assert release_index > bind_index
    bind_call = session.calls[bind_index]
    assert bind_call[1] == ("service", f"{TARGET}/.Svc")
    assert session.calls[release_index][1] == "handle-1"
    entry = result["data"]["results"][0]
    assert entry["handle_id"] == "handle-1"
    assert entry["handle_released"] is True


def test_sweep_active_services_skip_release_without_handle() -> None:
    session = _SweepSession(
        _surface(exported={"activities": [], "services": [{"name": f"{TARGET}/.Svc"}], "receivers": [], "providers": []}),
        outcomes={("service", f"{TARGET}/.Svc"): "denied"},
    )
    result = sweep_surface(session, TARGET, kinds=["services"], active=True)
    assert session.ops() == ["surface", "service_bind"]
    assert result["data"]["summary"]["denied"]["count"] == 1


def test_sweep_active_receivers_send_broadcasts() -> None:
    session = _SweepSession(_surface())
    result = sweep_surface(session, TARGET, kinds=["receivers"], active=True)
    assert ("broadcast_send", ("receiver", f"{TARGET}/.Rcv")) in session.calls
    assert result["data"]["results"][0]["probe"] == "broadcast_send"


def test_sweep_launch_activities_uses_trampoline() -> None:
    session = _SweepSession(_surface())
    sweep_surface(session, TARGET, kinds=["activities"], launch_activities=True)
    assert ("activity_start", ("activity", f"{TARGET}/.Main"), "trampoline") in session.calls
    assert "vis_resolve" not in session.ops()


def test_sweep_respects_limit_across_kinds() -> None:
    session = _SweepSession(_surface())
    result = sweep_surface(session, TARGET, limit=2)
    assert result["data"]["total_probed"] == 2
    assert len(result["data"]["results"]) == 2
    assert [r["kind"] for r in result["data"]["results"]] == ["providers", "services"]
    assert result["data"]["summary"]["truncated_by_kind"] == {"receivers": 1, "activities": 1}
    assert [c[0] for c in session.calls] == ["surface", "provider_query", "vis_resolve"]


def test_sweep_filters_protected_components_unless_requested() -> None:
    data = _surface(
        exported={
            "activities": [
                {"name": f"{TARGET}/.Main"},
                {"name": f"{TARGET}/.Guarded", "permission": "android.permission.GUARDED"},
            ],
            "services": [],
            "receivers": [],
            "providers": [],
        }
    )
    session = _SweepSession(data)
    result = sweep_surface(session, TARGET, kinds=["activities"])
    assert result["data"]["total_probed"] == 1
    assert [entry["component"] for entry in result["data"]["results"]] == [f"{TARGET}/.Main"]

    session_all = _SweepSession(data)
    sweep_surface(session_all, TARGET, kinds=["activities"], include_protected=True)
    probed = [c[1][1] for c in session_all.calls if c[0] == "vis_resolve"]
    assert f"{TARGET}/.Guarded" in probed


def test_sweep_not_found_is_canonical() -> None:
    session = _SweepSession(_surface(exists=False))
    result = sweep_surface(session, TARGET)

    assert result == {
        "ok": True,
        "outcome": "not_found",
        "serial": "EMU-B2",
        "target_pkg": TARGET,
        "duration_ms": result["duration_ms"],
        "data": {
            "exists_on_device": False,
            "total_probed": 0,
            "summary": result["data"]["summary"],
            "results": [],
        },
        "error": None,
    }
    assert result["data"]["summary"]["total_probed"] == 0
    assert session.ops() == ["surface"]


def test_sweep_records_probe_failures_without_aborting() -> None:
    data = _surface(
        exported={
            "activities": [
                {"name": f"{TARGET}/.Broken"},
                {"name": f"{TARGET}/.Main"},
            ],
            "services": [],
            "receivers": [],
            "providers": [],
        }
    )
    session = _SweepSession(
        data,
        raising={("activity", f"{TARGET}/.Broken"): ProtocolError("ERR_BOOM", "probe exploded")},
        outcomes={("activity", f"{TARGET}/.Main"): "denied"},
    )
    result = sweep_surface(session, TARGET, kinds=["activities"])

    assert result["data"]["total_probed"] == 2
    broken = result["data"]["results"][0]
    assert broken["outcome"] == "error"
    assert broken["error"]["code"] == "ERR_BOOM"
    assert result["data"]["summary"]["errors"]["count"] == 1
    assert result["data"]["summary"]["denied"]["count"] == 1


def test_sweep_provider_without_authority_is_not_found() -> None:
    data = _surface(
        exported={
            "activities": [],
            "services": [],
            "receivers": [],
            "providers": [{"name": f"{TARGET}/.NoAuthority"}],
        }
    )
    result = sweep_surface(_SweepSession(data), TARGET, kinds=["providers"])
    entry = result["data"]["results"][0]
    assert entry["outcome"] == "not_found"
    assert entry["error"]["code"] == "ERR_PROVIDER_AUTHORITY_MISSING"
    assert result["data"]["summary"]["not_found"]["count"] == 1


# ---------------------------------------------------------------------------
# Diff engine
# ---------------------------------------------------------------------------


def test_diff_surface_reports_visibility_and_exported_differences() -> None:
    left = _SweepSession(
        _surface(
            visible=True,
            exported={
                "activities": [{"name": f"{TARGET}/.LeftOnly"}, {"name": f"{TARGET}/.Shared"}],
                "services": [],
                "receivers": [],
                "providers": [],
            },
        )
    )
    right = _SweepSession(
        _surface(
            visible=False,
            exported={
                "activities": [{"name": f"{TARGET}/.RightOnly"}, {"name": f"{TARGET}/.Shared"}],
                "services": [],
                "receivers": [],
                "providers": [],
            },
        )
    )
    result = run_diff(left, right, TARGET, mode="surface")

    assert result["ok"] is True
    data = result["data"]
    assert data["mode"] == "surface"
    assert data["left"]["serial"] == "EMU-B2"
    assert data["right"]["pkg"] == PROBE
    assert data["sandbox_visibility"] == {"left": True, "right": False, "changed": True}
    assert data["only_left_accessible"] == [{"kind": "activities", "component": f"{TARGET}/.LeftOnly"}]
    assert data["only_right_accessible"] == [{"kind": "activities", "component": f"{TARGET}/.RightOnly"}]
    assert {d["component"] for d in data["visibility_diffs"]} == {
        f"{TARGET}/.LeftOnly",
        f"{TARGET}/.RightOnly",
    }
    assert data["summary"]["identical"] is False
    assert data["summary"]["left_ok"] is True
    assert data["summary"]["right_ok"] is True
    # Raw left/right payloads are omitted by default to keep diff output compact; opt in with include_raw=True.
    assert "left_result" not in data
    assert "right_result" not in data

    raw_result = run_diff(left, right, TARGET, mode="surface", include_raw=True)
    assert raw_result["data"]["left_result"]["ok"] is True
    assert raw_result["data"]["right_result"]["ok"] is True


def test_diff_sweep_compares_per_component_outcomes() -> None:
    shared = {"activities": [{"name": f"{TARGET}/.Differ"}], "services": [], "receivers": [], "providers": []}
    left = _SweepSession(_surface(exported=shared), outcomes={("activity", f"{TARGET}/.Differ"): "allowed"})
    right = _SweepSession(_surface(exported=shared), outcomes={("activity", f"{TARGET}/.Differ"): "denied"})

    result = run_diff(left, right, TARGET, mode="sweep", kinds=["activities"])
    data = result["data"]
    assert data["mode"] == "sweep"
    assert data["only_left_accessible"] == [{"kind": "activities", "component": f"{TARGET}/.Differ"}]
    assert data["only_right_accessible"] == []
    assert data["outcome_diffs"] == [
        {
            "kind": "activities",
            "component": f"{TARGET}/.Differ",
            "left_outcome": "allowed",
            "right_outcome": "denied",
        }
    ]
    assert data["summary"]["outcome_diffs"] == 1
    assert data["summary"]["identical"] is False
    assert data["summary"]["sweep"]["left_total_probed"] == 1
    assert data["summary"]["sweep"]["right_total_probed"] == 1


def test_diff_sweep_detects_asymmetric_outcomes() -> None:
    left = _SweepSession(_surface(exported={"activities": [], "services": [{"name": f"{TARGET}/.Svc"}], "receivers": [], "providers": []}))
    right = _SweepSession(_surface(exported={"activities": [], "services": [{"name": f"{TARGET}/.Svc"}], "receivers": [], "providers": []}))

    # Make the right side resolve nothing so the diff has a real asymmetry.
    right.outcomes = {("service", f"{TARGET}/.Svc"): "not_found"}
    result = run_diff(left, right, TARGET, mode="sweep", kinds=["services"])
    assert result["data"]["only_left_accessible"] == [{"kind": "services", "component": f"{TARGET}/.Svc"}]
    diff = result["data"]["outcome_diffs"][0]
    assert diff["left_outcome"] == "allowed"
    assert diff["right_outcome"] == "not_found"


def test_diff_op_compares_outcome_and_data_fields() -> None:
    class _OpSession(_SweepSession):
        def __init__(self, response: dict[str, Any]) -> None:
            super().__init__(_surface())
            self.response = response
            self.operations: list[tuple[str, dict[str, Any]]] = []

        def _call(self, op: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
            self.operations.append((op, dict(params or {})))
            return self.response

    left = _OpSession({"ok": True, "outcome": "allowed", "data": {"count": 3, "id": "left", "matches": []}, "error": None})
    right = _OpSession({"ok": True, "outcome": "denied", "data": {"count": 0, "id": "right", "matches": []}, "error": None})

    result = run_diff(left, right, TARGET, mode="op", op="vis.resolve", params={"kind": "activity"})
    data = result["data"]
    assert left.operations == [("vis.resolve", {"kind": "activity"})]
    assert right.operations == [("vis.resolve", {"kind": "activity"})]
    assert data["mode"] == "op"
    assert data["only_left_accessible"] == []
    assert data["only_right_accessible"] == []
    fields = {diff["field"]: diff for diff in data["outcome_diffs"]}
    assert "outcome" in fields
    assert fields["outcome"]["left_outcome"] == "allowed"
    assert fields["outcome"]["right_outcome"] == "denied"
    assert "data.count" in fields
    assert fields["data.count"]["left"] == 3
    assert fields["data.count"]["right"] == 0
    # Volatile identity fields are ignored on purpose.
    assert "data.id" not in fields
    assert data["summary"]["identical"] is False


def test_diff_op_identical_results_are_reported_identical() -> None:
    class _OpSession(_SweepSession):
        def _call(self, op: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
            return {"ok": True, "outcome": "allowed", "data": {"count": 1}, "error": None}

    result = run_diff(_OpSession(_surface()), _OpSession(_surface()), TARGET, mode="op", op="ping")
    assert result["data"]["outcome_diffs"] == []
    assert result["data"]["summary"]["identical"] is True


def test_diff_rejects_unknown_mode_and_missing_op() -> None:
    session = _SweepSession(_surface())
    with pytest.raises(ValueError):
        run_diff(session, session, TARGET, mode="telepathy")
    with pytest.raises(ValueError):
        run_diff(session, session, TARGET, mode="op", op="  ")


# ---------------------------------------------------------------------------
# Evidence report
# ---------------------------------------------------------------------------


def _payload() -> dict[str, Any]:
    return {
        "target": TARGET,
        "generated_at": "2025-01-01T00:00:00Z",
        "probe": {"serial": "EMU-B2", "pkg": PROBE, "alias": "default", "user_id": 10},
        "env": {
            "ok": True,
            "outcome": "allowed",
            "data": {
                "package_name": PROBE,
                "uid": 10123,
                "pid": 4242,
                "selinux": "u:r:untrusted_app:s0:c123",
                "user_id": 10,
                "requested_permissions": ["android.permission.INTERNET"],
                "granted_permissions": ["android.permission.INTERNET"],
            },
            "error": None,
        },
        "surface": {
            "ok": True,
            "outcome": "allowed",
            "data": _surface(),
            "error": None,
        },
        "sweep": {
            "ok": True,
            "outcome": "allowed",
            "data": {
                "target_pkg": TARGET,
                "sandbox_visible": True,
                "total_probed": 2,
                "limit": 30,
                "kinds": ["activities", "providers"],
                "active": False,
                "launch_activities": False,
                "include_protected": False,
                "summary": {
                    "accessible": {
                        "count": 1,
                        "components": [f"{TARGET}/.Main"],
                        "uris": [],
                    },
                    "denied": {
                        "count": 1,
                        "components": [f"{TARGET}/.Prov"],
                        "uris": ["content://com.target.provider"],
                    },
                    "exceptions": {"count": 0, "components": [], "uris": []},
                    "not_found": {"count": 0, "components": [], "uris": []},
                    "errors": {"count": 0, "components": [], "uris": []},
                    "total_probed": 2,
                },
                "results": [
                    {"kind": "activities", "component": f"{TARGET}/.Main", "outcome": "allowed", "uri": None},
                    {"kind": "providers", "component": f"{TARGET}/.Prov", "outcome": "denied", "uri": "content://com.target.provider"},
                ],
            },
            "error": None,
        },
        "diff": {
            "ok": True,
            "outcome": "allowed",
            "data": {
                "mode": "surface",
                "target_pkg": TARGET,
                "left": {"serial": "EMU-B2", "alias": "default", "pkg": PROBE, "user_id": 0},
                "right": {"serial": "EMU-B2", "alias": "work", "pkg": PROBE, "user_id": 10},
                "only_left_accessible": [{"kind": "activities", "component": f"{TARGET}/.Main"}],
                "only_right_accessible": [],
                "outcome_diffs": [],
                "visibility_diffs": [],
                "sandbox_visibility": {"left": True, "right": True, "changed": False},
                "summary": {"identical": False, "only_left_accessible": 1},
            },
            "error": None,
        },
        "sink": {
            "ok": True,
            "outcome": "allowed",
            "data": {
                "events": [{"seq": 1, "component": f"{TARGET}/.Rcv", "action": "com.target.PING"}],
                "pending_intents": [{"pi_id": "pi_001", "target": "broadcast"}],
            },
            "error": None,
        },
    }


def test_export_evidence_report_writes_json_and_markdown(tmp_path: Path) -> None:
    out_dir = tmp_path / "evidence"
    result = export_evidence_report(_payload(), out_dir)

    assert result["ok"] is True
    assert result["outcome"] == "allowed"
    data = result["data"]
    assert data["out_dir"] == str(out_dir)
    report_path = Path(data["report_path"])
    evidence_path = Path(data["evidence_path"])
    assert report_path == out_dir / "report.md"
    assert evidence_path == out_dir / "evidence.json"
    assert report_path.is_file() and evidence_path.is_file()
    assert data["bytes_written"] > 0

    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence["target"] == TARGET
    assert evidence["sweep"]["data"]["total_probed"] == 2

    report = report_path.read_text(encoding="utf-8")
    for heading in (
        "# CatDroid Defensive Security Audit Report",
        "## Overview",
        "## Sandbox Identity",
        "## Attack Surface",
        "## Sweep Findings",
        "## Diff Summary",
        "## Sink / PendingIntent Captures",
        "## Reproducible CLI Commands",
    ):
        assert heading in report
    assert TARGET in report
    assert "content://com.target.provider" in report
    assert "catdroid sweep" in report
    assert "## Remediation" not in report
    lowered = report.lower()
    assert "exploit apk" not in lowered.replace("no exploit code", "").replace("or standalone payload apk", "")


def test_export_evidence_report_survives_partial_payload(tmp_path: Path) -> None:
    result = export_evidence_report({"target": TARGET, "env": {"ok": False, "outcome": "error", "data": None}}, tmp_path)
    report = Path(result["data"]["report_path"]).read_text(encoding="utf-8")
    assert "## Overview" in report
    assert "## Sandbox Identity" in report
    assert "## Sweep Findings" not in report
    assert "## Reproducible CLI Commands" in report
    assert json.loads(Path(result["data"]["evidence_path"]).read_text(encoding="utf-8"))["target"] == TARGET


def test_export_evidence_report_creates_nested_directories(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b" / "c"
    result = export_evidence_report({}, nested, title="Custom Audit")
    assert nested.is_dir()
    assert "Custom Audit" in Path(result["data"]["report_path"]).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------


class _CliSession:
    serial = "EMU-CLI"
    alias = "default"
    pkg = PROBE
    user_id = None
    instances: list["_CliSession"] = []

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.calls: list[tuple[str, Any]] = []
        type(self).instances.append(self)

    # Campaign SDK surface
    def sweep(self, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("sweep", {"target_pkg": target_pkg, **kwargs}))
        return {
            "ok": True,
            "outcome": "allowed",
            "serial": self.serial,
            "probe_package": self.pkg,
            "data": {
                "target_pkg": target_pkg,
                "sandbox_visible": True,
                "total_probed": 1,
                "limit": kwargs.get("limit", 30),
                "kinds": kwargs.get("kinds") or ["activities", "services", "receivers", "providers"],
                "active": kwargs.get("active", False),
                "summary": {"accessible": {"count": 1, "components": [f"{target_pkg}/.Main"], "uris": []}},
                "results": [{"kind": "activities", "component": f"{target_pkg}/.Main", "outcome": "allowed"}],
            },
            "error": None,
        }

    def diff_with(self, other: Any, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("diff_with", {"target_pkg": target_pkg, "other": other, **kwargs}))
        return {
            "ok": True,
            "outcome": "allowed",
            "data": {
                "mode": kwargs.get("mode", "surface"),
                "target_pkg": target_pkg,
                "left": {"serial": self.serial, "alias": self.alias, "pkg": self.pkg, "user_id": None},
                "right": {"serial": getattr(other, "serial", None), "alias": getattr(other, "alias", None), "pkg": getattr(other, "pkg", None), "user_id": None},
                "only_left_accessible": [],
                "only_right_accessible": [],
                "outcome_diffs": [],
                "visibility_diffs": [],
                "summary": {"identical": True},
            },
            "error": None,
        }

    def export_report(self, payload: dict[str, Any], out_dir: Any, *, title: str | None = None) -> dict[str, Any]:
        self.calls.append(("export_report", {"out_dir": str(out_dir), "title": title, "payload": payload}))
        return export_evidence_report(payload, out_dir, title=title)

    # Collection surface for `catdroid report`
    def env(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("env", kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"package_name": self.pkg, "uid": 10123}, "error": None}

    def surface(self, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("surface", {"target_pkg": target_pkg, **kwargs}))
        return {"ok": True, "outcome": "allowed", "data": {"package_name": target_pkg, "exists_on_device": True}, "error": None}

    def sink_events(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("sink_events", kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"events": [], "pending_intents": []}, "error": None}


@pytest.fixture()
def cli_double(monkeypatch: pytest.MonkeyPatch) -> type[_CliSession]:
    import catdroid.cli.main as cli_main

    _CliSession.instances = []
    monkeypatch.setattr(cli_main, "CatDroidSession", _CliSession)
    return _CliSession


@pytest.mark.parametrize("command", ["sweep", "diff", "report"])
def test_campaign_cli_help_smoke(command: str) -> None:
    import catdroid.cli.main as cli_main

    result = CliRunner().invoke(cli_main.app, [command, "--help"])
    assert result.exit_code == 0, result.output
    assert "Usage" in result.output


def test_cli_sweep_json_with_evidence_dir(cli_double: type[_CliSession], tmp_path: Path) -> None:
    import catdroid.cli.main as cli_main

    out_dir = tmp_path / "sweep-report"
    result = CliRunner().invoke(
        cli_main.app,
        [
            "sweep",
            TARGET,
            "--kinds",
            "activity,provider",
            "--limit",
            "5",
            "--active",
            "--out-dir",
            str(out_dir),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["outcome"] == "allowed"
    assert payload["data"]["target_pkg"] == TARGET
    assert payload["report"]["out_dir"] == str(out_dir)
    assert (out_dir / "report.md").is_file()
    assert (out_dir / "evidence.json").is_file()

    session = cli_double.instances[-1]
    sweep_call = next(c for c in session.calls if c[0] == "sweep")
    assert sweep_call[1]["kinds"] == ["activity,provider"]
    assert sweep_call[1]["limit"] == 5
    assert sweep_call[1]["active"] is True


def test_cli_diff_json_uses_two_sessions(cli_double: type[_CliSession]) -> None:
    import catdroid.cli.main as cli_main

    result = CliRunner().invoke(
        cli_main.app,
        [
            "diff",
            TARGET,
            "--left-alias",
            "personal",
            "--right-alias",
            "work",
            "--left-user",
            "0",
            "--right-user",
            "10",
            "--mode",
            "op",
            "--op",
            "vis.resolve",
            "--params-json",
            '{"kind": "activity"}',
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["data"]["mode"] == "op"
    assert len(cli_double.instances) == 2
    left_session, right_session = cli_double.instances
    assert right_session is not left_session
    diff_call = next(c for c in left_session.calls if c[0] == "diff_with")
    assert diff_call[1]["op"] == "vis.resolve"
    assert diff_call[1]["params"] == {"kind": "activity"}


def test_cli_report_writes_evidence_and_report(cli_double: type[_CliSession], tmp_path: Path) -> None:
    import catdroid.cli.main as cli_main

    out_dir = tmp_path / "audit"
    result = CliRunner().invoke(
        cli_main.app,
        ["report", "--target", TARGET, "--out", str(out_dir), "--include-sweep", "--json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["outcome"] == "allowed"
    assert Path(payload["data"]["report_path"]).is_file()

    session = cli_double.instances[-1]
    ops = [c[0] for c in session.calls]
    assert ops[0] == "env"
    assert "surface" in ops
    assert "sweep" in ops
    assert "sink_events" in ops
    assert ops[-1] == "export_report"

    report = (out_dir / "report.md").read_text(encoding="utf-8")
    assert TARGET in report
    assert "## Sweep Findings" in report
    evidence = json.loads((out_dir / "evidence.json").read_text(encoding="utf-8"))
    assert evidence["target"] == TARGET
    assert evidence["probe"]["serial"] == "EMU-CLI"


def test_cli_report_without_sweep_skips_sweep(cli_double: type[_CliSession], tmp_path: Path) -> None:
    import catdroid.cli.main as cli_main

    result = CliRunner().invoke(
        cli_main.app,
        ["report", "--target", TARGET, "--out", str(tmp_path / "audit2"), "--json"],
    )
    assert result.exit_code == 0, result.output
    session = cli_double.instances[-1]
    assert "sweep" not in [c[0] for c in session.calls]
