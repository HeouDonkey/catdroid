"""Wave 2 / Task B1: PendingIntent capture, manifest morphing, deep-link probing, provider audit."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from catdroid.mcp import server as mcp_server_module
from catdroid.spawn import ManifestSpec, build_probe_apk, parse_manifest_axml
from catdroid.spawn.axml import compile_manifest
from catdroid.sdk._ipc import _IpcMixin, join_content_uri, normalize_content_uri
from catdroid.sdk._recon import (
    VIEW_ACTION,
    _ReconMixin,
    parse_dumpsys_authority,
    parse_dumpsys_path,
    sample_from_pattern,
    synthesize_deeplink_uris,
)

DUMP_AUTHORITIES = "com.target.app"
FILL_URI = "content://com.x.auth/item/1"


# ---------------------------------------------------------------------------
# Manifest morphing extensions
# ---------------------------------------------------------------------------


def _component(parsed: dict[str, Any], bucket: str, needle: str) -> dict[str, Any]:
    return next(c for c in parsed[bucket] if needle in str(c["name"]))


def test_manifest_morph_fields_roundtrip() -> None:
    spec = ManifestSpec(
        probe_activity_task_affinity="com.example.shared.task",
        probe_activity_launch_mode="singleTask",
        sink_read_permission="CAMERA",
        sink_write_permission="com.example.perm.WRITE_SINK",
    )
    parsed = parse_manifest_axml(compile_manifest(spec))

    activity = _component(parsed, "activities", "ProbeActivity")
    assert activity["task_affinity"] == "com.example.shared.task"
    assert activity["launch_mode"] == "singleTask"

    provider = _component(parsed, "providers", "ProbeProvider")
    assert provider["read_permission"] == "android.permission.CAMERA"
    assert provider["write_permission"] == "com.example.perm.WRITE_SINK"

    # The trampoline keeps its own empty taskAffinity regardless of the ProbeActivity setting.
    trampoline = _component(parsed, "activities", "TrampolineActivity")
    assert trampoline["task_affinity"] == ""
    assert trampoline["launch_mode"] is None


def test_manifest_morph_defaults_emit_nothing() -> None:
    parsed = parse_manifest_axml(compile_manifest(ManifestSpec()))
    activity = _component(parsed, "activities", "ProbeActivity")
    assert activity["task_affinity"] is None
    assert activity["launch_mode"] is None
    provider = _component(parsed, "providers", "ProbeProvider")
    assert provider["read_permission"] is None
    assert provider["write_permission"] is None


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("standard", "standard"),
        ("SINGLE_TOP", "singleTop"),
        ("single-task", "singleTask"),
        ("SingleInstance", "singleInstance"),
    ],
)
def test_launch_mode_validator_normalizes_case(raw: str, expected: str) -> None:
    assert ManifestSpec(probe_activity_launch_mode=raw).probe_activity_launch_mode == expected


def test_launch_mode_validator_rejects_unknown_and_empty_perms() -> None:
    with pytest.raises(ValidationError):
        ManifestSpec(probe_activity_launch_mode="singleInstancePerTask")
    with pytest.raises(ValidationError):
        ManifestSpec(sink_read_permission="   ")


def test_morphed_probe_apk_via_aapt2_and_size_budget() -> None:
    aapt2 = shutil.which("aapt2")
    if not aapt2:
        pytest.skip("aapt2 not available on PATH")
    spec = ManifestSpec(
        probe_activity_task_affinity="",
        probe_activity_launch_mode="singleTop",
        sink_read_permission="android.permission.CAMERA",
        sink_write_permission="com.example.perm.WRITE_SINK",
    )
    apk_bytes, meta = build_probe_apk(spec, fresh_key=True)
    assert meta["size_bytes"] < 210_000
    with tempfile.TemporaryDirectory() as tmp:
        apk_path = Path(tmp) / "morphed.apk"
        apk_path.write_bytes(apk_bytes)
        tree = subprocess.check_output(
            [aapt2, "dump", "xmltree", "--file", "AndroidManifest.xml", str(apk_path)],
            text=True,
        )
    assert "taskAffinity" in tree
    assert "launchMode(0x0101001d)=1" in tree  # singleTop
    assert "readPermission" in tree and "android.permission.CAMERA" in tree
    assert "writePermission" in tree and "com.example.perm.WRITE_SINK" in tree


def test_spawn_cli_and_mcp_expose_morph_options(monkeypatch: pytest.MonkeyPatch) -> None:
    import catdroid.cli.main as cli_main

    recorded: dict[str, Any] = {}

    class _SpawnSession:
        def __init__(self, **kwargs: Any) -> None:
            pass

        def spawn(self, spec: Any, **kwargs: Any) -> dict[str, Any]:
            recorded["spec"] = spec
            return {"ok": True, "outcome": "allowed", "data": {"pkg": spec.package_name}}

    monkeypatch.setattr(cli_main, "CatDroidSession", _SpawnSession)
    runner = CliRunner()
    result = runner.invoke(
        cli_main.app,
        [
            "spawn",
            "--json",
            "--probe-task-affinity",
            "com.example.task",
            "--probe-launch-mode",
            "singleInstance",
            "--sink-read-perm",
            "CAMERA",
            "--sink-write-perm",
            "com.example.W",
        ],
    )
    assert result.exit_code == 0, result.output
    spec = recorded["spec"]
    assert spec.probe_activity_task_affinity == "com.example.task"
    assert spec.probe_activity_launch_mode == "singleInstance"
    assert spec.sink_read_permission == "android.permission.CAMERA"
    assert spec.sink_write_permission == "com.example.W"

    recorded.clear()
    monkeypatch.setattr(mcp_server_module, "CatDroidSession", _SpawnSession)
    payload = mcp_server_module.catdroid_spawn(
        "spawn",
        probe_task_affinity="com.example.mcp",
        probe_launch_mode="singleTask",
        sink_read_permission="CAMERA",
        sink_write_permission="com.example.M",
    )
    assert payload["ok"] is True
    assert recorded["spec"].probe_activity_task_affinity == "com.example.mcp"
    assert recorded["spec"].probe_activity_launch_mode == "singleTask"
    assert recorded["spec"].sink_read_permission == "android.permission.CAMERA"
    assert recorded["spec"].sink_write_permission == "com.example.M"


# ---------------------------------------------------------------------------
# Sink PendingIntents: SDK, CLI, MCP
# ---------------------------------------------------------------------------


class _RecordingSession(_IpcMixin):
    """Exercises the real SDK mixins with a recording transport instead of a device."""

    serial = "EMU-TEST"

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

    def _call(
        self,
        op: str,
        params: dict[str, Any] | None = None,
        *,
        observe: bool = False,
        observe_pkg: str | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        self.calls.append((op, dict(params or {}), {"observe": observe, "observe_pkg": observe_pkg}))
        return {"ok": True, "outcome": "allowed", "data": {"op": op}}


def test_sdk_sink_pending_intents_and_fire() -> None:
    session = _RecordingSession()
    res = session.sink_pending_intents()
    assert res["ok"] is True
    assert session.calls[-1] == ("sink.pending_intents", {}, {"observe": False, "observe_pkg": None})

    res = session.sink_fire_pending_intent("pi_001", observe=True, observe_pkg="com.target")
    assert res["ok"] is True
    op, params, kw = session.calls[-1]
    assert op == "sink.fire_pending_intent"
    assert params == {"pi_id": "pi_001", "code": 0}
    assert kw == {"observe": True, "observe_pkg": "com.target"}

    fill = {"action": "com.x.FILL", "extras": {"k": {"t": "s", "v": "v"}}}
    session.sink_fire_pending_intent("pi_002", code=7, fill_in_intent=fill)
    op, params, _ = session.calls[-1]
    assert op == "sink.fire_pending_intent"
    assert params == {"pi_id": "pi_002", "code": 7, "fill_in_intent": fill}

    with pytest.raises(ValueError):
        session.sink_fire_pending_intent("")


def test_cli_sink_pending_intents_and_fire_pi(monkeypatch: pytest.MonkeyPatch) -> None:
    import catdroid.cli.main as cli_main

    fake = _RecordingSession()
    monkeypatch.setattr(cli_main, "_session_from", lambda opts: fake)
    runner = CliRunner()

    result = runner.invoke(cli_main.app, ["sink", "pending-intents", "--json"])
    assert result.exit_code == 0, result.output
    assert fake.calls[-1][0] == "sink.pending_intents"

    result = runner.invoke(
        cli_main.app,
        [
            "sink",
            "fire-pi",
            "pi_001",
            "--code",
            "7",
            "--action",
            "com.x.FILL",
            "--data-uri",
            FILL_URI,
            "--component",
            "com.x/.FillTarget",
            "--extra",
            "k=s:hello",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    op, params, _ = fake.calls[-1]
    assert op == "sink.fire_pending_intent"
    assert params["pi_id"] == "pi_001"
    assert params["code"] == 7
    fill = params["fill_in_intent"]
    assert fill["action"] == "com.x.FILL"
    assert fill["data_uri"] == "content://com.x.auth/item/1"
    assert fill["component"] == "com.x/.FillTarget"
    assert fill["extras"] == {"k": {"t": "s", "v": "hello"}}

    # No fill-in flags -> the fill_in_intent key is omitted entirely.
    result = runner.invoke(cli_main.app, ["sink", "fire-pi", "pi_003", "--json"])
    assert result.exit_code == 0, result.output
    assert fake.calls[-1][1] == {"pi_id": "pi_003", "code": 0}


def test_mcp_sink_pending_intents_and_fire(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _RecordingSession()
    monkeypatch.setattr(mcp_server_module, "_session", lambda *a, **k: fake)

    payload = mcp_server_module.catdroid_sink_bait("sink_pending_intents")
    assert payload["ok"] is True
    assert fake.calls[-1][0] == "sink.pending_intents"

    payload = mcp_server_module.catdroid_sink_bait(
        "sink_fire_pending_intent",
        pi_id="pi_002",
        request_code=3,
        fill_in_intent={"action": "com.x.FILL"},
    )
    assert payload["ok"] is True
    op, params, _ = fake.calls[-1]
    assert op == "sink.fire_pending_intent"
    assert params == {"pi_id": "pi_002", "code": 3, "fill_in_intent": {"action": "com.x.FILL"}}

    # Defaults keep the tool call-compatible for callers that never pass the new params.
    assert mcp_server_module.catdroid_sink_bait("sink_events")["ok"] is True

    # The MCP guard turns invalid input into canonical error JSON instead of raising.
    bad = mcp_server_module.catdroid_sink_bait("sink_fire_pending_intent", pi_id="   ")
    assert bad["ok"] is False and "pi_id" in str(bad["error"]["message"])
    unknown = mcp_server_module.catdroid_sink_bait("not_an_operation")
    assert unknown["ok"] is False and "operation" in str(unknown["error"]["message"])
    assert [c[0] for c in fake.calls] == ["sink.pending_intents", "sink.fire_pending_intent", "sink.events"]


def test_mcp_sink_bait_schema_advertises_new_params() -> None:
    import asyncio

    tools = asyncio.run(mcp_server_module.mcp_server.list_tools())
    tool = next(t for t in tools if t.name == "catdroid_sink_bait")
    schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None) or {}
    assert {"pi_id", "request_code", "fill_in_intent"} <= set(schema.get("properties", {}))
    assert "sink_pending_intents" in (tool.description or "")
    assert "sink_fire_pending_intent" in (tool.description or "")


# ---------------------------------------------------------------------------
# DeepLink surface probing
# ---------------------------------------------------------------------------


def _surface_data() -> dict[str, Any]:
    return {
        "exists_on_device": True,
        "deeplinks": [
            {
                "component": "com.target.app/.Exact",
                "scheme": "https",
                "host": "example.com",
                "port": "",
                "path": "/exact",
                "path_prefix": "",
                "path_pattern": "",
                "path_suffix": "",
                "path_advanced_pattern": "",
                "ssp": "",
                "ssp_prefix": "",
                "ssp_pattern": "",
                "mime_type": "",
                "auto_verify": False,
            },
            {
                "component": "com.target.app/.Prefix",
                "scheme": "myapp",
                "host": "open",
                "port": "8080",
                "path": "",
                "path_prefix": "/items/",
                "path_pattern": "",
                "path_suffix": "",
                "path_advanced_pattern": "",
                "ssp": "",
                "ssp_prefix": "",
                "ssp_pattern": "",
                "mime_type": "",
                "auto_verify": False,
            },
            {
                "component": "com.target.app/.Pattern",
                "scheme": "myapp",
                "host": "open",
                "port": "",
                "path": "",
                "path_prefix": "",
                "path_pattern": "/item/.*/detail/.+",
                "path_suffix": "",
                "path_advanced_pattern": "",
                "ssp": "",
                "ssp_prefix": "",
                "ssp_pattern": "",
                "mime_type": "",
                "auto_verify": False,
            },
            {
                "component": "com.target.app/.Suffix",
                "scheme": "myapp",
                "host": "open",
                "port": "",
                "path": "",
                "path_prefix": "",
                "path_pattern": "",
                "path_suffix": ".jpg",
                "path_advanced_pattern": "",
                "ssp": "",
                "ssp_prefix": "",
                "ssp_pattern": "",
                "mime_type": "",
                "auto_verify": False,
            },
            {
                "component": "com.target.app/.Mail",
                "scheme": "mailto",
                "host": "",
                "port": "",
                "path": "",
                "path_prefix": "",
                "path_pattern": "",
                "path_suffix": "",
                "path_advanced_pattern": "",
                "ssp_prefix": "support@example.com",
                "ssp": "",
                "ssp_pattern": "",
                "mime_type": "",
                "auto_verify": False,
            },
            {
                "component": "com.target.app/.NoHost",
                "scheme": "market",
                "host": "",
                "port": "",
                "path": "",
                "path_prefix": "",
                "path_pattern": "",
                "path_suffix": "",
                "path_advanced_pattern": "",
                "ssp": "",
                "ssp_prefix": "",
                "ssp_pattern": "",
                "mime_type": "",
                "auto_verify": False,
            },
        ],
        "resolver_components": {
            "activities": [
                {
                    "component": f"{DUMP_AUTHORITIES}/.DumpLink",
                    "intent_filters": [
                        {
                            "actions": ["android.intent.action.VIEW"],
                            "categories": ["android.intent.category.BROWSABLE"],
                            "schemes": ["catdroid"],
                            "authorities": ['open": -1'],
                            "paths": ['"PatternMatcher{PREFIX: /secret}"'],
                            "mime_types": [],
                        }
                    ],
                },
                {
                    "component": f"{DUMP_AUTHORITIES}/.NotALink",
                    "intent_filters": [
                        {
                            "actions": ["com.target.app.ACTION_PING"],
                            "categories": [],
                            "schemes": ["catdroid"],
                            "authorities": ['ping": -1'],
                            "paths": [],
                            "mime_types": [],
                        }
                    ],
                },
            ]
        },
    }


def test_synthesize_deeplink_uris_from_manifest_and_dumpsys() -> None:
    uris = synthesize_deeplink_uris(_surface_data(), limit=25)
    values = [u["uri"] for u in uris]
    assert values == [
        "https://example.com/exact",
        "myapp://open:8080/items/test",
        "myapp://open/item/catdroid/detail/catdroid",
        "myapp://open/catdroid.jpg",
        "mailto:support@example.comtest",
        "catdroid://open/secret/test",
        "market://catdroid",
    ]
    # Non-VIEW resolver filters never produce candidates; scheme-only rows synthesize after
    # host/ssp candidates so explicit deep links are not crowded out under limit.
    assert not any("ping" in v for v in values)
    assert uris[-2]["component"].endswith("/.DumpLink")
    assert uris[-1]["component"].endswith("/.NoHost")

    limited = synthesize_deeplink_uris(_surface_data(), limit=2)
    assert [u["uri"] for u in limited] == values[:2]


def test_synthesize_deeplink_uris_dedupes_and_handles_empty_surface() -> None:
    assert synthesize_deeplink_uris({}) == []
    assert synthesize_deeplink_uris(None) == []
    dup = {"deeplinks": [_surface_data()["deeplinks"][0]] * 3}
    assert len(synthesize_deeplink_uris(dup)) == 1


def test_dumpsys_helpers_and_pattern_samples() -> None:
    assert parse_dumpsys_authority('open": -1') == ("open", "")
    assert parse_dumpsys_authority('"host": 8080') == ("host", "8080")
    assert parse_dumpsys_authority("plain") == ("plain", "")
    assert parse_dumpsys_path('"PatternMatcher{PREFIX: /secret}"') == ("path_prefix", "/secret")
    assert parse_dumpsys_path('"PatternMatcher{PATTERN /x/.*}"') == ("path_pattern", "/x/.*")
    assert parse_dumpsys_path("/plain") == ("path", "/plain")
    assert sample_from_pattern(".*") == "catdroid"
    assert sample_from_pattern("/item/([0-9]+)/.*") == "/item/catdroid"
    assert sample_from_pattern("/x/catdroid/catdroid/y") == "/x/catdroid/y"


class _DeepLinkSession(_ReconMixin):
    serial = "EMU-TEST"

    def __init__(self, surface_data: dict[str, Any]) -> None:
        self.surface_data = surface_data
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def surface(self, target_pkg: str, *, with_agent: bool = True, with_manifest: bool = True) -> dict[str, Any]:
        self.calls.append(("surface", {"target_pkg": target_pkg, "with_agent": with_agent, "with_manifest": with_manifest}))
        return {"ok": True, "outcome": "allowed", "serial": self.serial, "data": self.surface_data, "error": None}

    def vis_resolve(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("vis_resolve", kwargs))
        data_uri = kwargs.get("data_uri", "")
        if data_uri.endswith("/exact"):
            return {"ok": True, "outcome": "allowed", "data": {"count": 1, "matches": [{"name": "com.target.app.Exact", "exported": True, "launch_mode": 0}]}}
        return {"ok": True, "outcome": "allowed", "data": {"count": 0, "matches": []}}

    def activity_start(self, intent_spec: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("activity_start", {"intent": intent_spec, **kwargs}))
        if intent_spec["data_uri"].endswith("/exact"):
            return {"ok": True, "outcome": "allowed", "data": {"launch_id": "x"}, "error": None}
        return {"ok": True, "outcome": "not_found", "data": {}, "error": {"code": "ERR_TRAMPOLINE_START_FAILED", "message": "unable to find"}}


def test_deeplink_probe_resolves_without_launch() -> None:
    session = _DeepLinkSession(_surface_data())
    res = session.deeplink_probe(DUMP_AUTHORITIES, limit=25)

    assert res["ok"] is True
    assert res["outcome"] == "allowed"
    assert res["target_pkg"] == DUMP_AUTHORITIES
    assert res["count"] == 7
    data = res["data"]
    assert data["target_pkg"] == DUMP_AUTHORITIES
    assert data["launch"] is False
    assert data["uris_probed"] == [u["uri"] for u in synthesize_deeplink_uris(_surface_data())]

    assert session.calls[0][0] == "surface"
    resolves = [c for c in session.calls if c[0] == "vis_resolve"]
    assert len(resolves) == 7
    for _, kwargs in resolves:
        assert kwargs["kind"] == "activity"
        assert kwargs["action"] == VIEW_ACTION
        assert kwargs["target_pkg"] == DUMP_AUTHORITIES
        assert kwargs["data_uri"] in data["uris_probed"]
    assert not any(c[0] == "activity_start" for c in session.calls)

    first = data["results"][0]
    assert first["uri"] == "https://example.com/exact"
    assert first["resolved"] is True
    assert first["resolves_to"][0]["component"] == "com.target.app.Exact"
    assert "launch_outcome" not in first
    assert data["results"][1]["resolved"] is False


def test_deeplink_probe_with_launch_records_outcomes() -> None:
    session = _DeepLinkSession(_surface_data())
    res = session.deeplink_probe(DUMP_AUTHORITIES, launch=True, limit=25, observe=True)
    assert res["data"]["launch"] is True
    launches = [c for c in session.calls if c[0] == "activity_start"]
    assert len(launches) == 7
    for _, kwargs in launches:
        assert kwargs["intent"]["action"] == VIEW_ACTION
        assert kwargs["intent"]["package"] == DUMP_AUTHORITIES
        assert kwargs["mode"] == "trampoline"
        assert kwargs["observe"] is True
        assert kwargs["observe_pkg"] == DUMP_AUTHORITIES
    first = res["data"]["results"][0]
    assert first["launch_outcome"] == "allowed"
    second = res["data"]["results"][1]
    assert second["launch_outcome"] == "not_found"
    assert second["launch_error"]["code"] == "ERR_TRAMPOLINE_START_FAILED"


def test_deeplink_probe_survives_resolve_failure() -> None:
    session = _DeepLinkSession(_surface_data())

    def boom(**kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("socket closed")

    session.vis_resolve = boom  # type: ignore[method-assign]
    res = session.deeplink_probe(DUMP_AUTHORITIES, limit=1)
    assert res["ok"] is True
    assert res["count"] == 1
    assert res["data"]["results"][0]["resolve_outcome"] == "error"
    assert res["data"]["results"][0]["resolve_error"]["code"] == "ERR_DEEPLINK_RESOLVE"


def test_cli_vis_deeplinks(monkeypatch: pytest.MonkeyPatch) -> None:
    import catdroid.cli.main as cli_main

    recorded: dict[str, Any] = {}

    class _Fake:
        def deeplink_probe(self, target_pkg: str, **kwargs: Any) -> dict[str, Any]:
            recorded["target_pkg"] = target_pkg
            recorded.update(kwargs)
            return {"ok": True, "outcome": "allowed", "serial": "EMU", "target_pkg": target_pkg, "count": 0, "data": {"target_pkg": target_pkg, "uris_probed": [], "launch": kwargs.get("launch", False), "results": []}, "error": None}

    monkeypatch.setattr(cli_main, "_session_from", lambda opts: _Fake())
    runner = CliRunner()
    result = runner.invoke(cli_main.app, ["vis", "deeplinks", DUMP_AUTHORITIES, "--launch", "--limit", "3", "--observe", "--json"])
    assert result.exit_code == 0, result.output
    assert recorded["target_pkg"] == DUMP_AUTHORITIES
    assert recorded["launch"] is True
    assert recorded["limit"] == 3
    assert recorded["observe"] is True


# ---------------------------------------------------------------------------
# Provider boundary audit
# ---------------------------------------------------------------------------


def test_normalize_and_join_content_uri() -> None:
    assert normalize_content_uri("com.x.auth") == "content://com.x.auth"
    assert normalize_content_uri("content://com.x.auth") == "content://com.x.auth"
    assert normalize_content_uri("content://com.x.auth/items/1?x=1#f") == "content://com.x.auth"
    assert join_content_uri("content://com.x.auth", "") == "content://com.x.auth"
    assert join_content_uri("content://com.x.auth", "test") == "content://com.x.auth/test"
    assert join_content_uri("content://com.x.auth/", "/../") == "content://com.x.auth/../"
    with pytest.raises(ValueError):
        normalize_content_uri("file:///etc/passwd")
    with pytest.raises(ValueError):
        normalize_content_uri("content://")


class _AuditSession(_IpcMixin):
    serial = "EMU-TEST"

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def provider_query(self, uri: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("query", (uri,), kwargs))
        if uri.endswith("/open"):
            return {"ok": True, "outcome": "allowed", "data": {"rows": []}, "error": None}
        return {
            "ok": True,
            "outcome": "denied",
            "data": {},
            "error": {"type": "SecurityException", "message": "Permission Denial: requires android.permission.READ_X", "missing_permission": "android.permission.READ_X"},
        }

    def provider_read(self, uri: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("read", (uri,), kwargs))
        return {"ok": True, "outcome": "not_found", "data": {}, "error": {"type": "FileNotFoundException", "message": "no"}}

    def provider_call(self, uri: str, method: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("call", (uri, method), kwargs))
        return {"ok": True, "outcome": "allowed", "data": {"bundle": {}}, "error": None}

    def provider_write(self, uri: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("write", (uri,), kwargs))
        return {"ok": True, "outcome": "denied", "data": {}, "error": {"type": "SecurityException", "message": "Permission Denial: writing requires android.permission.WRITE_X"}}


def test_provider_audit_read_only_vectors() -> None:
    session = _AuditSession()
    res = session.provider_audit("content://com.x.auth/some/path?ignored=1")

    assert res["ok"] is True and res["outcome"] == "allowed" and res["serial"] == "EMU-TEST"
    data = res["data"]
    assert data["base_uri"] == "content://com.x.auth"
    assert data["check_write"] is False
    assert data["total_checks"] == 4
    assert [v["kind"] for v in data["vectors"]] == ["read"] * 4
    assert [v["uri"] for v in data["vectors"]] == [
        "content://com.x.auth",
        "content://com.x.auth/test",
        "content://com.x.auth/../",
        "content://com.x.auth/..%2F",
    ]
    base = data["vectors"][0]
    assert base["query_outcome"] == "denied" and base["read_outcome"] == "not_found"
    assert base["accessible"] is False
    assert base["missing_permissions"] == ["android.permission.READ_X"]
    assert base["errors"]["query"]["type"] == "SecurityException"
    assert data["accessible_count"] == 0

    ops = [c[0] for c in session.calls]
    assert ops == ["query", "read"] * 4
    for _, args, kwargs in session.calls:
        if _ == "query":
            assert kwargs["limit"] == 1
        else:
            assert kwargs["max_bytes"] == 4096


def test_provider_audit_check_write_and_explicit_paths() -> None:
    session = _AuditSession()
    res = session.provider_audit("com.x.auth", paths=["open", "private"], check_write=True, observe=True, observe_pkg="com.x")
    data = res["data"]
    assert data["base_uri"] == "content://com.x.auth"
    assert data["check_write"] is True
    assert data["total_checks"] == 4
    kinds = [v["kind"] for v in data["vectors"]]
    assert kinds == ["read", "read", "call", "write"]

    open_vec, private_vec, call_vec, write_vec = data["vectors"]
    assert open_vec["uri"] == "content://com.x.auth/open"
    assert open_vec["accessible"] is True and open_vec["missing_permissions"] == []
    assert private_vec["accessible"] is False
    assert call_vec["uri"] == "content://com.x.auth"
    assert call_vec["call_outcome"] == "allowed" and call_vec["accessible"] is True
    assert write_vec["uri"] == "content://com.x.auth/catdroid_probe"
    assert write_vec["write_outcome"] == "denied" and write_vec["accessible"] is False
    assert write_vec["missing_permissions"] == ["android.permission.WRITE_X"]
    assert data["accessible_count"] == 2

    calls = {(c[0], c[1][0]): c for c in session.calls}
    assert calls[("call", "content://com.x.auth")][1][1] == "catdroid_ping"
    assert calls[("write", "content://com.x.auth/catdroid_probe")][2]["text"] == "probe"
    assert all(c[2].get("observe") is True for c in session.calls)


def test_provider_audit_records_transport_failures_without_aborting() -> None:
    session = _AuditSession()

    def boom(uri: str, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("socket closed")

    session.provider_query = boom  # type: ignore[method-assign]
    res = session.provider_audit("com.x.auth", paths=["a"])
    vec = res["data"]["vectors"][0]
    assert vec["query_outcome"] == "error"
    assert vec["errors"]["query"] == {"code": "ERR_AUDIT_CALL", "message": "socket closed"}
    assert vec["read_outcome"] == "not_found"
    assert res["data"]["accessible_count"] == 0


def test_cli_provider_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    import catdroid.cli.main as cli_main

    recorded: dict[str, Any] = {}

    class _Fake:
        def provider_audit(self, authority_or_uri: str, **kwargs: Any) -> dict[str, Any]:
            recorded["uri"] = authority_or_uri
            recorded.update(kwargs)
            return {"ok": True, "outcome": "allowed", "serial": "EMU", "data": {"base_uri": "content://com.x.auth", "total_checks": 0, "accessible_count": 0, "vectors": []}, "error": None}

    monkeypatch.setattr(cli_main, "_session_from", lambda opts: _Fake())
    runner = CliRunner()
    result = runner.invoke(
        cli_main.app,
        ["provider", "audit", "com.x.auth", "--path", "a", "--path", "/b", "--check-write", "--observe", "--json"],
    )
    assert result.exit_code == 0, result.output
    assert recorded["uri"] == "com.x.auth"
    assert recorded["paths"] == ["a", "/b"]
    assert recorded["check_write"] is True
    assert recorded["observe"] is True
