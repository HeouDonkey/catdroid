"""Architecture & extensibility regression suite covering plugins, service composition, and MCP boundaries."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.adb import ApkInstaller, DeviceInventory, LockscreenController, UiDriver
from catdroid.core import NamedRegistry
from catdroid.demo import (
    DEMO_OPS,
    DemoOp,
    DemoRunner,
    StepContext,
    get_allowed_ops,
    get_demo_schema,
    register_demo_op,
    validate_scenario,
)
from catdroid.mcp import server as mcp_srv
from catdroid.sdk import CatDroidSession


def test_custom_demo_op_plugin_extends_schema_validation_and_runner(
    tmp_path: Path, fake_transport: Any
) -> None:
    op_name = "test_custom_echo_op"

    @register_demo_op
    class _CustomEchoOp(DemoOp):
        name = op_name
        description = "Test custom DemoOp plugin."
        required = ["message"]
        optional = {"repeat": {"type": "integer", "default": 1}}
        example = {"op": op_name, "message": "hello"}

        def validate(self, step: dict[str, Any], tag: str) -> list[str]:
            if not isinstance(step.get("message"), str) or not step["message"]:
                return [f"{tag}: message (string) is required"]
            return []

        def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            repeat = int(step.get("repeat", 1))
            return "passed", {"echoed": [step["message"]] * repeat, "screen": list(ctx.screen_size)}

    try:
        assert op_name in get_allowed_ops()
        assert op_name in get_demo_schema()["ops"]
        assert validate_scenario({"steps": [{"op": op_name}]}) == [
            "steps[0]: message (string) is required"
        ]
        assert validate_scenario({"steps": [{"op": op_name, "message": "hi", "repeat": 2}]}) == []

        out_dir = tmp_path / "demo-plugin"
        out_dir.mkdir(parents=True)
        runner = DemoRunner(
            fake_transport,
            {"steps": [{"op": op_name, "message": "hi", "repeat": 2}]},
            out_dir,
            no_record=True,
        )
        trace = runner.run()
        assert trace["passed"] is True
        assert trace["steps"][0]["op"] == op_name
        assert trace["steps"][0]["details"]["echoed"] == ["hi", "hi"]
        assert json.loads((out_dir / "demo-trace.json").read_text(encoding="utf-8"))["passed"] is True
    finally:
        DEMO_OPS.unregister(op_name)


def test_named_registry_guards_duplicates_unless_replace_true() -> None:
    reg: NamedRegistry[str] = NamedRegistry("plugin")
    reg.register("alpha", "v1")
    with pytest.raises(ValueError, match="Duplicate plugin"):
        reg.register("alpha", "v2")
    assert reg.register("alpha", "v2", replace=True) == "v2"
    assert reg.require("alpha") == "v2"
    assert reg.unregister("alpha") == "v2"
    assert reg.get("alpha") is None


def test_standalone_adb_services_compose_with_fake_transport(fake_transport: Any) -> None:
    inv = DeviceInventory(fake_transport)  # type: ignore[arg-type]
    lock = LockscreenController(fake_transport)  # type: ignore[arg-type]
    inst = ApkInstaller(fake_transport, inv, lock)  # type: ignore[arg-type]
    ui = UiDriver(fake_transport)  # type: ignore[arg-type]

    assert inv.sdk_int() == 35
    assert lock.get_lock_state()["locked"] is False
    assert ui.dump()["count"] == 1
    tap_res = ui.tap(text="OK")
    assert tap_res["outcome"] == "allowed"
    assert fake_transport.taps == [(200, 250)]

    ui.swipe(direction="up", distance_ratio=0.4)
    assert len(fake_transport.swipes) == 1
    ui.clear_field(10)
    assert any("KEYCODE_DEL" in c for c in fake_transport.shells)
    assert ui.hide_keyboard_if_shown() is False
    assert inst.uninstall("com.example.demo")["uninstalled"] is True


def test_session_exposes_composed_subhandles(monkeypatch: pytest.MonkeyPatch, fake_transport: Any) -> None:
    sess = CatDroidSession.__new__(CatDroidSession)
    sess.serial = "S"
    sess.pkg = "dev.catdroid.agent"
    sess.alias = "default"
    sess.adb = fake_transport  # type: ignore[assignment]
    assert sess.transport is fake_transport
    assert sess.inventory is fake_transport
    assert sess.lockscreen is fake_transport
    assert sess.installer is fake_transport
    assert isinstance(sess.ui_driver, UiDriver)


def test_mcp_sixteen_orthogonal_tools_enforce_boundaries_and_device_unlock(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tools = {t.name for t in asyncio.run(mcp_srv.mcp_server.list_tools())}
    resources = {str(r.uri) for r in asyncio.run(mcp_srv.mcp_server.list_resources())}
    assert len(tools) == 16
    assert {"catdroid_device", "catdroid_ui", "catdroid_demo"} <= tools
    assert resources == {"catdroid://devices", "catdroid://presets", "catdroid://probes"}

    # Moved actions must be rejected on slimmed spawn / campaign tools
    assert mcp_srv.catdroid_spawn(action="ui_tap", text="OK")["ok"] is False
    assert mcp_srv.catdroid_spawn(action="install_apk", apk_path="/tmp/x.apk")["ok"] is False
    assert mcp_srv.catdroid_campaign(action="demo_run", scenario={"steps": [{"op": "sleep", "seconds": 0}]})["ok"] is False
    assert mcp_srv.catdroid_campaign(action="demo_schema")["ok"] is False

    # New catdroid_demo / catdroid_ui / catdroid_device tools behave cleanly
    assert mcp_srv.catdroid_demo(action="schema")["ok"] is True
    assert mcp_srv.catdroid_ui(action="screenshot")["ok"] is False  # missing output_path
    assert mcp_srv.catdroid_device(action="unlock")["ok"] is False  # missing unlock_pin_file

    # CLI unlock --state-only & --unlock-pin-file
    from catdroid.cli.main import app as cli_app

    calls: list[tuple[str, Any]] = []

    class _FakeUnlockSess:
        def __init__(self, **_: Any) -> None:
            pass

        def lock_state(self) -> dict[str, Any]:
            calls.append(("lock_state", None))
            return {"ok": True, "outcome": "allowed", "data": {"locked": False}, "error": None}

        def unlock_device(self, *, pin_file: Any) -> dict[str, Any]:
            calls.append(("unlock_device", str(pin_file)))
            return {"ok": True, "outcome": "allowed", "data": {"unlocked": True}, "error": None}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeUnlockSess)
    runner = CliRunner()
    r_state = runner.invoke(cli_app, ["unlock", "--state-only", "--json"])
    assert r_state.exit_code == 0, r_state.output
    assert json.loads(r_state.output)["data"]["locked"] is False

    pin = tmp_path / "pin.txt"
    pin.write_text("1234\n", encoding="utf-8")
    r_unlock = runner.invoke(cli_app, ["unlock", "--unlock-pin-file", str(pin), "--json"])
    assert r_unlock.exit_code == 0, r_unlock.output
    assert calls == [("lock_state", None), ("unlock_device", str(pin))]


def test_no_rom_specific_optimization_modules() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "catdroid"
    assert not (src_root / "adb" / "roms").exists()
    assert not (src_root / "device").exists()
    assert not any(p.name in ("hyperos.py", "miui.py", "coloros.py", "oneui.py") for p in src_root.rglob("*.py"))


def test_core_probe_modules_do_not_depend_on_optional_extensions() -> None:
    """Enforce product boundary: core probe layers never import optional demo/diag extensions."""
    import ast
    import subprocess
    import sys

    src_root = Path(__file__).resolve().parents[1] / "src" / "catdroid"
    diag_dir = src_root / "diag"
    assert not (diag_dir.exists() and any(diag_dir.rglob("*.py"))), (
        "Non-probe baseband diag modules do not belong in catdroid core"
    )

    core_dirs = ("core", "adb", "spawn", "protocol", "dex", "campaign")
    core_files = [src_root / "state.py"]
    for sub in core_dirs:
        core_files.extend((src_root / sub).rglob("*.py"))
    for sdk_file in (src_root / "sdk").rglob("*.py"):
        if sdk_file.name != "_demo.py":
            core_files.append(sdk_file)

    offenders: list[str] = []
    for py_file in core_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "catdroid.demo" or alias.name.startswith("catdroid.demo."):
                        offenders.append(f"{py_file.relative_to(src_root)} -> {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "catdroid.demo" or mod.startswith("catdroid.demo."):
                    offenders.append(f"{py_file.relative_to(src_root)} -> {mod}")
    assert offenders == [], f"Core probe modules must not import catdroid.demo: {offenders}"

    # Importing catdroid.sdk must not eagerly import catdroid.demo
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, catdroid.sdk; assert 'catdroid.demo' not in sys.modules",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_lower_layers_never_import_upper_layers() -> None:
    """Enforce the strict one-way DAG: core/adb/spawn/protocol/dex never import campaign/sdk/cli/mcp."""
    import ast

    src_root = Path(__file__).resolve().parents[1] / "src" / "catdroid"
    forbidden_upper = ("catdroid.campaign", "catdroid.sdk", "catdroid.cli", "catdroid.mcp", "catdroid.demo")
    offenders: list[str] = []
    for sub in ("core", "adb", "spawn", "protocol", "dex"):
        for py_file in (src_root / sub).rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if any(alias.name == f or alias.name.startswith(f + ".") for f in forbidden_upper):
                            offenders.append(f"{py_file.relative_to(src_root)} -> {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if any(mod == f or mod.startswith(f + ".") for f in forbidden_upper):
                        offenders.append(f"{py_file.relative_to(src_root)} -> {mod}")
    assert offenders == [], f"Lower layers must not import upper layers: {offenders}"


def test_sunk_spawn_coercion_and_cli_offline_build_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Manifest coercion and static --build-only APK synthesis work offline via catdroid.spawn."""
    from catdroid.adb import AdbError
    from catdroid.cli.main import app as cli_app
    from catdroid.spawn import (
        coerce_custom_permission_spec,
        coerce_intent_filter_spec,
        coerce_meta_data_spec,
    )

    cp = coerce_custom_permission_spec({"name": "com.example.PERM", "protectionLevel": "signature"})
    assert cp.name == "com.example.PERM" and cp.protection_level == "signature"
    md = coerce_meta_data_spec({"name": "k", "value": "v"})
    assert md.name == "k" and md.value == "v"
    flt = coerce_intent_filter_spec(
        {"action": "android.intent.action.VIEW", "data": {"scheme": "myapp", "host": "open"}},
        default_category=True,
    )
    assert flt.actions == ["android.intent.action.VIEW"]
    assert "android.intent.category.DEFAULT" in flt.categories
    assert flt.data[0].scheme == "myapp" and flt.data[0].host == "open"

    # CLI `catdroid spawn --build-only` must succeed even when ADB reports zero attached devices.
    def _boom(*_: Any, **__: Any) -> Any:
        raise AdbError("No Android devices attached")

    monkeypatch.setattr("catdroid.adb.client.list_devices", _boom)
    monkeypatch.setattr("catdroid.adb.transport.AdbTransport._resolve_serial", _boom)
    out_apk = tmp_path / "offline_cli.apk"
    res = CliRunner().invoke(
        cli_app,
        [
            "spawn",
            "--alias",
            "off1",
            "--perm",
            "INTERNET",
            "--build-only",
            "--out",
            str(out_apk),
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["ok"] is True
    assert data["built_only"] is True
    assert out_apk.exists() and out_apk.stat().st_size > 10_000


def test_shared_surface_filter_wired_into_sdk_and_cli(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SDK session.surface() and CLI `catdroid surface` share adb.surface_filter."""
    from catdroid.cli.main import app as cli_app

    sample_surface = {
        "package_name": "com.example.big",
        "exists_on_device": True,
        "manifest_components": {
            "activities": [
                {"name": ".PrivateAct", "exported": False},
                {"name": ".ProtectedAct", "exported": True, "permission": "com.example.PRIV"},
                {"name": ".OpenAct", "exported": True},
            ],
            "services": [],
            "receivers": [],
            "providers": [
                {"name": ".LockedProv", "exported": True, "permission": "com.example.PRIV", "authorities": ["a.locked"]},
                {"name": ".OpenProvA", "exported": True, "authorities": ["a.open1"]},
                {"name": ".OpenProvB", "exported": True, "authorities": ["a.open2"]},
            ],
        },
    }

    class _FakeAdb:
        def dumpsys_package(self, pkg: str) -> str:
            return f"Package [{pkg}]"

        def pull_package_manifest_axml(self, pkg: str) -> dict[str, Any]:
            return {}

    monkeypatch.setattr("catdroid.sdk.session.parse_dumpsys_package", lambda raw, pkg: dict(sample_surface))
    monkeypatch.setattr("catdroid.sdk.session.merge_manifest_surface", lambda parsed, man: parsed)

    sess = CatDroidSession.__new__(CatDroidSession)
    sess.serial = "SER_TEST"
    sess.pkg = "dev.catdroid.agent"
    sess.alias = "default"
    sess.adb = _FakeAdb()  # type: ignore[assignment]

    # Default call stays untouched (backward-compatible: no compaction block added).
    full = sess.surface("com.example.big", with_agent=False, with_manifest=False)
    assert full["ok"] is True
    assert "compaction" not in full["data"]
    assert len(full["data"]["manifest_components"]["activities"]) == 3

    # Filtered SDK call narrows cleanly and emits summary_counts + pagination metadata.
    filtered = sess.surface(
        "com.example.big",
        with_agent=False,
        with_manifest=False,
        exported_only=True,
        unprotected_only=True,
        kinds=["providers"],
        offset=1,
        limit=1,
    )
    assert filtered["ok"] is True
    assert filtered["data"]["summary_counts"]["providers"] == {
        "total": 3,
        "exported": 3,
        "unprotected_exported": 2,
    }
    provs = filtered["data"]["manifest_components"]["providers"]
    assert [p["name"] for p in provs] == [".OpenProvB"]
    assert filtered["data"]["compaction"]["has_more"]["providers"] is False

    # CLI `catdroid surface --unprotected-only --kind providers --filter open1 --json` uses the same path.
    monkeypatch.setattr("catdroid.cli.main._session_from", lambda opts: sess)
    r_cli = CliRunner().invoke(
        cli_app,
        [
            "surface",
            "com.example.big",
            "--no-agent",
            "--no-manifest",
            "--unprotected-only",
            "--kind",
            "providers",
            "--filter",
            "open1",
            "--json",
        ],
    )
    assert r_cli.exit_code == 0, r_cli.output
    cli_data = json.loads(r_cli.output)["data"]
    assert [p["name"] for p in cli_data["manifest_components"]["providers"]] == [".OpenProvA"]
