"""Tests for CatDroid native ADB demo recording and declarative JSON UI automation (F6)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
import zlib
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from catdroid.demo import (
    ALLOWED_OPS,
    ScreenRecorder,
    ShowTouchesScope,
    apply_scenario_variables,
    compute_video_size,
    default_demo_template,
    ffprobe_video,
    get_demo_schema,
    load_scenario_file,
    png_mostly_black,
    run_demo_scenario,
    validate_demo_scenario,
    validate_scenario,
)
from catdroid.demo.runner import DemoRunner
from catdroid.spawn import ManifestSpec
from catdroid.spawn.axml import compile_manifest

PNG_SIG = b"\x89PNG\r\n\x1a\n"

ACCEPTANCE_SCENARIO: dict[str, Any] = {
    "name": "F6 acceptance",
    "defaults": {
        "poc_package": "com.aerondight.headerattack",
        "download_id": "125",
    },
    "show_touches": True,
    "steps": [
        {
            "op": "show_app_permissions",
            "package": "{{poc_package}}",
            "allowed_permissions": [
                "android.permission.INTERNET",
                "android.permission.ACCESS_LOCAL_NETWORK",
            ],
            "info_dwell_s": 0.0,
            "perm_dwell_s": 0.0,
            "check_black_screen": False,
        },
        {
            "op": "launch_from_app_info",
            "package": "{{poc_package}}",
            "back_from_permissions": True,
            "dwell_s": 0.0,
        },
        {
            "op": "input",
            "selector": {"desc": "download_id_input"},
            "text": "{{download_id}}",
            "clear": True,
            "hide_keyboard": True,
            "dwell_s": 0.0,
        },
        {
            "op": "tap",
            "desc": "read_headers_button",
            "wait_timeout_s": 1.0,
            "dwell_s": 0.0,
        },
        {
            "op": "wait_text",
            "text_contains": "越权成功",
            "timeout_s": 1.0,
            "dwell_s": 0.0,
        },
        {
            "op": "swipe",
            "direction": "up",
            "distance_ratio": 0.4,
            "dwell_s": 0.0,
        },
        {"op": "capture_evidence", "name": "02_impact"},
    ],
}

UI_XML = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy>
  <node text="权限管理" resource-id="" class="android.widget.TextView"
        package="com.android.settings" content-desc=""
        bounds="[10,10][200,100]" clickable="true" enabled="true"/>
  <node text="打开" resource-id="" class="android.widget.Button"
        package="com.android.settings" content-desc=""
        bounds="[10,110][200,200]" clickable="true" enabled="true"/>
  <node text="" resource-id="com.app:id/download_id_input"
        class="android.widget.EditText" package="com.aerondight.headerattack"
        content-desc="download_id_input"
        bounds="[10,210][400,300]" clickable="true" enabled="true"/>
  <node text="" resource-id="com.app:id/read_headers_button"
        class="android.widget.Button" package="com.aerondight.headerattack"
        content-desc="read_headers_button"
        bounds="[10,310][400,400]" clickable="true" enabled="true"/>
  <node text="越权成功" resource-id="" class="android.widget.TextView"
        package="com.aerondight.headerattack" content-desc=""
        bounds="[10,410][400,500]" clickable="false" enabled="true"/>
</hierarchy>
"""

DUMPSYS = """  Package [com.aerondight.headerattack]
  versionCode=1 minSdk=29 targetSdk=35
  versionName=1.0
requested permissions:
  android.permission.INTERNET
  android.permission.ACCESS_LOCAL_NETWORK
install permissions:
  android.permission.INTERNET: granted=true
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _cli() -> CliRunner:
    return CliRunner()


class _Proc:
    def __init__(self, returncode: int = 0, stdout: Any = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeStdout:
    def __init__(self, line: str) -> None:
        self._line = line

    def fileno(self) -> int:
        return 7

    def readline(self) -> str:
        return self._line


class _StubProc:
    def wait(self, timeout: float | None = None) -> int:
        return 0

    def terminate(self) -> None:
        pass

    def kill(self) -> None:
        pass


class FakeAdb:
    """A scripted AdbClient-like object for the DemoRunner (no real ADB)."""

    def __init__(self) -> None:
        self.adb = "/usr/bin/adb"
        self.serial = "SER"
        self.taps: list[tuple[int, int]] = []
        self.swipes: list[tuple[int, int, int, int, int]] = []
        self.keys: list[Any] = []
        self.texts: list[str] = []
        self.shell_cmds: list[str] = []
        self.dumpsys_calls: list[str] = []

    def run(self, args: list[str], *, timeout: float = 20.0) -> _Proc:
        return _Proc(0, "", "")

    def shell(self, command: str, *, timeout: float = 15.0) -> _Proc:
        self.shell_cmds.append(command)
        if "wm size" in command:
            return _Proc(0, "Physical size: 1080x2400\nOverride size: 1080x2400\n", "")
        return _Proc(0, "", "")

    def dump_ui_hierarchy(self) -> str:
        return UI_XML

    def top_activity(self) -> str | None:
        return "com.aerondight.headerattack/.SettingsAppInfoActivity"

    def tap(self, x: int, y: int) -> None:
        self.taps.append((int(x), int(y)))

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        self.swipes.append((int(x1), int(y1), int(x2), int(y2), int(duration_ms)))

    def keyevent(self, key: str | int) -> None:
        self.keys.append(key)

    def input_text(self, text: str) -> None:
        self.texts.append(text)

    def is_screen_locked(self) -> bool:
        return False

    def ensure_screen_awake(self) -> dict[str, Any]:
        return {"woke": False, "still_locked": False}

    def dumpsys_package(self, pkg: str) -> str:
        self.dumpsys_calls.append(pkg)
        return DUMPSYS


def _png_chunk(ctype: bytes, data: bytes) -> bytes:
    chunk = struct.pack(">I", len(data)) + ctype + data
    return chunk + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)


def _make_png(width: int, height: int, rgb: tuple[int, int, int]) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b""
    row = bytes(rgb) * width
    for _ in range(height):
        raw += b"\x00" + row
    return (
        PNG_SIG
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(raw))
        + _png_chunk(b"IEND", b"")
    )


def _write_scenario(tmp_path: Path, scenario: dict[str, Any]) -> Path:
    path = tmp_path / "scenario.json"
    path.write_text(json.dumps(scenario, ensure_ascii=False), encoding="utf-8")
    return path


def _make_fake_run(state: dict[str, Any]):
    def fake_run(cmd, *, capture_output=True, timeout=15.0, text=False, check=False, **kw):
        args = list(cmd)
        state.setdefault("cmds", []).append(args)
        joined = " ".join(str(a) for a in args)
        if not text:
            return _Proc(0, stdout=state.get("png_bytes", PNG_SIG + b"\x00" * 32))
        if "settings get system show_touches" in joined:
            return _Proc(0, stdout=state.get("orig_show_touches", "0") + "\n")
        if "settings put system show_touches" in joined:
            shell = args[-1] if args else ""
            value = shell.rsplit(" ", 1)[-1] if shell else ""
            state.setdefault("show_touches_puts", []).append(value)
            return _Proc(0, stdout="")
        if "rm -f" in joined:
            state.setdefault("rm_cmds", []).append(args)
            return _Proc(0, stdout="")
        if "pull" in args:
            local = Path(args[-1])
            local.write_bytes(state.get("video_bytes", b"fake-mp4" * 100))
            return _Proc(0, stdout="")
        if "kill -0" in joined:
            return _Proc(0, stdout="")
        if "kill -2" in joined:
            return _Proc(0, stdout="")
        return _Proc(0, stdout="")

    return fake_run


# ---------------------------------------------------------------------------
# 1. Scenario variables + validation
# ---------------------------------------------------------------------------


def test_apply_scenario_variables_defaults_and_overrides() -> None:
    scenario = {
        "defaults": {"a": "1", "b": "2"},
        "steps": [{"op": "tap", "text": "{{a}}/{{b}}"}],
    }
    resolved, variables, unresolved = apply_scenario_variables(scenario, ["b=3"])
    assert resolved["steps"][0]["text"] == "1/3"
    assert variables == {"a": "1", "b": "3"}
    assert unresolved == []


def test_apply_scenario_variables_unresolved() -> None:
    scenario = {"steps": [{"op": "tap", "text": "{{missing}}"}]}
    _, variables, unresolved = apply_scenario_variables(scenario, [])
    assert unresolved == ["missing"]
    assert variables == {}


def test_validate_scenario_valid() -> None:
    assert validate_scenario(ACCEPTANCE_SCENARIO) == []


def test_validate_scenario_missing_steps_and_bad_op() -> None:
    assert validate_scenario({}) == ["steps must be a non-empty array"]
    errs = validate_scenario({"steps": [{"op": "nope"}]})
    assert any("invalid or missing op" in e for e in errs)


def test_validate_scenario_missing_required_fields() -> None:
    assert any("requires at least one selector" in e for e in validate_scenario({"steps": [{"op": "tap"}]}))
    assert any("name" in e for e in validate_scenario({"steps": [{"op": "capture_evidence"}]}))
    assert any("package" in e for e in validate_scenario({"steps": [{"op": "show_app_info"}]}))


def test_validate_scenario_top_level_options() -> None:
    errs = validate_scenario({"steps": [{"op": "sleep", "seconds": 1}], "show_touches": "yes"})
    assert any("show_touches" in e for e in errs)
    errs = validate_scenario({"steps": [{"op": "sleep", "seconds": 1}], "video_size": {"width": "x"}})
    assert any("video_size" in e for e in errs)


def test_validate_example_poc_demo() -> None:
    path = Path(
        "/home/heou/work/hunting/verification/.agents/skills/aerondight/assets/demo-templates/"
        "example-poc-demo.json"
    )
    scenario = load_scenario_file(path)
    assert validate_scenario(scenario) == []
    _, variables, unresolved = apply_scenario_variables(scenario, [])
    assert unresolved == []
    assert variables["poc_package"] == "com.aerondight.headerattack"


def test_load_scenario_file_errors(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="scenario not found"):
        load_scenario_file(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_scenario_file(bad)


# ---------------------------------------------------------------------------
# 2. compute_video_size / png_mostly_black / ffprobe_video
# ---------------------------------------------------------------------------


def test_compute_video_size() -> None:
    assert compute_video_size(1080, 2400) == (720, 1600)
    assert compute_video_size(1080, 2400, {"width": 1081, "height": 2001}) == (1080, 2000)
    assert compute_video_size(1080, 2400, {"width": 1, "height": 1}) == (16, 16)
    w, h = compute_video_size(1920, 1080)
    assert w <= 720 and w % 16 == 0 and h % 16 == 0


def test_png_mostly_black_bytes() -> None:
    assert png_mostly_black(_make_png(16, 16, (0, 0, 0))) is True
    assert png_mostly_black(_make_png(16, 16, (255, 255, 255))) is False
    assert png_mostly_black(b"not-a-png") is None


def test_ffprobe_video_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("catdroid.demo.recorder.shutil.which", lambda name: None)
    assert ffprobe_video(tmp_path / "x.mp4") == {
        "available": False,
        "reason": "ffprobe not installed",
    }


def test_ffprobe_video_present(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = tmp_path / "x.mp4"
    path.write_bytes(b"fake")
    monkeypatch.setattr("catdroid.demo.recorder.shutil.which", lambda name: "/usr/bin/ffprobe")

    def fake_run(cmd, *, capture_output=True, timeout=30.0, text=False, check=False, **kw):
        payload = {
            "streams": [{"codec_type": "video", "codec_name": "h264", "width": 720, "height": 1600, "duration": "3.5"}],
            "format": {"format_name": "mp4", "duration": "3.5"},
        }
        return _Proc(0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", fake_run)
    out = ffprobe_video(path)
    assert out["available"] is True
    assert out["has_video"] is True
    assert out["width"] == 720 and out["height"] == 1600
    assert out["duration_s"] == 3.5


# ---------------------------------------------------------------------------
# 3. ScreenRecorder
# ---------------------------------------------------------------------------


def test_screen_recorder_start_parses_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    state: dict[str, Any] = {"cmds": [], "popen_cmds": []}
    adb = FakeAdb()
    proc = _StubProc()
    proc.poll = lambda: None  # type: ignore[method-assign]

    class _Out:
        def fileno(self) -> int:
            return 3

        def readline(self) -> str:
            return "4242\n"

    proc.stdout = _Out()  # type: ignore[attr-defined]

    monkeypatch.setattr(
        "catdroid.demo.recorder.subprocess.Popen",
        lambda cmd, **kw: (state["popen_cmds"].append(list(cmd)) or proc),
    )
    monkeypatch.setattr(
        "catdroid.demo.recorder.select.select",
        lambda r, w, x, timeout=None: (list(r), [], []),
    )
    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", _make_fake_run(state))
    monkeypatch.setattr("catdroid.demo.recorder.time.sleep", lambda *a, **k: None)

    rec = ScreenRecorder(adb)
    res = rec.start("/sdcard/x.mp4", size=(720, 1600))
    assert res["failed"] is False
    assert res["pid"] == "4242"
    assert res["used_size"] == (720, 1600)
    assert any("screenrecord" in " ".join(c) and "--size 720x1600" in " ".join(c) for c in state["popen_cmds"])


def test_screen_recorder_retries_without_size(monkeypatch: pytest.MonkeyPatch) -> None:
    state: dict[str, Any] = {"cmds": [], "popen_cmds": []}
    adb = FakeAdb()
    calls: list[list[str]] = []

    def fake_popen(cmd, **kw):
        calls.append(list(cmd))
        joined = " ".join(cmd)
        proc = _StubProc()
        if "--size" in joined:
            proc.poll = lambda: 0  # sized recording exits immediately
        else:
            proc.poll = lambda: None
        proc.stdout = _FakeStdout("77\n")
        return proc

    monkeypatch.setattr("catdroid.demo.recorder.subprocess.Popen", fake_popen)
    monkeypatch.setattr(
        "catdroid.demo.recorder.select.select",
        lambda r, w, x, timeout=None: (list(r), [], []),
    )
    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", _make_fake_run(state))
    monkeypatch.setattr("catdroid.demo.recorder.time.sleep", lambda *a, **k: None)

    rec = ScreenRecorder(adb)
    res = rec.start("/sdcard/x.mp4", size=(720, 1600))
    assert res["failed"] is False
    assert res["pid"] == "77"
    assert res["used_size"] is None
    assert len(calls) == 2
    assert "--size" in " ".join(calls[0])
    assert "--size" not in " ".join(calls[1])


def test_screen_recorder_stop_kills_pulls_and_always_rms(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    state: dict[str, Any] = {"cmds": [], "rm_cmds": []}
    adb = FakeAdb()

    def fake_run(cmd, *, capture_output=True, timeout=15.0, text=False, check=False, **kw):
        args = list(cmd)
        state["cmds"].append(args)
        joined = " ".join(args)
        if "kill -2" in joined:
            return _Proc(0, stdout="")
        if "rm -f" in joined:
            state["rm_cmds"].append(args)
            return _Proc(0, stdout="")
        if "pull" in args:
            return _Proc(1, stdout="", stderr="pull failed")
        return _Proc(0, stdout="")

    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", fake_run)

    rec = ScreenRecorder(adb)
    rec.proc = _StubProc()
    rec.pid = "99"
    rec.remote = "/sdcard/x.mp4"
    meta = rec.stop(tmp_path / "out.mp4")
    assert meta["ok"] is False
    assert any("kill -2" in " ".join(c) for c in state["cmds"])
    assert any("pull" in c for c in state["cmds"])
    assert len(state["rm_cmds"]) == 1
    assert "rm -f" in " ".join(state["rm_cmds"][0])


# ---------------------------------------------------------------------------
# 4. ShowTouchesScope
# ---------------------------------------------------------------------------


def test_show_touches_scope_restores_on_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    state: dict[str, Any] = {"cmds": [], "show_touches_puts": [], "orig_show_touches": "1"}
    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", _make_fake_run(state))
    adb = FakeAdb()
    with pytest.raises(RuntimeError):
        with ShowTouchesScope(adb):
            raise RuntimeError("boom")
    assert state["show_touches_puts"] == ["1", "1"]


# ---------------------------------------------------------------------------
# 5. DemoRunner end-to-end + blocked/failed cleanup
# ---------------------------------------------------------------------------


def test_demo_runner_end_to_end(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    state: dict[str, Any] = {
        "cmds": [],
        "rm_cmds": [],
        "show_touches_puts": [],
        "orig_show_touches": "0",
        "png_bytes": PNG_SIG + b"\x00" * 32,
        "video_bytes": b"fake-mp4-content" * 100,
    }
    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", _make_fake_run(state))

    def fake_popen(cmd, **kw):
        proc = _StubProc()
        proc.poll = lambda: None
        proc.stdout = _FakeStdout("55\n")
        return proc

    monkeypatch.setattr("catdroid.demo.recorder.subprocess.Popen", fake_popen)
    monkeypatch.setattr(
        "catdroid.demo.recorder.select.select",
        lambda r, w, x, timeout=None: (list(r), [], []),
    )
    monkeypatch.setattr("catdroid.demo.recorder.shutil.which", lambda name: None)
    monkeypatch.setattr("catdroid.demo.recorder.time.sleep", lambda *a, **k: None)
    monkeypatch.setattr("catdroid.demo.runner.time.sleep", lambda *a, **k: None)

    adb = FakeAdb()
    out_dir = tmp_path / "demo-out"
    result = run_demo_scenario(adb, ACCEPTANCE_SCENARIO, output_dir=out_dir)

    assert result["ok"] is True
    assert result["outcome"] == "allowed"
    assert result["data"]["passed"] is True
    assert result["data"]["status"] == "passed"
    assert len(result["data"]["steps"]) == 7

    # demo-trace.json
    trace_path = out_dir / "demo-trace.json"
    assert trace_path.is_file()
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    assert trace["passed"] is True
    assert trace["video"]["ok"] is True

    # video-sha256.txt
    sha_path = out_dir / "video-sha256.txt"
    assert sha_path.is_file()
    assert hashlib.sha256(b"fake-mp4-content" * 100).hexdigest() in sha_path.read_text(encoding="utf-8")

    # PNG/XML capture
    assert (out_dir / "02_impact.png").is_file()
    assert (out_dir / "02_impact.xml").is_file()

    # show_touches restore: 1 (enter) then 0 (restore)
    assert state["show_touches_puts"] == ["1", "0"]

    # remote MP4 cleanup
    assert any("rm -f" in " ".join(c) and "/sdcard/catdroid-demo-" in " ".join(c) for c in state["rm_cmds"])

    # acceptance input flowed through the fake device (focus tap + read_headers tap + permission/open taps)
    assert adb.texts == ["125"]
    assert len(adb.taps) >= 4


def test_demo_runner_blocked_on_lockscreen(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("catdroid.demo.runner.time.sleep", lambda *a, **k: None)
    adb = FakeAdb()
    adb.is_screen_locked = lambda: True  # type: ignore[method-assign]
    out_dir = tmp_path / "demo-out"
    out_dir.mkdir(parents=True, exist_ok=True)
    runner = DemoRunner(adb, ACCEPTANCE_SCENARIO, out_dir, no_record=True)
    trace = runner.run()
    assert trace["status"] == "blocked_device_locked"
    assert trace["passed"] is False

    result = run_demo_scenario(adb, ACCEPTANCE_SCENARIO, output_dir=out_dir, no_record=True)
    assert result["outcome"] == "denied"
    assert result["error"]["code"] == "ERR_DEVICE_LOCKED"


def test_demo_runner_failed_step_cleanup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("catdroid.demo.runner.time.sleep", lambda *a, **k: None)
    monkeypatch.setattr("catdroid.demo.recorder.time.sleep", lambda *a, **k: None)

    state: dict[str, Any] = {"rm_cmds": [], "show_touches_puts": [], "orig_show_touches": "0"}
    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", _make_fake_run(state))

    def fake_popen(cmd, **kw):
        proc = _StubProc()
        proc.poll = lambda: None
        proc.stdout = _FakeStdout("66\n")
        return proc

    monkeypatch.setattr("catdroid.demo.recorder.subprocess.Popen", fake_popen)
    monkeypatch.setattr(
        "catdroid.demo.recorder.select.select",
        lambda r, w, x, timeout=None: (list(r), [], []),
    )
    monkeypatch.setattr("catdroid.demo.recorder.shutil.which", lambda name: None)

    # A scenario whose first tap can never be satisfied -> step failure.
    scenario = {
        "show_touches": True,
        "steps": [
            {"op": "tap", "text": "DOES_NOT_EXIST", "wait_timeout_s": 0.05, "dwell_s": 0.0},
            {"op": "capture_evidence", "name": "never"},
        ],
    }
    adb = FakeAdb()
    out_dir = tmp_path / "demo-out"
    result = run_demo_scenario(adb, scenario, output_dir=out_dir)
    assert result["outcome"] == "denied"
    assert result["data"]["status"] == "failed"
    # cleanup still ran: show_touches restored and remote MP4 removed
    assert state["show_touches_puts"] == ["1", "0"]
    assert any("rm -f" in " ".join(c) for c in state["rm_cmds"])
    assert (out_dir / "demo-trace.json").is_file()


# ---------------------------------------------------------------------------
# 6. CLI commands
# ---------------------------------------------------------------------------


def test_cli_demo_validate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from catdroid.cli.main import app as cli_app

    path = _write_scenario(tmp_path, ACCEPTANCE_SCENARIO)
    r = _cli().invoke(cli_app, ["demo", "validate", "--scenario", str(path), "--json"])
    assert r.exit_code == 0
    data = json.loads(r.output)
    assert data["ok"] is True and data["data"]["valid"] is True

    bad = _write_scenario(tmp_path, {"steps": []})
    r2 = _cli().invoke(cli_app, ["demo", "validate", "--scenario", str(bad), "--json"])
    assert r2.exit_code == 1
    assert json.loads(r2.output)["ok"] is False


def test_cli_demo_run_dry_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from catdroid.cli.main import app as cli_app

    path = _write_scenario(tmp_path, ACCEPTANCE_SCENARIO)
    r = _cli().invoke(cli_app, ["demo", "run", "--scenario", str(path), "--dry-run", "--json"])
    assert r.exit_code == 0
    data = json.loads(r.output)
    assert data["data"]["status"] == "dry_run"
    assert data["data"]["steps_planned"] == 7


def test_cli_demo_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from catdroid.cli.main import app as cli_app

    path = _write_scenario(tmp_path, ACCEPTANCE_SCENARIO)
    calls: list[dict[str, Any]] = []

    def fake_run_demo_scenario(adb, scenario, **kw):
        calls.append({"serial": getattr(adb, "serial", None), "scenario": scenario, **kw})
        return {"ok": True, "outcome": "allowed", "data": {"passed": True, "status": "passed"}}

    monkeypatch.setattr("catdroid.demo.runner.run_demo_scenario", fake_run_demo_scenario)

    class _FakeAdbClient:
        def __init__(self, serial=None, **kw):
            self.serial = serial

    monkeypatch.setattr("catdroid.adb.AdbClient", _FakeAdbClient)

    r = _cli().invoke(
        cli_app,
        ["demo", "run", "--scenario", str(path), "-s", "S", "--no-record", "--max-size-mb", "20", "--json"],
    )
    assert r.exit_code == 0
    assert len(calls) == 1
    assert calls[0]["serial"] == "S"
    assert calls[0]["no_record"] is True
    assert calls[0]["max_size_mb"] == 20


def test_cli_ui_screenshot(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.cli.main import app as cli_app

    seen: list[str] = []

    class _FakeSession:
        def __init__(self, **kw):
            pass

        def ui_screenshot(self, output_path):
            seen.append(str(output_path))
            return {"ok": True, "outcome": "allowed", "data": {"path": str(output_path), "exists": True, "size_bytes": 4}}

    monkeypatch.setattr("catdroid.cli.main.CatDroidSession", _FakeSession)
    r = _cli().invoke(cli_app, ["ui", "screenshot", "/tmp/foo.png", "-s", "S", "--json"])
    assert r.exit_code == 0
    assert seen == ["/tmp/foo.png"]


# ---------------------------------------------------------------------------
# 7. MCP catdroid_campaign demo actions + 13-tool contract
# ---------------------------------------------------------------------------


def test_mcp_still_13_tools() -> None:
    from catdroid.mcp.server import mcp_server

    tools = asyncio.run(mcp_server.list_tools())
    assert len(tools) == 13


def test_mcp_campaign_demo_validate_and_run(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.mcp import server as srv
    from catdroid.mcp import tools_campaign as tc

    validate_calls: list[tuple[Any, Any]] = []

    def fake_validate(scenario, *, var_overrides=None):
        validate_calls.append((scenario, var_overrides))
        return {"ok": True, "outcome": "allowed", "data": {"valid": True, "steps": 1}}

    monkeypatch.setattr(srv.CatDroidSession, "demo_validate", staticmethod(fake_validate))

    res = tc.catdroid_campaign(
        action="demo_validate",
        scenario={"steps": [{"op": "sleep", "seconds": 0}]},
        variables=["x=1"],
    )
    assert res["ok"] is True
    assert validate_calls == [({"steps": [{"op": "sleep", "seconds": 0}]}, ["x=1"])]

    run_calls: list[tuple[Any, dict[str, Any]]] = []

    class _FakeSession:
        def demo_run(self, scenario, **kw):
            run_calls.append((scenario, kw))
            return {"ok": True, "outcome": "allowed", "data": {"passed": True}}

    monkeypatch.setattr("catdroid.mcp.server._session", lambda *a, **k: _FakeSession())
    res2 = tc.catdroid_campaign(
        action="demo_run",
        scenario="/tmp/x.json",
        out_dir="/tmp/out",
        dry_run=True,
        no_record=True,
        max_size_mb=20,
        video_path="/tmp/v.mp4",
        unlock_pin_file="/tmp/pin",
    )
    assert res2["ok"] is True
    assert run_calls[0][0] == "/tmp/x.json"
    assert run_calls[0][1]["output_dir"] == "/tmp/out"
    assert run_calls[0][1]["video_path"] == "/tmp/v.mp4"
    assert run_calls[0][1]["dry_run"] is True
    assert run_calls[0][1]["no_record"] is True
    assert run_calls[0][1]["max_size_mb"] == 20
    assert run_calls[0][1]["unlock_pin_file"] == "/tmp/pin"


def test_mcp_campaign_demo_requires_scenario(monkeypatch: pytest.MonkeyPatch) -> None:
    from catdroid.mcp import tools_campaign as tc

    res = tc.catdroid_campaign(action="demo_validate")
    assert res["ok"] is False
    assert "requires scenario" in res["error"]["message"]
    res2 = tc.catdroid_campaign(action="demo_run")
    assert res2["ok"] is False
    assert "requires scenario" in res2["error"]["message"]


# ---------------------------------------------------------------------------
# 8. Cross-stream unlock integration & global CLI flag inheritance
# ---------------------------------------------------------------------------


def test_demo_runner_unlocks_lockscreen_with_pin_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("catdroid.demo.runner.time.sleep", lambda *a, **k: None)
    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", _make_fake_run({"png_bytes": PNG_SIG + b"\x00" * 32}))
    pin_file = tmp_path / "pin.txt"
    pin_file.write_text("4321\n", encoding="utf-8")

    adb = FakeAdb()
    unlock_calls: list[Any] = []
    locked = {"val": True}
    adb.is_screen_locked = lambda: locked["val"]  # type: ignore[method-assign]

    def fake_unlock(path: Any) -> dict[str, Any]:
        unlock_calls.append(Path(path))
        locked["val"] = False
        return {"attempted": True, "unlocked": True, "still_locked": False}

    adb.unlock_device = fake_unlock  # type: ignore[attr-defined]
    out_dir = tmp_path / "demo-out"
    result = run_demo_scenario(
        adb,
        ACCEPTANCE_SCENARIO,
        output_dir=out_dir,
        no_record=True,
        unlock_pin_file=pin_file,
    )
    assert result["ok"] is True
    assert result["data"]["passed"] is True
    assert unlock_calls == [pin_file]


def test_cli_demo_run_global_flags_and_variables(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from catdroid.cli.main import app as cli_app

    path = _write_scenario(tmp_path, ACCEPTANCE_SCENARIO)
    r_dry = _cli().invoke(
        cli_app,
        [
            "--json",
            "-s",
            "GLOB_SER",
            "demo",
            "run",
            "--scenario",
            str(path),
            "--var",
            "download_id=999",
            "--dry-run",
        ],
    )
    assert r_dry.exit_code == 0, r_dry.output
    dry_data = json.loads(r_dry.output)
    assert dry_data["serial"] == "GLOB_SER"
    assert dry_data["data"]["variables"]["download_id"] == "999"

    monkeypatch.setattr("catdroid.demo.runner.time.sleep", lambda *a, **k: None)
    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", _make_fake_run({"png_bytes": PNG_SIG + b"\x00" * 32}))

    class _FakeCliAdb(FakeAdb):
        def __init__(self, serial: str | None = None, **kw: Any) -> None:
            super().__init__()
            self.serial = serial or "DEFAULT"

    monkeypatch.setattr("catdroid.adb.AdbClient", _FakeCliAdb)
    out_dir = tmp_path / "cli-out"
    r_run = _cli().invoke(
        cli_app,
        [
            "--json",
            "-s",
            "GLOB_SER",
            "demo",
            "run",
            "--scenario",
            str(path),
            "--output-dir",
            str(out_dir),
            "--var",
            "download_id=777",
            "--no-record",
        ],
    )
    assert r_run.exit_code == 0, r_run.output
    run_data = json.loads(r_run.output)
    assert run_data["serial"] == "GLOB_SER"
    assert run_data["data"]["variables"]["download_id"] == "777"


# ---------------------------------------------------------------------------
# 9. Round-2 polish: F7, B7, F9, D3
# ---------------------------------------------------------------------------


def _setup_fake_recording(monkeypatch: pytest.MonkeyPatch, state: dict[str, Any]) -> None:
    monkeypatch.setattr("catdroid.demo.recorder.subprocess.run", _make_fake_run(state))

    def fake_popen(cmd: Any, **kw: Any) -> _StubProc:
        proc = _StubProc()
        proc.poll = lambda: None  # type: ignore[attr-defined]
        proc.stdout = _FakeStdout("77\n")  # type: ignore[attr-defined]
        return proc

    monkeypatch.setattr("catdroid.demo.recorder.subprocess.Popen", fake_popen)
    monkeypatch.setattr(
        "catdroid.demo.recorder.select.select",
        lambda r, w, x, timeout=None: (list(r), [], []),
    )
    monkeypatch.setattr("catdroid.demo.recorder.shutil.which", lambda name: None)
    monkeypatch.setattr("catdroid.demo.recorder.time.sleep", lambda *a, **k: None)
    monkeypatch.setattr("catdroid.demo.runner.time.sleep", lambda *a, **k: None)


def test_f7_show_app_permissions_distinguishes_manifest_vs_os_auto_added(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("catdroid.demo.runner.time.sleep", lambda *a, **k: None)
    monkeypatch.setattr(
        "catdroid.demo.recorder.subprocess.run",
        _make_fake_run({"png_bytes": _make_png(4, 4, (240, 240, 240))}),
    )

    class _ManifestAdb(FakeAdb):
        def __init__(self, axml_bytes: bytes | None) -> None:
            super().__init__()
            self._axml_bytes = axml_bytes

        def pull_package_manifest_axml(self, pkg: str) -> bytes:
            if self._axml_bytes is None:
                raise RuntimeError("no apk")
            return self._axml_bytes

    only_internet_axml = compile_manifest(
        ManifestSpec(
            package_name="com.aerondight.headerattack",
            permissions=["android.permission.INTERNET"],
        )
    )
    with_contacts_axml = compile_manifest(
        ManifestSpec(
            package_name="com.aerondight.headerattack",
            permissions=["android.permission.INTERNET", "android.permission.READ_CONTACTS"],
        )
    )

    # 1. OS auto-added permission rejected when allow_os_auto_added=False (default)
    strict_step = {
        "steps": [
            {
                "op": "show_app_permissions",
                "package": "com.aerondight.headerattack",
                "allowed_permissions": ["android.permission.INTERNET"],
                "info_dwell_s": 0.0,
                "perm_dwell_s": 0.0,
                "check_black_screen": False,
            }
        ]
    }
    res_fail = run_demo_scenario(
        _ManifestAdb(only_internet_axml),
        strict_step,
        output_dir=tmp_path / "out1",
        no_record=True,
    )
    assert res_fail["outcome"] == "denied"
    det_fail = res_fail["data"]["steps"][0]["details"]
    assert det_fail["manifest_permissions"] == ["android.permission.INTERNET"]
    assert det_fail["os_auto_added_permissions"] == ["android.permission.ACCESS_LOCAL_NETWORK"]
    assert det_fail["unexpected_manifest_permissions"] == []
    assert det_fail["unexpected_os_auto_added_permissions"] == ["android.permission.ACCESS_LOCAL_NETWORK"]
    assert "allow_os_auto_added" in det_fail["reason"]

    # 2. allow_os_auto_added=True exempts ACCESS_LOCAL_NETWORK when APK manifest lacks it
    exempt_step = {
        "steps": [
            {
                "op": "show_app_permissions",
                "package": "com.aerondight.headerattack",
                "allowed_permissions": ["android.permission.INTERNET"],
                "allow_os_auto_added": True,
                "info_dwell_s": 0.0,
                "perm_dwell_s": 0.0,
                "check_black_screen": False,
            }
        ]
    }
    res_pass = run_demo_scenario(
        _ManifestAdb(only_internet_axml),
        exempt_step,
        output_dir=tmp_path / "out2",
        no_record=True,
    )
    assert res_pass["ok"] is True
    assert res_pass["data"]["passed"] is True
    assert res_pass["data"]["status"] == "passed"
    det_pass = res_pass["data"]["steps"][0]["details"]
    assert det_pass["exempted_os_auto_added_permissions"] == ["android.permission.ACCESS_LOCAL_NETWORK"]
    assert "allow_os_auto_added" in det_pass["note"]

    # 3. Extra manifest-declared permission STILL fails even with allow_os_auto_added=True
    res_manifest_fail = run_demo_scenario(
        _ManifestAdb(with_contacts_axml),
        exempt_step,
        output_dir=tmp_path / "out3",
        no_record=True,
    )
    assert res_manifest_fail["outcome"] == "denied"
    det_mfail = res_manifest_fail["data"]["steps"][0]["details"]
    assert det_mfail["unexpected_manifest_permissions"] == ["android.permission.READ_CONTACTS"]

    # 4. Fail-closed when APK manifest cannot be pulled
    res_unavail = run_demo_scenario(
        _ManifestAdb(None),
        exempt_step,
        output_dir=tmp_path / "out4",
        no_record=True,
    )
    assert res_unavail["outcome"] == "denied"
    assert "APK manifest unavailable" in res_unavail["data"]["steps"][0]["details"]["reason"]

    # 5. Scenario validation rejects non-bool allow_os_auto_added / strict
    errs = validate_scenario(
        {
            "strict": "yes",
            "steps": [
                {
                    "op": "show_app_permissions",
                    "package": "com.example.poc",
                    "allow_os_auto_added": "yes",
                }
            ],
        }
    )
    assert any("strict must be a boolean" in e for e in errs)
    assert any("allow_os_auto_added must be a boolean" in e for e in errs)


def test_b7_warnings_passed_with_warnings_and_strict_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("catdroid.demo.runner.time.sleep", lambda *a, **k: None)
    monkeypatch.setattr(
        "catdroid.demo.recorder.subprocess.run",
        _make_fake_run({"png_bytes": _make_png(8, 8, (0, 0, 0))}),
    )

    xml_without_open_or_home = """<?xml version="1.0" encoding="UTF-8"?>
<hierarchy>
  <node text="权限" class="android.widget.TextView" package="com.android.settings" bounds="[10,10][200,100]" clickable="true" />
</hierarchy>"""

    class _FallbackAdb(FakeAdb):
        def dump_ui_hierarchy(self) -> str:
            return xml_without_open_or_home

    adb = _FallbackAdb()
    app_info_scenario = {
        "steps": [
            {
                "op": "launch_from_app_info",
                "package": "com.aerondight.headerattack",
                "back_from_permissions": False,
                "dwell_s": 0.0,
            }
        ]
    }
    res_warn = run_demo_scenario(adb, app_info_scenario, output_dir=tmp_path / "w1", no_record=True)
    assert res_warn["ok"] is True
    assert res_warn["outcome"] == "allowed"
    assert res_warn["data"]["passed"] is True
    assert res_warn["data"]["status"] == "passed_with_warnings"
    assert any("launcher_fallback" in w for w in res_warn["data"]["warnings"])

    res_strict = run_demo_scenario(
        adb,
        app_info_scenario,
        output_dir=tmp_path / "w2",
        no_record=True,
        strict=True,
    )
    assert res_strict["outcome"] == "denied"
    assert res_strict["data"]["passed"] is False
    assert res_strict["data"]["status"] == "failed"
    assert "strict" in res_strict["data"]["errors"][0]

    home_scenario = {
        "strict": True,
        "steps": [
            {
                "op": "launch_from_home",
                "package": "com.aerondight.headerattack",
                "app_label": "HeaderAttack",
                "max_pages": 0,
                "dwell_s": 0.0,
            }
        ],
    }
    res_home_strict = run_demo_scenario(adb, home_scenario, output_dir=tmp_path / "w3", no_record=True)
    assert res_home_strict["outcome"] == "denied"
    assert "strict" in res_home_strict["data"]["errors"][0]

    # Black screen on show_app_permissions warns by default and fails in strict mode
    perm_scenario = {
        "steps": [
            {
                "op": "show_app_permissions",
                "package": "com.aerondight.headerattack",
                "info_dwell_s": 0.0,
                "perm_dwell_s": 0.0,
                "check_black_screen": True,
                "capture": "01_black",
            }
        ]
    }
    res_black_warn = run_demo_scenario(adb, perm_scenario, output_dir=tmp_path / "w4", no_record=True)
    assert res_black_warn["data"]["status"] == "passed_with_warnings"
    assert any("FLAG_SECURE" in w for w in res_black_warn["data"]["warnings"])

    res_black_strict = run_demo_scenario(
        adb, perm_scenario, output_dir=tmp_path / "w5", no_record=True, strict=True
    )
    assert res_black_strict["data"]["status"] == "failed"
    assert "strict" in res_black_strict["data"]["errors"][0]


def test_b7_cli_and_mcp_forward_strict(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from catdroid.cli.main import app as cli_app
    from catdroid.mcp import tools_campaign as tc

    path = _write_scenario(tmp_path, ACCEPTANCE_SCENARIO)
    r_dry = _cli().invoke(
        cli_app,
        ["demo", "run", "--scenario", str(path), "--dry-run", "--strict", "--json"],
    )
    assert r_dry.exit_code == 0, r_dry.output
    assert json.loads(r_dry.output)["data"]["strict"] is True

    calls: list[dict[str, Any]] = []

    class _FakeSess:
        def demo_run(self, scenario: Any, **kw: Any) -> dict[str, Any]:
            calls.append(kw)
            return {"ok": True, "outcome": "allowed", "data": {"passed": True, "status": "passed"}}

    monkeypatch.setattr("catdroid.mcp.server._session", lambda *a, **k: _FakeSess())
    res = tc.catdroid_campaign(action="demo_run", scenario=str(path), strict=True)
    assert res["ok"] is True
    assert calls[0]["strict"] is True


def test_f9_relative_paths_in_demo_trace_and_cwd_independent_black_check(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state: dict[str, Any] = {
        "cmds": [],
        "rm_cmds": [],
        "show_touches_puts": [],
        "orig_show_touches": "0",
        "png_bytes": _make_png(8, 8, (0, 0, 0)),
        "video_bytes": b"fake-mp4-content" * 100,
    }
    _setup_fake_recording(monkeypatch, state)

    other_cwd = tmp_path / "unrelated_cwd"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    scenario = {
        "steps": [
            {
                "op": "show_app_permissions",
                "package": "com.aerondight.headerattack",
                "info_dwell_s": 0.0,
                "perm_dwell_s": 0.0,
                "check_black_screen": True,
                "capture": "01_perms",
            },
            {"op": "capture_evidence", "name": "02_impact"},
        ]
    }
    out_dir = tmp_path / "demo-out"
    result = run_demo_scenario(FakeAdb(), scenario, output_dir=out_dir)
    assert result["ok"] is True
    trace = json.loads((out_dir / "demo-trace.json").read_text(encoding="utf-8"))

    # Paths inside output_dir are relative POSIX strings
    cap0 = trace["steps"][0]["capture"]
    assert cap0 == {"png": "01_perms.png", "xml": "01_perms.xml"}
    assert trace["steps"][1]["details"] == {"png": "02_impact.png", "xml": "02_impact.xml"}
    assert not trace["video"]["path"].startswith("/")
    assert (out_dir / trace["video"]["path"]).is_file()

    # Black check still succeeded even though CWD != output_dir and captured['png'] is relative
    assert trace["steps"][0]["details"]["black_screen"] is True
    assert trace["status"] == "passed_with_warnings"

    # Explicit video_path outside output_dir retains its external path
    outside_video = tmp_path / "external_videos" / "clip.mp4"
    result_ext = run_demo_scenario(
        FakeAdb(),
        {"steps": [{"op": "capture_evidence", "name": "01_shot"}]},
        output_dir=tmp_path / "demo-out-2",
        video_path=outside_video,
    )
    assert result_ext["data"]["video"]["path"] == str(outside_video.resolve())


def test_d3_schema_init_examples_and_mcp_demo_schema(tmp_path: Path) -> None:
    from catdroid.cli.main import app as cli_app
    from catdroid.mcp import tools_campaign as tc
    from catdroid.mcp.server import mcp_server

    schema = get_demo_schema()
    assert set(schema["ops"].keys()) == set(ALLOWED_OPS)
    assert validate_demo_scenario(default_demo_template())["ok"] is True

    example_path = Path(__file__).resolve().parents[2] / "examples" / "demo_scenario.json"
    assert example_path.is_file()
    assert validate_demo_scenario(example_path)["ok"] is True

    # CLI demo schema (JSON + human)
    r_json = _cli().invoke(cli_app, ["demo", "schema", "--json"])
    assert r_json.exit_code == 0, r_json.output
    payload = json.loads(r_json.output)
    assert payload["ok"] is True
    assert set(payload["data"]["ops"].keys()) == set(ALLOWED_OPS)

    r_text = _cli().invoke(cli_app, ["demo", "schema"])
    assert r_text.exit_code == 0, r_text.output
    assert "show_app_permissions" in r_text.output
    assert "allow_os_auto_added" in r_text.output

    # CLI demo init (stdout + --out + refusal without --force + --force overwrite)
    r_init_stdout = _cli().invoke(cli_app, ["demo", "init"])
    assert r_init_stdout.exit_code == 0, r_init_stdout.output
    parsed_stdout = json.loads(r_init_stdout.output)
    assert validate_demo_scenario(parsed_stdout)["ok"] is True

    out_file = tmp_path / "starter.json"
    r_init_out = _cli().invoke(cli_app, ["demo", "init", "--out", str(out_file), "--json"])
    assert r_init_out.exit_code == 0, r_init_out.output
    assert out_file.is_file()
    assert validate_demo_scenario(out_file)["ok"] is True

    r_exists = _cli().invoke(cli_app, ["demo", "init", "--out", str(out_file), "--json"])
    assert r_exists.exit_code == 1
    assert json.loads(r_exists.output)["error"]["code"] == "ERR_FILE_EXISTS"

    r_force = _cli().invoke(cli_app, ["demo", "init", "--out", str(out_file), "--force", "--json"])
    assert r_force.exit_code == 0

    # MCP action="demo_schema" & invariant 13 tools
    mcp_res = tc.catdroid_campaign(action="demo_schema")
    assert mcp_res["ok"] is True
    assert set(mcp_res["data"]["ops"].keys()) == set(ALLOWED_OPS)
    tools = asyncio.run(mcp_server.list_tools())
    assert len(tools) == 13


def test_b8_demo_runner_reports_err_unlock_failed_with_diagnostics(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("catdroid.demo.runner.time.sleep", lambda *a, **k: None)
    pin_file = tmp_path / "pin.txt"
    pin_file.write_text("4321\n", encoding="utf-8")

    adb = FakeAdb()
    adb.is_screen_locked = lambda: True  # type: ignore[method-assign]
    adb.unlock_device = lambda _p: {  # type: ignore[attr-defined]
        "attempted": True,
        "unlocked": False,
        "still_locked": True,
        "input_method": "digit_keyevents",
        "wakefulness": "awake",
        "keyguard_showing": True,
        "device_locked": True,
        "reason": "Device remained locked after digit_keyevents unlock attempt",
    }

    result = run_demo_scenario(
        adb,
        ACCEPTANCE_SCENARIO,
        output_dir=tmp_path / "demo-out",
        no_record=True,
        unlock_pin_file=pin_file,
    )
    assert result["outcome"] == "denied"
    assert result["error"]["code"] == "ERR_UNLOCK_FAILED"
    assert result["data"]["status"] == "blocked_unlock_failed"
    assert result["data"]["unlock"]["still_locked"] is True
    assert result["data"]["unlock"]["device_locked"] is True
    assert "4321" not in json.dumps(result)

    # Environment-blocked unlock failure reports outcome="environment_blocked" + ERR_ENVIRONMENT_BLOCKED
    adb.unlock_device = lambda _p: {  # type: ignore[attr-defined]
        "attempted": False,
        "unlocked": False,
        "still_locked": True,
        "environment_blocked": True,
        "blocker": "aod_or_dozing",
        "wakefulness": "dozing",
        "device_locked": True,
        "reason": "Device remained in wakefulness=dozing",
        "next_steps": ["Uncover proximity sensor."],
    }
    res_env = run_demo_scenario(
        adb,
        ACCEPTANCE_SCENARIO,
        output_dir=tmp_path / "demo-out-env",
        no_record=True,
        unlock_pin_file=pin_file,
    )
    assert res_env["outcome"] == "environment_blocked"
    assert res_env["error"]["code"] == "ERR_ENVIRONMENT_BLOCKED"
    assert res_env["data"]["status"] == "blocked_environment"
    assert res_env["data"]["unlock"]["blocker"] == "aod_or_dozing"

