"""Real-device end-to-end acceptance test suite for CatDroid (scenarios S1-S5).

Exists separately from unit tests so humans, CI, and AI agents can verify every core
real-device journey (lifecycle/mutable slots/custom android:process, recon/IPC/sink-bait/observe,
Binder/in-memory DEX sessions, zero-reinstall permissions/leases/campaigns, and MCP 2.0 stdio
JSON-RPC) with one repeatable command without slowing down or breaking offline ``pytest``.

Run on a connected device or emulator:
    cd cli && CATDROID_E2E_SERIAL=<serial> uv run pytest -m e2e -v

Optional environment variables:
    CATDROID_E2E_ALLOW_STORAGE_THRESHOLD=1
        On low-free-space VMs/emulators, temporarily lower global
        ``sys_storage_threshold_percentage`` to 1 and restore its previous value in ``finally:``.
"""

from __future__ import annotations

import json
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.e2e

AGENT_PKG_PREFIX = "dev.catdroid.agent"
DEFAULT_PKG = "dev.catdroid.agent"
SLOT_PKG = "dev.catdroid.agent.slot"
PERMBOX_PKG = "dev.catdroid.agent.permbox"
CUSTOM_PROC_GLOBAL = "com.catdroid.e2eproc"
CUSTOM_PROC_PRIVATE = ":worker"
DEX_SESSION_NAME = "e2e_s3"
DEX_CLASS_NAME = "dev.catdroid.e2e.E2eSessionProbe"

EXPECTED_MCP_TOOLS = 16
EXPECTED_MCP_RESOURCES = {
    "catdroid://devices",
    "catdroid://presets",
    "catdroid://probes",
}

_DEX_SESSION_PROBE_JAVA = f"""package dev.catdroid.e2e;

import android.app.ActivityManager;
import android.content.Context;
import android.os.Process;
import java.util.List;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

public final class E2eSessionProbe {{
    private static int sCounter = 0;

    private E2eSessionProbe() {{
    }}

    public static JSONObject run(Context ctx, JSONObject args) throws JSONException {{
        sCounter += 1;
        int myPid = Process.myPid();
        String myProcessName = "";
        JSONArray procNames = new JSONArray();
        ActivityManager am = (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null) {{
            List<ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
            if (procs != null) {{
                for (ActivityManager.RunningAppProcessInfo info : procs) {{
                    if (info.processName != null) {{
                        procNames.put(info.processName);
                        if (info.pid == myPid) {{
                            myProcessName = info.processName;
                        }}
                    }}
                }}
            }}
        }}
        JSONObject out = new JSONObject();
        out.put("counter", sCounter);
        out.put("pid", myPid);
        out.put("package_name", ctx.getPackageName());
        out.put("process_name", myProcessName);
        out.put("process_names", procNames);
        out.put("tag", args != null ? args.optString("tag", "") : "");
        return out;
    }}
}}
"""


def _parse_data_df_low(df_output: str) -> bool:
    """Return True when ``df -k /data`` reports low free space (< 1 GiB or >= 85% used)."""
    lines = [line.strip() for line in df_output.splitlines() if line.strip()]
    if len(lines) < 2:
        return True
    tokens = " ".join(lines[1:]).split()
    for idx, tok in enumerate(tokens):
        if tok.endswith("%") and tok[:-1].isdigit() and idx >= 1:
            used_pct = int(tok[:-1])
            avail_kb = int(tokens[idx - 1]) if tokens[idx - 1].isdigit() else 0
            return used_pct >= 85 or avail_kb < 1_048_576
    return True


class _McpStdioClient:
    """Minimal JSON-RPC 2.0 stdio client that strictly forbids non-JSON bytes on stdout."""

    def __init__(self, env: dict[str, str], cwd: Path, *, timeout_s: float = 120.0) -> None:
        self._env = env
        self._cwd = cwd
        self._timeout_s = timeout_s
        self._next_id = 1
        self._proc: subprocess.Popen[str] | None = None
        self.last_wire_bytes = 0

    def __enter__(self) -> _McpStdioClient:
        self._proc = subprocess.Popen(
            [sys.executable, "-m", "catdroid.cli.main", "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=self._env,
            cwd=str(self._cwd),
        )
        init_res = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "catdroid-e2e", "version": "1"},
            },
        )
        assert init_res["serverInfo"]["name"] == "catdroid"
        assert init_res.get("protocolVersion")
        self.notify("notifications/initialized")
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        proc = self._proc
        if proc is None:
            return
        stderr = ""
        try:
            if proc.stdin is not None and not proc.stdin.closed:
                proc.stdin.close()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
            if proc.stderr is not None:
                stderr = proc.stderr.read()
        finally:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
        if exc_type is None:
            assert proc.returncode == 0, f"catdroid mcp exited {proc.returncode}:\n{stderr[-2000:]}"

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        frame: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            frame["params"] = params
        self._proc.stdin.write(json.dumps(frame) + "\n")
        self._proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self._proc is not None
        assert self._proc.stdin is not None and self._proc.stdout is not None
        req_id = self._next_id
        self._next_id += 1
        frame: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            frame["params"] = params
        self._proc.stdin.write(json.dumps(frame) + "\n")
        self._proc.stdin.flush()

        ready, _, _ = select.select([self._proc.stdout], [], [], self._timeout_s)
        if not ready:
            stderr = self._proc.stderr.read() if self._proc.stderr is not None else ""
            raise AssertionError(
                f"Timed out waiting for MCP response to {method!r}; stderr:\n{stderr[-2000:]}"
            )
        line = self._proc.stdout.readline()
        assert line != "", f"catdroid mcp closed stdout before answering {method!r}"
        self.last_wire_bytes = len(line.encode("utf-8"))
        stripped = line.strip()
        assert stripped, f"Unexpected empty line on MCP stdout before answering {method!r}"
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise AssertionError(f"Non-JSON bytes on MCP stdout: {line!r}") from exc
        assert isinstance(msg, dict), f"Expected JSON object on MCP stdout, got: {msg!r}"
        assert msg.get("id") == req_id, f"Mismatched JSON-RPC id: expected {req_id}, got {msg!r}"
        assert "error" not in msg, f"JSON-RPC error for {method!r}: {msg['error']!r}"
        return msg["result"]

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        result = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        assert result.get("isError") is not True, f"MCP tool {name} returned isError: {result!r}"
        assert "structuredContent" not in result, f"Duplicate structuredContent in {name}"
        assert "structured_content" not in result, f"Duplicate structured_content in {name}"
        content = result.get("content") or []
        assert len(content) == 1, f"Expected single text block from {name}, got {len(content)}"
        return json.loads(content[0]["text"])


class E2eSandbox:
    """Isolated per-session host config and device cleanup controller for real-device e2e tests."""

    def __init__(self, serial: str, adb_bin: str, sandbox_dir: Path) -> None:
        self.serial = serial
        self.adb_bin = adb_bin
        self.sandbox_dir = sandbox_dir
        self.cwd = Path(__file__).resolve().parents[1]

        xdg_dir = sandbox_dir / "xdg_config"
        xdg_cache_dir = sandbox_dir / "xdg_cache"
        xdg_dir.mkdir(parents=True, exist_ok=True)
        xdg_cache_dir.mkdir(parents=True, exist_ok=True)
        self.env = os.environ.copy()
        # Keep every state/cache/lease/guard file inside the session sandbox, never ~/.config or ~/.cache.
        self.env["XDG_CONFIG_HOME"] = str(xdg_dir)
        self.env["XDG_CACHE_HOME"] = str(xdg_cache_dir)
        self.env["CATDROID_PERM_LEASE_FILE"] = str(sandbox_dir / "perm_leases.json")
        self.env["CATDROID_INSTALL_GUARD_FILE"] = str(sandbox_dir / "install_auth_cooldown.json")
        self.env["CATDROID_SERIAL"] = serial
        self.env["LC_ALL"] = "C"

        self.preexisting_pkgs = self.list_agent_packages()
        self.created_pkgs: set[str] = set()
        self._saved_storage_threshold: str | None = None
        self._changed_storage_threshold = False

    def adb_run(self, *args: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.adb_bin, "-s", self.serial, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def adb_shell(self, cmd: str, *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        return self.adb_run("shell", cmd, timeout=timeout)

    def list_agent_packages(self) -> set[str]:
        proc = self.adb_shell(f"pm list packages {AGENT_PKG_PREFIX}")
        pkgs: set[str] = set()
        for line in proc.stdout.splitlines():
            line = line.strip()
            if line.startswith("package:"):
                pkg = line.removeprefix("package:").strip()
                if pkg == AGENT_PKG_PREFIX or pkg.startswith(f"{AGENT_PKG_PREFIX}."):
                    pkgs.add(pkg)
        return pkgs

    def last_update_time(self, pkg: str) -> str | None:
        proc = self.adb_shell(f"dumpsys package {pkg}")
        match = re.search(r"lastUpdateTime=(.+)", proc.stdout)
        return match.group(1).strip() if match else None

    def ps_process_names(self) -> set[str]:
        proc = self.adb_shell("ps -A")
        names: set[str] = set()
        for line in proc.stdout.splitlines()[1:]:
            parts = line.split()
            if parts:
                names.add(parts[-1])
        return names

    def list_forwards_for_packages(self, pkgs: set[str]) -> list[tuple[str, str]]:
        proc = self.adb_run("forward", "--list", timeout=15.0)
        targets = {f"localabstract:catdroid_{pkg}" for pkg in pkgs}
        matched: list[tuple[str, str]] = []
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == self.serial and parts[2] in targets:
                matched.append((parts[1], parts[2]))
        return matched

    def remove_forwards_for_packages(self, pkgs: set[str]) -> None:
        for local, _remote in self.list_forwards_for_packages(pkgs):
            self.adb_run("forward", "--remove", local, timeout=10.0)

    def maybe_adjust_storage_threshold(self) -> None:
        if self.env.get("CATDROID_E2E_ALLOW_STORAGE_THRESHOLD") != "1":
            return
        df_proc = self.adb_shell("df -k /data")
        if not _parse_data_df_low(df_proc.stdout):
            return
        cur_proc = self.adb_shell("settings get global sys_storage_threshold_percentage")
        cur_val = cur_proc.stdout.strip()
        if cur_val == "1":
            return
        self._saved_storage_threshold = cur_val
        put_proc = self.adb_shell("settings put global sys_storage_threshold_percentage 1")
        if put_proc.returncode == 0:
            self._changed_storage_threshold = True

    def run_cli(
        self,
        *args: str,
        timeout: float = 120.0,
        allow_nonzero: bool = False,
    ) -> dict[str, Any]:
        proc = subprocess.run(
            [sys.executable, "-m", "catdroid.cli.main", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=self.env,
            cwd=str(self.cwd),
            timeout=timeout,
            check=False,
        )
        stdout = proc.stdout.strip()
        if not stdout:
            raise AssertionError(
                f"catdroid {' '.join(args)} produced empty stdout (rc={proc.returncode}); "
                f"stderr:\n{proc.stderr[-2000:]}"
            )
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise AssertionError(
                f"catdroid {' '.join(args)} emitted non-JSON stdout (rc={proc.returncode}):\n"
                f"{stdout[:1000]}\nstderr:\n{proc.stderr[-1000:]}"
            ) from exc
        if not allow_nonzero and proc.returncode != 0:
            raise AssertionError(
                f"catdroid {' '.join(args)} exited {proc.returncode}:\n"
                f"{json.dumps(payload, indent=2)[:2000]}\nstderr:\n{proc.stderr[-1000:]}"
            )
        return payload

    def spawn(self, *args: str, timeout: float = 120.0) -> dict[str, Any]:
        res = self.run_cli("spawn", *args, "--json", timeout=timeout)
        pkg = res.get("package_name") or (res.get("data") or {}).get("package_name")
        if isinstance(pkg, str) and pkg and pkg not in self.preexisting_pkgs:
            self.created_pkgs.add(pkg)
        return res

    def mcp_client(self, *, timeout_s: float = 120.0) -> _McpStdioClient:
        return _McpStdioClient(self.env, self.cwd, timeout_s=timeout_s)

    def cleanup(self) -> None:
        # Remove only packages created by this session (never touch pre-existing user probes).
        try:
            current_pkgs = self.list_agent_packages()
        except Exception:
            current_pkgs = set()
        to_remove = (self.created_pkgs | (current_pkgs - self.preexisting_pkgs)) - self.preexisting_pkgs
        for pkg in sorted(to_remove):
            try:
                self.adb_run("uninstall", pkg, timeout=30.0)
            except Exception:
                pass
        if to_remove:
            try:
                self.remove_forwards_for_packages(to_remove)
            except Exception:
                pass
        if self._changed_storage_threshold:
            try:
                prev = (self._saved_storage_threshold or "").strip()
                if not prev or prev.lower() == "null":
                    self.adb_shell("settings delete global sys_storage_threshold_percentage")
                else:
                    self.adb_shell(f"settings put global sys_storage_threshold_percentage {prev}")
            except Exception:
                pass
        shutil.rmtree(self.sandbox_dir, ignore_errors=True)


@pytest.fixture(scope="module")
def e2e_sandbox() -> Iterator[E2eSandbox]:
    """Provide an isolated real-device acceptance sandbox, skipping cleanly without a serial."""
    serial = (os.environ.get("CATDROID_E2E_SERIAL") or "").strip()
    if not serial:
        pytest.skip("CATDROID_E2E_SERIAL is unset; skipping real-device e2e acceptance tests")
    adb_bin = shutil.which("adb")
    if not adb_bin:
        pytest.skip("adb not found on PATH; skipping real-device e2e acceptance tests")

    sandbox_dir = Path(tempfile.mkdtemp(prefix="catdroid_e2e_"))
    sandbox = E2eSandbox(serial=serial, adb_bin=adb_bin, sandbox_dir=sandbox_dir)
    try:
        sandbox.maybe_adjust_storage_threshold()
        yield sandbox
    finally:
        sandbox.cleanup()


def test_s1_lifecycle_reuse_process_and_mutable_slot(e2e_sandbox: E2eSandbox) -> None:
    """S1: doctor, devices, baseline default + mutable slot morphing, Reuse-First, reconcile, despawn."""
    doctor = e2e_sandbox.run_cli("doctor", "--json")
    assert doctor["ok"] is True
    assert 0 < doctor["agent_dex_bytes"] <= 200_000

    devices = e2e_sandbox.run_cli("devices", "--json")
    assert devices["ok"] is True
    assert devices["data"]["serial_filter"] == e2e_sandbox.serial
    assert any(d.get("serial") == e2e_sandbox.serial for d in devices["data"]["devices"])

    base = e2e_sandbox.spawn("--alias", "default", "--force-reinstall")
    assert base["ok"] is True
    assert base["package_name"] == DEFAULT_PKG
    base_updated_before = e2e_sandbox.last_update_time(DEFAULT_PKG)
    assert base_updated_before

    try:
        # Force a dedicated slot package so Reuse-First does not alias it onto protected default.
        slot = e2e_sandbox.spawn("--alias", "slot", "--mutable-slot", "--force-reinstall")
        assert slot["ok"] is True
        assert slot["package_name"] == SLOT_PKG
        assert slot["data"]["mutable_slot"] is True

        # Morph slot in place to a global custom android:process name.
        morphed_global = e2e_sandbox.spawn(
            "--alias", "e2e_proc", "--process", CUSTOM_PROC_GLOBAL
        )
        assert morphed_global["ok"] is True
        assert morphed_global["replaced_slot"] is True
        assert morphed_global["package_name"] == SLOT_PKG
        assert morphed_global["probe_ping"]["process_name"] == CUSTOM_PROC_GLOBAL

        env_global = e2e_sandbox.run_cli("env", "--alias", "e2e_proc", "--json")
        assert env_global["ok"] is True
        assert env_global["data"]["process_name"] == CUSTOM_PROC_GLOBAL
        assert CUSTOM_PROC_GLOBAL in e2e_sandbox.ps_process_names()

        # Repeating the same request must reuse the live probe with zero reinstall.
        repeated = e2e_sandbox.spawn("--alias", "e2e_proc", "--process", CUSTOM_PROC_GLOBAL)
        assert repeated["ok"] is True
        assert repeated["reused"] is True
        assert repeated["replaced_slot"] is False
        assert repeated["package_name"] == SLOT_PKG

        # Morph slot in place to target_sdk=35 with a custom activity intent-filter.
        filter_spec = "action=dev.catdroid.E2E_FILTER,scheme=catdroide2e,host=open"
        morphed_35 = e2e_sandbox.spawn(
            "--alias", "e2e_sdk35", "--target-sdk", "35", "--activity-filter", filter_spec
        )
        assert morphed_35["ok"] is True
        assert morphed_35["replaced_slot"] is True
        assert morphed_35["package_name"] == SLOT_PKG
        assert morphed_35["data"]["target_sdk"] == 35

        resolved = e2e_sandbox.run_cli(
            "vis",
            "resolve",
            "--alias",
            "e2e_sdk35",
            "--action",
            "dev.catdroid.E2E_FILTER",
            "--data-uri",
            "catdroide2e://open",
            "--json",
        )
        assert resolved["ok"] is True
        assert resolved["data"]["default_component"] == f"{SLOT_PKG}/dev.catdroid.agent.sink.ProbeActivity"

        # Morph slot back to target_sdk=29 with a private :worker process suffix.
        expected_worker_proc = f"{SLOT_PKG}{CUSTOM_PROC_PRIVATE}"
        morphed_worker = e2e_sandbox.spawn(
            "--alias", "e2e_worker", "--target-sdk", "29", "--process", CUSTOM_PROC_PRIVATE
        )
        assert morphed_worker["ok"] is True
        assert morphed_worker["replaced_slot"] is True
        assert morphed_worker["package_name"] == SLOT_PKG
        assert morphed_worker["data"]["target_sdk"] == 29
        assert morphed_worker["probe_ping"]["process_name"] == expected_worker_proc

        env_worker = e2e_sandbox.run_cli("env", "--alias", "e2e_worker", "--json")
        assert env_worker["ok"] is True
        assert env_worker["data"]["process_name"] == expected_worker_proc
        assert expected_worker_proc in e2e_sandbox.ps_process_names()

        # Baseline default probe must never have been replaced or modified.
        base_env = e2e_sandbox.run_cli("env", "--alias", "default", "--json")
        assert base_env["ok"] is True
        assert base_env["data"]["package_name"] == DEFAULT_PKG
        assert base_env["data"]["target_sdk"] == 29
        assert base_env["data"]["process_name"] == DEFAULT_PKG
        assert e2e_sandbox.last_update_time(DEFAULT_PKG) == base_updated_before

        rec = e2e_sandbox.run_cli("reconcile", "--json")
        assert rec["ok"] is True
        probe_pkgs = {p.get("package_name") for p in rec["data"]["probes"]}
        assert {DEFAULT_PKG, SLOT_PKG} <= probe_pkgs

        # Despawning a borrowing alias must keep the mutable slot anchor installed.
        despawn_borrower = e2e_sandbox.run_cli("despawn", "--alias", "e2e_worker", "--json")
        assert despawn_borrower["ok"] is True
        assert despawn_borrower["data"]["uninstalled"] is False
        assert despawn_borrower["data"]["skipped_shared_probe"] is True
        assert despawn_borrower["data"]["remaining_aliases"] == ["slot"]
        assert SLOT_PKG in e2e_sandbox.list_agent_packages()

        # P0-3 live check: deleting state.json and reconciling must recover android:process so Reuse-First hits.
        state_file = Path(e2e_sandbox.env["XDG_CONFIG_HOME"]) / "catdroid" / "state.json"
        state_file.unlink(missing_ok=True)
        reconciled = e2e_sandbox.run_cli("reconcile", "--json")
        assert reconciled["ok"] is True
        slot_probe = next(
            p for p in reconciled["data"]["probes"] if p.get("package_name") == SLOT_PKG
        )
        assert slot_probe["process_name"] == CUSTOM_PROC_PRIVATE
        reused_w2 = e2e_sandbox.spawn("--alias", "e2e_w2", "--process", CUSTOM_PROC_PRIVATE)
        assert reused_w2["ok"] is True
        assert reused_w2["reused"] is True
        assert reused_w2["package_name"] == SLOT_PKG

        # Despawning the slot anchor itself uninstalls the slot package and clears its forwards.
        despawn_slot = e2e_sandbox.run_cli("despawn", "--alias", "slot", "--json")
        assert despawn_slot["ok"] is True
        assert despawn_slot["data"]["uninstalled"] is True
        assert SLOT_PKG not in e2e_sandbox.list_agent_packages()
        assert e2e_sandbox.list_forwards_for_packages({SLOT_PKG}) == []
    finally:
        e2e_sandbox.run_cli("despawn", "--alias", "default", "--json", allow_nonzero=True)
        e2e_sandbox.adb_run("uninstall", SLOT_PKG, timeout=30.0)
        e2e_sandbox.remove_forwards_for_packages({DEFAULT_PKG, SLOT_PKG})

    assert DEFAULT_PKG not in e2e_sandbox.list_agent_packages()
    assert e2e_sandbox.list_forwards_for_packages({DEFAULT_PKG, SLOT_PKG}) == []


def test_s2_recon_surface_ipc_sink_bait_and_observe(e2e_sandbox: E2eSandbox) -> None:
    """S2: env, vis packages/package/resolve, surface, fs, broadcast, bait/provider/sink, --observe."""
    spawn_res = e2e_sandbox.spawn("--alias", "default")
    assert spawn_res["ok"] is True
    probe_pkg = spawn_res["package_name"]

    env_res = e2e_sandbox.run_cli("env", "--alias", "default", "--json")
    assert env_res["ok"] is True
    assert env_res["outcome"] == "allowed"
    assert env_res["data"]["package_name"] == probe_pkg
    assert env_res["data"]["uid"] > 0
    assert env_res["data"]["pid"] > 0
    assert env_res["data"]["selinux_context"]

    vis_pkgs = e2e_sandbox.run_cli(
        "vis", "packages", "--alias", "default", "--filter", "catdroid", "--json"
    )
    assert vis_pkgs["ok"] is True
    assert any(p.get("package_name") == probe_pkg for p in vis_pkgs["data"]["packages"])

    vis_pkg = e2e_sandbox.run_cli("vis", "package", "--alias", "default", probe_pkg, "--json")
    assert vis_pkg["ok"] is True
    assert vis_pkg["outcome"] == "allowed"

    vis_resolve = e2e_sandbox.run_cli(
        "vis",
        "resolve",
        "--alias",
        "default",
        "--kind",
        "activity",
        "--component",
        f"{probe_pkg}/dev.catdroid.agent.TrampolineActivity",
        "--json",
    )
    assert vis_resolve["ok"] is True
    assert vis_resolve["data"]["count"] >= 1

    surface = e2e_sandbox.run_cli("surface", "--alias", "default", probe_pkg, "--json")
    assert surface["ok"] is True
    assert surface["data"]["exists_on_device"] is True

    # R2-C2: surface manifest AXML pull populates the cross-process disk cache under XDG_CACHE_HOME.
    settings_surf = e2e_sandbox.run_cli(
        "surface", "--alias", "default", "com.android.settings", "--json"
    )
    assert settings_surf["ok"] is True
    manifest_cache = Path(e2e_sandbox.env["XDG_CACHE_HOME"]) / "catdroid" / "manifests"
    assert any(manifest_cache.glob("*.axml"))

    # R2-C4: scheme-only intent-filters synthesize sample deep-link URIs.
    deeplinks = e2e_sandbox.run_cli(
        "vis", "deeplinks", "--alias", "default", "com.android.settings", "--limit", "5", "--json"
    )
    assert deeplinks["ok"] is True
    assert "skipped_without_authority" in deeplinks["data"]
    assert len(deeplinks["data"]["results"]) > 0

    fs_res = e2e_sandbox.run_cli(
        "fs", "--alias", "default", env_res["data"]["files_dir"], "/system/build.prop", "--json"
    )
    assert fs_res["ok"] is True
    assert fs_res["data"]["count"] == 2

    try:
        bait = e2e_sandbox.run_cli(
            "bait",
            "provider",
            "--alias",
            "default",
            "--path",
            "e2e",
            "--column",
            "_id",
            "--column",
            "val",
            "--rows-json",
            '[{"_id":"1","val":"e2e-ok"}]',
            "--text",
            "e2e-payload",
            "--json",
        )
        assert bait["ok"] is True

        query = e2e_sandbox.run_cli(
            "provider",
            "query",
            f"content://{probe_pkg}.catdroid.sink/e2e",
            "--alias",
            "default",
            "--observe",
            "--observe-delay-ms",
            "300",
            "--observe-filter",
            "CatDroidAgent",
            "--json",
        )
        assert query["ok"] is True
        assert query["outcome"] == "allowed"
        assert query["data"]["rows"][0]["val"] == "e2e-ok"
        obs = query["observation"]
        assert "logcat_matched_lines" in obs
        assert "logcat_truncated" in obs
        assert "logcat_filter_hits" in obs
        assert obs["observe_delay_ms"] == 300
        assert obs["observe_filters"] == ["CatDroidAgent"]

        bcast = e2e_sandbox.run_cli(
            "broadcast",
            "send",
            "--alias",
            "default",
            "--action",
            "dev.catdroid.E2E_PING",
            "--component",
            f"{probe_pkg}/dev.catdroid.agent.sink.ProbeReceiver",
            "--extra",
            "msg=s:hello",
            "--json",
        )
        assert bcast["ok"] is True

        sink = e2e_sandbox.run_cli("sink", "events", "--alias", "default", "--limit", "20", "--json")
        assert sink["ok"] is True
        assert sink["data"]["count"] >= 1
        assert len(sink["data"]["events"]) >= 1
    finally:
        e2e_sandbox.run_cli("bait", "clear", "--alias", "default", "--json", allow_nonzero=True)
        e2e_sandbox.run_cli("sink", "clear", "--alias", "default", "--json", allow_nonzero=True)


def test_s3_binder_and_in_memory_dex_sessions(e2e_sandbox: E2eSandbox) -> None:
    """S3: binder list/ping, dex run verifying custom processName, persistent --session, status/reset."""
    spawn_res = e2e_sandbox.spawn("--alias", "e2e_s3", "--process", CUSTOM_PROC_GLOBAL)
    assert spawn_res["ok"] is True
    probe_pkg = spawn_res["package_name"]

    java_path = e2e_sandbox.sandbox_dir / "E2eSessionProbe.java"
    java_path.write_text(_DEX_SESSION_PROBE_JAVA, encoding="utf-8")

    try:
        blist = e2e_sandbox.run_cli("binder", "list", "--alias", "e2e_s3", "--limit", "50", "--json")
        assert blist["ok"] is True
        assert blist["data"]["count"] > 0

        bping = e2e_sandbox.run_cli(
            "binder", "ping", "--alias", "e2e_s3", "--service", "activity", "--json"
        )
        assert bping["ok"] is True
        assert bping["data"]["alive"] is True
        assert bping["data"]["interface_descriptor"]

        run1 = e2e_sandbox.run_cli(
            "dex",
            "run",
            "--alias",
            "e2e_s3",
            "--file",
            str(java_path),
            "--class",
            DEX_CLASS_NAME,
            "--session",
            DEX_SESSION_NAME,
            "--arg",
            "tag=s:call1",
            "--timeout",
            "30",
            "--json",
        )
        assert run1["ok"] is True
        assert run1["data"]["session_reused"] is False
        val1 = run1["data"]["value"]
        assert val1["counter"] == 1
        assert val1["process_name"] == CUSTOM_PROC_GLOBAL
        assert CUSTOM_PROC_GLOBAL in val1["process_names"]

        run2 = e2e_sandbox.run_cli(
            "dex",
            "run",
            "--alias",
            "e2e_s3",
            "--session",
            DEX_SESSION_NAME,
            "--class",
            DEX_CLASS_NAME,
            "--arg",
            "tag=s:call2",
            "--timeout",
            "30",
            "--json",
        )
        assert run2["ok"] is True
        assert run2["data"]["session_reused"] is True
        val2 = run2["data"]["value"]
        assert val2["counter"] == 2
        assert val2["tag"] == "call2"

        status = e2e_sandbox.run_cli(
            "dex", "status", "--alias", "e2e_s3", "--session", DEX_SESSION_NAME, "--json"
        )
        assert status["ok"] is True
        assert status["data"]["session_count"] == 1
        assert status["data"]["sessions"][0]["name"] == DEX_SESSION_NAME
        assert status["data"]["sessions"][0]["invoke_count"] == 2

        reset = e2e_sandbox.run_cli(
            "dex",
            "reset",
            "--alias",
            "e2e_s3",
            "--session",
            DEX_SESSION_NAME,
            "--clear-state",
            "--interrupt-all",
            "--json",
        )
        assert reset["ok"] is True
        assert reset["data"]["removed_sessions"] == 1
        assert reset["data"]["remaining_sessions"] == 0
    finally:
        e2e_sandbox.run_cli("despawn", "--alias", "e2e_s3", "--json", allow_nonzero=True)
        e2e_sandbox.remove_forwards_for_packages({probe_pkg})


def test_s4_zero_reinstall_permissions_leases_and_campaign(e2e_sandbox: E2eSandbox) -> None:
    """S4: perm presets/scan/status/lease lifecycle/reset + MCP campaign batch/sweep/report."""
    presets = e2e_sandbox.run_cli("perm", "presets", "--json")
    assert presets["ok"] is True
    assert presets["data"]["count"] > 0
    assert "permbox" in presets["data"]["presets"]

    scan_normal = e2e_sandbox.run_cli("perm", "scan-normal", "--json")
    assert scan_normal["ok"] is True
    assert scan_normal["data"]["count"] > 0
    assert isinstance(scan_normal["data"]["permissions"], list)

    spawn_res = e2e_sandbox.spawn(
        "--alias", "permbox", "--perm-preset", "permbox", "--reuse-slot", "never"
    )
    assert spawn_res["ok"] is True
    assert spawn_res["package_name"] == PERMBOX_PKG

    lease_id: str | None = None
    try:
        status = e2e_sandbox.run_cli("perm", "status", "--alias", "permbox", "--json")
        assert status["ok"] is True
        assert "android.permission.CAMERA" in status["data"]["declared"]

        acq = e2e_sandbox.run_cli(
            "perm",
            "lease",
            "acquire",
            "CAMERA",
            "--ttl",
            "120",
            "--owner",
            "e2e",
            "--reason",
            "acceptance",
            "--alias",
            "permbox",
            "--json",
        )
        assert acq["ok"] is True
        assert acq["outcome"] == "allowed"
        lease_id = acq["data"]["lease_id"]
        assert lease_id
        assert "android.permission.CAMERA" in acq["data"]["granted"]

        listed = e2e_sandbox.run_cli("perm", "lease", "list", "--alias", "permbox", "--json")
        assert listed["ok"] is True
        assert listed["data"]["active_lease_count"] >= 1
        assert lease_id in {item["lease_id"] for item in listed["data"]["leases"]}

        renewed = e2e_sandbox.run_cli(
            "perm", "lease", "renew", lease_id, "--ttl", "180", "--alias", "permbox", "--json"
        )
        assert renewed["ok"] is True
        assert renewed["data"]["lease_id"] == lease_id
        assert renewed["data"]["ttl_s"] == 180.0

        released = e2e_sandbox.run_cli(
            "perm", "lease", "release", lease_id, "--alias", "permbox", "--json"
        )
        assert released["ok"] is True
        assert released["data"]["released"] is True
        assert released["data"]["environment_clean"] is True
        assert released["data"]["active_lease_count"] == 0
        lease_id = None

        # R2-C1: default (user_id=None) and --user 0 share lease scope and refcounting.
        acq_default = e2e_sandbox.run_cli(
            "perm", "lease", "acquire", "CAMERA", "--ttl", "120", "--alias", "permbox", "--json"
        )
        assert acq_default["ok"] is True
        lid_default = acq_default["data"]["lease_id"]
        lease_id = lid_default
        acq_u0 = e2e_sandbox.run_cli(
            "perm",
            "lease",
            "acquire",
            "CAMERA",
            "--ttl",
            "120",
            "--user",
            "0",
            "--alias",
            "permbox",
            "--json",
        )
        assert acq_u0["ok"] is True
        lid_u0 = acq_u0["data"]["lease_id"]
        rel_first = e2e_sandbox.run_cli(
            "perm", "lease", "release", lid_default, "--alias", "permbox", "--json"
        )
        assert rel_first["ok"] is True
        assert "android.permission.CAMERA" in rel_first["data"]["still_held_by_other_leases"]
        assert "android.permission.CAMERA" in rel_first["data"]["granted"]
        assert rel_first["data"]["active_lease_count"] == 1
        lease_id = lid_u0
        rel_second = e2e_sandbox.run_cli(
            "perm", "lease", "release", lid_u0, "--user", "0", "--alias", "permbox", "--json"
        )
        assert rel_second["ok"] is True
        assert rel_second["data"]["environment_clean"] is True
        assert rel_second["data"]["active_lease_count"] == 0
        assert "android.permission.CAMERA" not in rel_second["data"]["granted"]
        lease_id = None

        reset_res = e2e_sandbox.run_cli("perm", "reset", "--alias", "permbox", "--json")
        assert reset_res["ok"] is True
        assert reset_res["data"]["environment_clean"] is True

        report_dir = e2e_sandbox.sandbox_dir / "s4_report"
        with e2e_sandbox.mcp_client() as client:
            batch = client.call_tool(
                "catdroid_campaign",
                {
                    "action": "batch",
                    "alias": "permbox",
                    "ops": [
                        {"op": "ping", "params": {}},
                        {"op": "env.info", "params": {}},
                    ],
                },
            )
            assert batch["ok"] is True
            assert batch["count"] == 2
            assert batch["stopped_early"] is False
            assert all(item["ok"] is True for item in batch["results"])

            sweep = client.call_tool(
                "catdroid_campaign",
                {
                    "action": "sweep",
                    "alias": "permbox",
                    "target_pkg": PERMBOX_PKG,
                    "limit": 10,
                },
            )
            assert sweep["ok"] is True
            assert sweep["data"]["total_probed"] >= 1

            report = client.call_tool(
                "catdroid_campaign",
                {
                    "action": "report",
                    "alias": "permbox",
                    "target_pkg": PERMBOX_PKG,
                    "out_dir": str(report_dir),
                    "include_sweep": True,
                    "limit": 10,
                },
            )
            assert report["ok"] is True
            ev_path = Path(report["data"]["evidence_path"])
            md_path = Path(report["data"]["report_path"])
            assert ev_path.is_file() and ev_path.stat().st_size > 0
            assert md_path.is_file() and md_path.stat().st_size > 0
            evidence = json.loads(ev_path.read_text(encoding="utf-8"))
            assert {"env", "surface", "sweep", "sink"} <= set(evidence.keys())
    finally:
        if lease_id is not None:
            e2e_sandbox.run_cli(
                "perm", "lease", "release", "--all", "--alias", "permbox", "--json", allow_nonzero=True
            )
        e2e_sandbox.run_cli("despawn", "--alias", "permbox", "--json", allow_nonzero=True)
        e2e_sandbox.remove_forwards_for_packages({PERMBOX_PKG})


def _surface_activity_names(payload: dict[str, Any]) -> set[str]:
    """Extract activity names from a ``catdroid_recon(mode='surface')`` payload."""
    data = payload.get("data") or {}
    for container in (
        data.get("manifest_components"),
        data.get("resolver_components"),
        (data.get("sandbox_comparison") or {}).get("exported_components_sandbox"),
    ):
        if isinstance(container, dict) and isinstance(container.get("activities"), list):
            names = {
                str(row.get("name") or row.get("component") or "")
                for row in container["activities"]
                if isinstance(row, dict)
            }
            names.discard("")
            if names:
                return names
    return set()


def test_s5_mcp_stdio_end_to_end(e2e_sandbox: E2eSandbox) -> None:
    """S5: real MCP 2.0 stdio JSON-RPC (tools/resources counts, live tool calls, clean stdout)."""
    spawn_res = e2e_sandbox.spawn("--alias", "default")
    assert spawn_res["ok"] is True

    with e2e_sandbox.mcp_client() as client:
        tools_res = client.request("tools/list")
        assert len(tools_res["tools"]) == EXPECTED_MCP_TOOLS

        resources_res = client.request("resources/list")
        resource_uris = {str(item["uri"]) for item in resources_res["resources"]}
        assert resource_uris == EXPECTED_MCP_RESOURCES

        read_res = client.request("resources/read", {"uri": "catdroid://presets"})
        contents = read_res.get("contents") or []
        assert len(contents) == 1
        presets_doc = json.loads(contents[0]["text"])
        assert presets_doc["ok"] is True

        devs = client.call_tool("catdroid_devices", {})
        assert devs["ok"] is True
        assert any(d.get("serial") == e2e_sandbox.serial for d in devs["devices"])

        env = client.call_tool("catdroid_recon", {"mode": "env", "alias": "default"})
        assert env["ok"] is True
        assert env["data"]["package_name"] == spawn_res["package_name"]

        perm_presets = client.call_tool("catdroid_perm", {"action": "presets"})
        assert perm_presets["ok"] is True
        assert perm_presets["data"]["count"] > 0

        demo_schema = client.call_tool("catdroid_demo", {"action": "schema"})
        assert demo_schema["ok"] is True

        # Round-1 MCP regressions: strict unknown-arg rejection and smart >16KB surface compaction.
        bad_spawn = client.call_tool(
            "catdroid_spawn", {"alias": "e2e_typo", "perm_preset": "universal"}
        )
        assert bad_spawn["ok"] is False
        assert bad_spawn["error"]["code"] == "ERR_INVALID_ARGS"

        settings_surface = client.call_tool(
            "catdroid_recon", {"mode": "surface", "target_pkg": "com.android.settings"}
        )
        assert settings_surface["ok"] is True
        assert client.last_wire_bytes <= 24_000
        assert settings_surface["data"].get("summary_counts")
        assert settings_surface.get("_truncated") is not True

        # Round-2 MCP regressions: target_pkg hint, disjoint surface pagination, and batch aliases.
        bad_recon_pkg = client.call_tool(
            "catdroid_recon", {"mode": "surface", "package": "com.android.settings"}
        )
        assert bad_recon_pkg["ok"] is False
        assert bad_recon_pkg["error"]["code"] == "ERR_INVALID_ARGS"
        bad_recon_msg = str(bad_recon_pkg["error"]["message"])
        assert "target_pkg" in bad_recon_msg
        assert "'pkg'" not in bad_recon_msg

        page1 = client.call_tool(
            "catdroid_recon",
            {"mode": "surface", "target_pkg": "com.android.settings", "limit": 6},
        )
        assert page1["ok"] is True
        page2 = client.call_tool(
            "catdroid_recon",
            {
                "mode": "surface",
                "target_pkg": "com.android.settings",
                "kinds": ["activities"],
                "offset": 6,
                "limit": 6,
            },
        )
        assert page2["ok"] is True
        p1_acts = _surface_activity_names(page1)
        p2_acts = _surface_activity_names(page2)
        assert p1_acts and p2_acts
        assert p1_acts.isdisjoint(p2_acts), f"Duplicate activities across pages: {p1_acts & p2_acts}"

        batch_alias = client.call_tool(
            "catdroid_campaign",
            {
                "action": "batch",
                "alias": "default",
                "ops": [
                    {
                        "op": "provider_query",
                        "params": {"uri": "content://settings/system", "limit": 2},
                    }
                ],
            },
        )
        assert batch_alias["ok"] is True
        assert batch_alias["count"] == 1
        assert batch_alias["results"][0]["ok"] is True
