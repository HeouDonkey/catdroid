"""Low-level device-bound ADB transport, port forwarding cache, input, and logcat."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import threading
import time
from typing import Any

from catdroid.core.errors import AdbError
from catdroid.toolchain import find_tool

# (serial, socket_name) -> host TCP port of the adb forward. Avoids one `adb forward --list`
# round trip per request; evicted by remove_forward_for_socket()/invalidate_forward_cache().
_FORWARD_CACHE: dict[tuple[str, str], int] = {}
_FORWARD_CACHE_LOCK = threading.Lock()


def _resolve_adb(adb_path: str | None = None) -> str:
    resolved = adb_path or find_tool("adb")
    if not resolved:
        raise AdbError("ERR_ADB_NOT_FOUND", "Could not locate 'adb' binary in PATH or SDK roots")
    return resolved


def parse_adb_devices_output(text: str) -> list[dict[str, str | None]]:
    """Parse ``adb devices -l`` output into structured device entries."""
    devices: list[dict[str, str | None]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial = parts[0]
        dev_state = parts[1]
        kv: dict[str, str] = {}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                kv[k] = v
        devices.append(
            {
                "serial": serial,
                "state": dev_state,
                "product": kv.get("product"),
                "model": kv.get("model"),
                "device": kv.get("device"),
            }
        )
    return devices


class AdbTransport:
    """Device-bound ADB command runner, forward cache, input primitives, and logcat."""

    user_id: int | None = None

    def __init__(
        self,
        serial: str | None = None,
        adb_path: str | None = None,
        user_id: int | None = None,
    ) -> None:
        self.adb = _resolve_adb(adb_path)
        self.serial = self._resolve_serial(serial)
        self.user_id = user_id

    def _user_args(self) -> list[str]:
        """``["--user", <id>]`` when bound to an Android user, else nothing (byte-identical legacy argv)."""
        return ["--user", str(self.user_id)] if self.user_id is not None else []

    def _resolve_serial(self, serial: str | None) -> str:
        chosen = serial or os.environ.get("CATDROID_SERIAL")
        if chosen:
            return chosen
        proc = subprocess.run(
            [self.adb, "devices", "-l"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if proc.returncode != 0:
            raise AdbError("ERR_ADB_FAILED", proc.stderr.strip() or "adb devices failed")
        devs = parse_adb_devices_output(proc.stdout)
        online = [str(d["serial"]) for d in devs if d.get("state") == "device" and d.get("serial")]
        if len(online) == 1:
            return online[0]
        if len(online) == 0:
            raise AdbError("ERR_NO_DEVICE", "No online Android device connected via adb")
        raise AdbError(
            "ERR_MULTIPLE_DEVICES",
            f"Multiple devices online ({', '.join(online)}); pass -s/--serial or set CATDROID_SERIAL",
            {"online_devices": online},
        )

    def run(self, args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        cmd = [self.adb, "-s", self.serial, *args]
        try:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise AdbError(
                "ERR_ADB_TIMEOUT",
                f"ADB command timed out after {timeout}s: {' '.join(args)}",
            ) from exc

    def shell(self, command: str, *, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        return self.run(["shell", command], timeout=timeout)

    def dump_ui_hierarchy(self) -> str:
        # On some Android releases `uiautomator dump` writes the XML then gets SIGKILLed (exit 137)
        # during teardown, so a `&&`-chained `cat` never runs. Use `;`, a per-call path, and
        # `rm -f` beforehand so a stale file from an earlier call cannot be mistaken for this one.
        for attempt in range(2):
            compressed = " --compressed" if attempt == 1 else ""
            proc = self.shell(
                'f=/data/local/tmp/catdroid_ui_$$.xml; rm -f "$f"; '
                f'uiautomator dump{compressed} "$f" >/dev/null 2>&1; '
                '[ -s "$f" ] && cat "$f"; rm -f "$f"',
                timeout=10.0,
            )
            text = proc.stdout or ""
            idx = text.find("<?xml")
            if idx < 0:
                idx = text.find("<hierarchy")
            if idx >= 0:
                end = text.rfind("</hierarchy>")
                if end >= idx:
                    return text[idx : end + len("</hierarchy>")].strip()
                return text[idx:].strip()
            if attempt == 0:
                time.sleep(0.3)
        return ""

    def tap(self, x: int, y: int) -> None:
        self.run(["shell", "input", "tap", str(int(x)), str(int(y))], timeout=5.0)

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        dur = max(50, min(int(duration_ms), 5000))
        self.run(
            ["shell", "input", "swipe", str(int(x1)), str(int(y1)), str(int(x2)), str(int(y2)), str(dur)],
            timeout=8.0,
        )

    def keyevent(self, key: str | int) -> None:
        raw = str(key).strip()
        if not raw:
            raise ValueError("key must not be empty")
        if raw.isdigit():
            code = raw
        elif raw.upper().startswith("KEYCODE_"):
            code = raw.upper()
        else:
            code = f"KEYCODE_{raw.upper()}"
        self.run(["shell", "input", "keyevent", code], timeout=5.0)

    def input_text(self, text: str) -> None:
        if not text:
            raise ValueError("text must not be empty")
        encoded = text.replace(" ", "%s")
        self.run(["shell", "input", "text", shlex.quote(encoded)], timeout=8.0)

    def list_forwards(self) -> list[tuple[str, str, str]]:
        proc = subprocess.run(
            [self.adb, "forward", "--list"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8.0,
        )
        if proc.returncode != 0:
            return []
        entries: list[tuple[str, str, str]] = []
        for line in proc.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 3:
                entries.append((parts[0], parts[1], parts[2]))
        return entries

    def ensure_forward(self, socket_name: str, *, force_refresh: bool = False) -> int:
        """Return the host TCP port forwarded to ``localabstract:<socket_name>``."""
        key = (self.serial, socket_name)
        if not force_refresh:
            with _FORWARD_CACHE_LOCK:
                cached = _FORWARD_CACHE.get(key)
            if cached is not None:
                return cached

        remote = f"localabstract:{socket_name}"
        for ser, local, rem in self.list_forwards():
            if ser == self.serial and rem == remote and local.startswith("tcp:"):
                port_str = local.removeprefix("tcp:")
                if port_str.isdigit():
                    port = int(port_str)
                    with _FORWARD_CACHE_LOCK:
                        _FORWARD_CACHE[key] = port
                    return port

        proc = self.run(["forward", "tcp:0", remote], timeout=8.0)
        if proc.returncode != 0:
            raise AdbError(
                "ERR_FORWARD_FAILED",
                f"adb forward failed for {remote}: {proc.stderr.strip() or proc.stdout.strip()}",
            )
        port_raw = proc.stdout.strip().splitlines()[-1].strip()
        if not port_raw.isdigit():
            raise AdbError("ERR_FORWARD_FAILED", f"Unexpected adb forward output: {proc.stdout!r}")
        port = int(port_raw)
        with _FORWARD_CACHE_LOCK:
            _FORWARD_CACHE[key] = port
        return port

    def invalidate_forward_cache(self, socket_name: str | None = None) -> None:
        """Drop cached forward ports for this device (all of them when ``socket_name`` is None)."""
        with _FORWARD_CACHE_LOCK:
            if socket_name is None:
                for key in [k for k in _FORWARD_CACHE if k[0] == self.serial]:
                    del _FORWARD_CACHE[key]
            else:
                _FORWARD_CACHE.pop((self.serial, socket_name), None)

    def remove_forward_for_socket(self, socket_name: str) -> int:
        self.invalidate_forward_cache(socket_name)
        remote = f"localabstract:{socket_name}"
        removed = 0
        for ser, local, rem in self.list_forwards():
            if ser == self.serial and rem == remote:
                proc = self.run(["forward", "--remove", local], timeout=8.0)
                if proc.returncode == 0:
                    removed += 1
        return removed

    def wakeup_provider(
        self,
        pkg: str,
        *,
        timeout: float = 20.0,
        retries: int = 1,
    ) -> dict[str, Any]:
        uri = f"content://{pkg}.catdroid.bootstrap"
        attempts = max(1, int(retries) + 1)
        for attempt in range(attempts):
            try:
                proc = self.run(
                    ["shell", "content", "call", *self._user_args(), "--uri", uri, "--method", "wakeup"],
                    timeout=timeout,
                )
            except AdbError as exc:
                if exc.code == "ERR_ADB_TIMEOUT" and attempt + 1 < attempts:
                    time.sleep(0.3)
                    continue
                raise
            combined = f"{proc.stdout}\n{proc.stderr}".strip()
            lowered = combined.lower()
            if "could not find provider" in lowered or "unknown provider" in lowered:
                raise AdbError(
                    "ERR_PROBE_NOT_INSTALLED",
                    f"Probe package {pkg!r} is not installed on device {self.serial} "
                    f"(bootstrap provider {pkg}.catdroid.bootstrap not found). "
                    "Run `catdroid spawn` or `catdroid reconcile` first.",
                    {"package_name": pkg, "serial": self.serial, "uri": uri},
                )
            if proc.returncode != 0 or "Error" in combined or "Exception" in combined or "Result: null" in combined:
                if attempt + 1 < attempts:
                    time.sleep(0.3)
                    continue
                raise AdbError(
                    "ERR_WAKEUP_FAILED",
                    f"Failed to wake probe via {uri}: {combined}",
                    {"package_name": pkg},
                )
            return {"uri": uri, "raw": combined}
        raise AssertionError("unreachable")

    def start_trampoline(
        self,
        pkg: str,
        launch_id: str,
        *,
        component: str | None = None,
        wait: bool = False,
    ) -> dict[str, Any]:
        """Start the exported translucent trampoline Activity with a prepared launch id."""
        comp = component or f"{pkg}/dev.catdroid.agent.TrampolineActivity"
        cmd = [
            "shell",
            "am",
            "start",
            *self._user_args(),
        ]
        if wait:
            cmd.append("-W")
        cmd.extend(
            [
                "--activity-multiple-task",
                "-n",
                comp,
                "--es",
                "catdroid_launch_id",
                launch_id,
            ]
        )
        proc = self.run(cmd, timeout=20.0)
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        lowered = combined.lower()
        started = proc.returncode == 0 and not any(
            marker in lowered
            for marker in (
                "error:",
                "exception",
                "permission denial",
                "does not exist",
                "unable to find explicit activity",
            )
        )
        return {
            "component": comp,
            "launch_id": launch_id,
            "started": started,
            "returncode": proc.returncode,
            "raw": combined,
        }

    def top_activity(self) -> str | None:
        proc = self.shell("dumpsys activity activities | grep -E 'topResumedActivity|ResumedActivity'", timeout=8.0)
        if proc.returncode != 0:
            return None
        fallback: str | None = None
        for line in proc.stdout.splitlines():
            m = re.search(r"ActivityRecord\{[^\s]+\s+u\d+\s+([^\s\}]+)", line)
            if not m:
                continue
            if "topResumedActivity=" in line:
                return m.group(1)
            if fallback is None:
                fallback = m.group(1)
        return fallback

    def pidof(self, pkg: str) -> int | None:
        proc = self.run(["shell", "pidof", "-s", pkg], timeout=5.0)
        if proc.returncode == 0:
            tok = proc.stdout.strip().split()
            if tok and tok[0].isdigit():
                return int(tok[0])
        return None

    def force_stop(self, pkg: str) -> bool:
        """Stop ``pkg`` via ``am force-stop`` (used as a fallback after ``revokeSelfPermissionsOnKill``)."""
        proc = self.run(["shell", "am", "force-stop", *self._user_args(), pkg], timeout=8.0)
        return proc.returncode == 0

    def device_logcat_marker(self) -> tuple[str, set[str]]:
        proc = self.shell('date +"%m-%d %H:%M:%S.%3N"', timeout=5.0)
        ts = proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "01-01 00:00:00.000"
        tail_proc = self.run(["logcat", "-d", "-v", "threadtime", "-t", "40"], timeout=8.0)
        seen = set(tail_proc.stdout.splitlines()) if tail_proc.returncode == 0 else set()
        return ts, seen

    def logcat_since(
        self,
        marker_ts: str,
        previous_lines: set[str],
        *,
        max_lines: int = 10000,
    ) -> list[str]:
        proc = self.run(["logcat", "-d", "-v", "threadtime", "-T", marker_ts], timeout=12.0)
        if proc.returncode != 0:
            return []
        lines: list[str] = []
        for line in proc.stdout.splitlines():
            if line.startswith("--------- beginning of"):
                continue
            if line in previous_lines:
                continue
            lines.append(line)
        if max_lines > 0 and len(lines) > max_lines:
            return lines[-max_lines:]
        return lines
