"""Shared pytest fixtures and reusable in-memory ADB transport test doubles."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest


class FakeAdbTransport:
    """In-memory duck-typed AdbTransport for isolated unit tests without subprocesses."""

    def __init__(
        self,
        *,
        serial: str = "FAKE_SERIAL",
        adb: str = "/usr/bin/adb",
        user_id: int | None = None,
        props: dict[str, str] | None = None,
        shell_outputs: dict[str, subprocess.CompletedProcess[str]] | None = None,
        ui_xml: str = (
            '<hierarchy rotation="0">'
            '<node index="0" text="OK" resource-id="android:id/button1" '
            'class="android.widget.Button" package="com.example" clickable="true" '
            'enabled="true" bounds="[100,200][300,300]" />'
            "</hierarchy>"
        ),
        top_activity_value: str | None = "com.example/.MainActivity",
        locked: bool = False,
    ) -> None:
        self.adb = adb
        self.serial = serial
        self.user_id = user_id
        self.props = dict(
            props
            or {
                "model": "TestPhone",
                "release": "15",
                "sdk": "35",
                "abi": "arm64-v8a",
                "build_type": "user",
            }
        )
        self.shell_outputs = dict(shell_outputs or {})
        self.ui_xml = ui_xml
        self.top_activity_value = top_activity_value
        self.locked = locked
        self.runs: list[list[str]] = []
        self.shells: list[str] = []
        self.taps: list[tuple[int, int]] = []
        self.swipes: list[tuple[int, int, int, int, int]] = []
        self.keys: list[str | int] = []
        self.texts: list[str] = []

    def _user_args(self) -> list[str]:
        return ["--user", str(self.user_id)] if self.user_id is not None else []

    def run(self, args: list[str], *, timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
        self.runs.append(list(args))
        if len(args) >= 2 and args[0] == "uninstall":
            return subprocess.CompletedProcess(args, 0, "Success\n", "")
        if len(args) >= 2 and args[0] == "shell":
            cmd = " ".join(args[1:])
            return self.shell(cmd, timeout=timeout)
        return subprocess.CompletedProcess(args, 0, "", "")

    def shell(self, command: str, *, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
        self.shells.append(command)
        for needle, proc in self.shell_outputs.items():
            if needle in command:
                return proc
        if "ro.product.model" in command:
            stdout = "\n".join(f"{k}={v}" for k, v in self.props.items()) + "\n"
            return subprocess.CompletedProcess(["shell", command], 0, stdout, "")
        if "wm size" in command:
            return subprocess.CompletedProcess(["shell", command], 0, "Physical size: 1080x2400\n", "")
        if "mWakefulness=" in command:
            return subprocess.CompletedProcess(["shell", command], 0, "  mWakefulness=Awake\n", "")
        if "dumpsys window" in command:
            val = "true" if self.locked else "false"
            return subprocess.CompletedProcess(["shell", command], 0, f"  mKeyguardShowing={val}\n", "")
        if "dumpsys trust" in command:
            val = "1" if self.locked else "0"
            return subprocess.CompletedProcess(
                ["shell", command], 0, f'  User "Owner" (id=0): deviceLocked={val}\n', ""
            )
        if "dumpsys input_method" in command:
            return subprocess.CompletedProcess(["shell", command], 0, "  mInputShown=false\n", "")
        return subprocess.CompletedProcess(["shell", command], 0, "", "")

    def dump_ui_hierarchy(self) -> str:
        return self.ui_xml

    def tap(self, x: int, y: int) -> None:
        self.taps.append((int(x), int(y)))

    def swipe(self, x1: int, y1: int, x2: int, y2: int, duration_ms: int = 300) -> None:
        self.swipes.append((int(x1), int(y1), int(x2), int(y2), int(duration_ms)))

    def keyevent(self, key: str | int) -> None:
        self.keys.append(key)

    def input_text(self, text: str) -> None:
        self.texts.append(text)

    def top_activity(self) -> str | None:
        return self.top_activity_value

    def ensure_screen_awake(self) -> dict[str, Any]:
        return {
            "woke": False,
            "still_locked": self.locked,
            "wakefulness": "awake",
            "wake_method": "already_awake",
            "dismissed_anti_mistouch": False,
        }

    def is_screen_locked(self) -> bool:
        return self.locked

    def dumpsys_package(self, pkg: str) -> str:
        return f"Packages:\n  Package [{pkg}] (abc):\n"


@pytest.fixture(autouse=True)
def _isolate_catdroid_pin_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Prevent unit tests from reading host-local ~/.config/catdroid/pins files."""
    monkeypatch.delenv("CATDROID_UNLOCK_PIN_FILE", raising=False)
    monkeypatch.setenv("CATDROID_PIN_DIR", str(tmp_path / "empty_pins"))


@pytest.fixture(autouse=True)
def _isolate_catdroid_install_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> Any:
    """Isolate device-level ERR_INSTALL_REQUIRES_AUTH cooldown state per test."""
    from catdroid.adb import install_guard

    guard_dir = tmp_path_factory.mktemp("catdroid_guard")
    monkeypatch.setenv("CATDROID_INSTALL_GUARD_FILE", str(guard_dir / "install_auth_cooldown.json"))
    monkeypatch.delenv("CATDROID_INSTALL_AUTH_COOLDOWN_S", raising=False)
    monkeypatch.delenv("CATDROID_NO_AUTO_MORPH", raising=False)
    install_guard.clear_all_cooldowns()
    yield
    install_guard.clear_all_cooldowns()


@pytest.fixture(autouse=True)
def _isolate_catdroid_perm_leases(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> Any:
    """Isolate persisted permission lease state per test."""
    from catdroid.sdk import perm_lease

    lease_dir = tmp_path_factory.mktemp("catdroid_leases")
    monkeypatch.setenv("CATDROID_PERM_LEASE_FILE", str(lease_dir / "perm_leases.json"))
    perm_lease.clear_all_leases()
    yield
    perm_lease.clear_all_leases()


@pytest.fixture(autouse=True)
def _isolate_catdroid_manifest_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> Any:
    """Isolate cross-process manifest AXML disk cache and in-memory LRU per test."""
    from catdroid.adb import inventory

    cache_dir = tmp_path_factory.mktemp("catdroid_cache")
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_dir))
    inventory.clear_manifest_cache()
    yield
    inventory.clear_manifest_cache()


@pytest.fixture
def fake_transport() -> FakeAdbTransport:
    """Provide a fresh :class:`FakeAdbTransport` double."""
    return FakeAdbTransport()
