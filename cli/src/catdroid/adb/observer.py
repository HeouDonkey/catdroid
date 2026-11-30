"""Host-side --observe capture (logcat window, SELinux AVC, top Activity, target crash)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from catdroid.adb.client import AdbClient

INTERESTING_LOGCAT_TOKENS = (
    "AndroidRuntime",
    "ActivityTaskManager",
    "ActivityManager",
    "PackageManager",
    "ContentProvider",
    "SecurityException",
    "Permission Denial",
    "avc: denied",
    "FATAL EXCEPTION",
    "Binder",
    "CatDroidAgent",
)


@dataclass
class ObservationSession:
    adb: AdbClient
    observe_pkg: str | None = None
    marker_ts: str = ""
    previous_lines: set[str] = field(default_factory=set)
    top_before: str | None = None
    pid_before: int | None = None

    def __enter__(self) -> ObservationSession:
        self.marker_ts, self.previous_lines = self.adb.device_logcat_marker()
        self.top_before = self.adb.top_activity()
        if self.observe_pkg:
            self.pid_before = self.adb.pidof(self.observe_pkg)
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None

    def collect(self, max_lines: int = 40, max_bytes: int = 8192) -> dict[str, Any]:
        top_after = self.adb.top_activity()
        pid_after = self.adb.pidof(self.observe_pkg) if self.observe_pkg else None
        raw_lines = self.adb.logcat_since(self.marker_ts, self.previous_lines)

        avc_denials: list[str] = []
        filtered: list[str] = []
        total_bytes = 0
        for line in raw_lines:
            if "avc: denied" in line or "avc:  denied" in line:
                if len(avc_denials) < 20:
                    avc_denials.append(line)
            if (
                any(tok in line for tok in INTERESTING_LOGCAT_TOKENS)
                or (self.observe_pkg and self.observe_pkg in line)
            ):
                if len(filtered) < max_lines and total_bytes + len(line) <= max_bytes:
                    filtered.append(line)
                    total_bytes += len(line)

        target_crashed = False
        if self.observe_pkg and self.pid_before is not None:
            if pid_after is None or pid_after != self.pid_before:
                target_crashed = True

        result: dict[str, Any] = {
            "top_activity_before": self.top_before,
            "top_activity_after": top_after,
            "top_activity_changed": self.top_before != top_after,
            "avc_denials": avc_denials,
            "logcat_lines": filtered,
            "logcat_total_window_lines": len(raw_lines),
        }
        if self.observe_pkg:
            result["observe_pkg"] = self.observe_pkg
            result["target_pid_before"] = self.pid_before
            result["target_pid_after"] = pid_after
            result["target_crashed_or_restarted"] = target_crashed
        return result
