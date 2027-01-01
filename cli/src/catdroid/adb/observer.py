"""Host-side --observe capture (logcat window, SELinux AVC, top Activity, target crash)."""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any

from catdroid.adb.client import AdbClient

HIGH_PRIORITY_LOGCAT_TOKENS = (
    "FATAL EXCEPTION",
    "AndroidRuntime",
    "SecurityException",
    "Permission Denial",
    "avc: denied",
    "avc:  denied",
    "CatDroidAgent",
)

FRAMEWORK_LOGCAT_TOKENS = (
    "ActivityTaskManager",
    "ActivityManager",
    "PackageManager",
    "ContentProvider",
    "Binder",
)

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


def _norm_component(comp: str | None) -> tuple[str, str] | None:
    if not comp or "/" not in comp:
        return None
    pkg, _, cls = comp.strip().partition("/")
    if not pkg or not cls:
        return None
    if cls.startswith("."):
        cls = pkg + cls
    return (pkg, cls)


@dataclass
class ObservationSession:
    adb: AdbClient
    observe_pkg: str | None = None
    delay_ms: int = 0
    extra_filters: list[str] | tuple[str, ...] = field(default_factory=tuple)
    marker_ts: str = ""
    previous_lines: set[str] = field(default_factory=set)
    top_before: str | None = None
    pid_before: int | None = None

    def __post_init__(self) -> None:
        self.delay_ms = max(0, min(int(self.delay_ms), 30000))
        cleaned = [str(f).strip() for f in (self.extra_filters or []) if str(f).strip()]
        self.extra_filters = cleaned
        self._extra_filters_lc = [f.lower() for f in cleaned]

    def __enter__(self) -> ObservationSession:
        self.marker_ts, self.previous_lines = self.adb.device_logcat_marker()
        self.top_before = self.adb.top_activity()
        if self.observe_pkg:
            self.pid_before = self.adb.pidof(self.observe_pkg)
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        return None

    def collect(
        self,
        max_lines: int = 80,
        max_bytes: int = 16384,
        *,
        settle_from_before: bool = False,
        ignore_activities: set[str] | tuple[str, ...] = (),
        settle_timeout_ms: int = 0,
        settle_poll_ms: int = 150,
    ) -> dict[str, Any]:
        if self.delay_ms > 0:
            time.sleep(self.delay_ms / 1000.0)
        top_after = self.adb.top_activity()

        if settle_timeout_ms > 0:
            ignore_raw = {a for a in ignore_activities if a}
            ignore_norm = {
                norm for norm in (_norm_component(a) for a in ignore_raw) if norm is not None
            }

            def _is_transient(candidate: str | None) -> bool:
                if candidate is None:
                    return True
                if candidate in ignore_raw:
                    return True
                cand_norm = _norm_component(candidate)
                if cand_norm is not None and cand_norm in ignore_norm:
                    return True
                if settle_from_before and candidate == self.top_before:
                    return True
                return False

            if _is_transient(top_after):
                deadline = time.monotonic() + (max(0, int(settle_timeout_ms)) / 1000.0)
                poll_s = max(0.05, int(settle_poll_ms) / 1000.0)
                while time.monotonic() < deadline and _is_transient(top_after):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(poll_s, remaining))
                    top_after = self.adb.top_activity()

        pid_after = self.adb.pidof(self.observe_pkg) if self.observe_pkg else None
        raw_lines = self.adb.logcat_since(self.marker_ts, self.previous_lines)

        avc_denials: list[str] = []
        tier0_filters: list[tuple[int, str]] = []
        tier1_priority: list[tuple[int, str]] = []
        tier2_framework: list[tuple[int, str]] = []
        tier3_pkg: list[tuple[int, str]] = []
        filter_hit_count = 0

        for idx, line in enumerate(raw_lines):
            if "avc: denied" in line or "avc:  denied" in line:
                if len(avc_denials) < 20:
                    avc_denials.append(line)
            line_lc = line.lower() if self._extra_filters_lc else ""
            hit_filter = bool(
                self._extra_filters_lc and any(f in line_lc for f in self._extra_filters_lc)
            )
            if hit_filter:
                filter_hit_count += 1
                tier0_filters.append((idx, line))
            elif any(tok in line for tok in HIGH_PRIORITY_LOGCAT_TOKENS):
                tier1_priority.append((idx, line))
            elif any(tok in line for tok in FRAMEWORK_LOGCAT_TOKENS):
                tier2_framework.append((idx, line))
            elif self.observe_pkg and self.observe_pkg in line:
                tier3_pkg.append((idx, line))

        total_matched = (
            len(tier0_filters) + len(tier1_priority) + len(tier2_framework) + len(tier3_pkg)
        )
        selected: list[tuple[int, str]] = []
        total_bytes = 0
        for bucket in (tier0_filters, tier1_priority, tier2_framework, tier3_pkg):
            for idx, line in bucket:
                if len(selected) >= max_lines:
                    break
                line_len = len(line)
                if total_bytes + line_len > max_bytes:
                    continue
                selected.append((idx, line))
                total_bytes += line_len
            if len(selected) >= max_lines:
                break

        selected.sort(key=lambda item: item[0])
        filtered = [line for _, line in selected]
        logcat_truncated = len(filtered) < total_matched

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
            "logcat_matched_lines": total_matched,
            "logcat_truncated": logcat_truncated,
        }
        if self.delay_ms > 0:
            result["observe_delay_ms"] = self.delay_ms
        if self.extra_filters:
            result["observe_filters"] = list(self.extra_filters)
            result["logcat_filter_hits"] = filter_hit_count
        if self.observe_pkg:
            result["observe_pkg"] = self.observe_pkg
            result["target_pid_before"] = self.pid_before
            result["target_pid_after"] = pid_after
            result["target_crashed_or_restarted"] = target_crashed
        return result
