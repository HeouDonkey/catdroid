"""Demo mixin: ADB screen recording and declarative JSON UI automation."""

from __future__ import annotations

from pathlib import Path
from typing import Any


class _DemoMixin:
    """Run and validate declarative demo scenarios and capture on-device screenshots."""

    @staticmethod
    def demo_schema() -> dict[str, Any]:
        """Return machine-readable schema and examples for declarative demo scenarios (offline)."""
        import catdroid.demo as _demo

        return {"ok": True, "outcome": "allowed", "data": _demo.get_demo_schema(), "error": None}

    @staticmethod
    def demo_validate(
        scenario: dict[str, Any] | str | Path,
        *,
        var_overrides: list[str] | None = None,
    ) -> dict[str, Any]:
        """Validate a scenario offline (no device access)."""
        import catdroid.demo as _demo

        return _demo.validate_demo_scenario(scenario, var_overrides=var_overrides)

    def demo_run(
        self,
        scenario: dict[str, Any] | str | Path,
        *,
        output_dir: str | Path | None = None,
        video_path: str | Path | None = None,
        var_overrides: list[str] | None = None,
        dry_run: bool = False,
        no_record: bool = False,
        max_size_mb: int = 18,
        unlock_pin_file: str | Path | None = None,
        strict: bool = False,
    ) -> dict[str, Any]:
        """Run a demo scenario on this session's device and return the canonical result envelope."""
        import catdroid.demo as _demo

        return _demo.run_demo_scenario(
            self.adb,
            scenario,
            output_dir=output_dir,
            video_path=video_path,
            var_overrides=var_overrides,
            dry_run=dry_run,
            no_record=no_record,
            max_size_mb=max_size_mb,
            unlock_pin_file=unlock_pin_file,
            strict=strict,
        )

    def ui_screenshot(self, output_path: str | Path) -> dict[str, Any]:
        """Capture the current screen as a PNG and return a canonical result envelope."""
        import catdroid.demo as _demo

        path = Path(output_path)
        ok = _demo.capture_screenshot(self.adb, path)
        return {
            "ok": ok,
            "outcome": "allowed" if ok else "denied",
            "serial": getattr(self, "serial", None),
            "duration_ms": 0,
            "data": {
                "path": str(path),
                "exists": path.is_file(),
                "size_bytes": path.stat().st_size if path.is_file() else 0,
            },
            "error": None if ok else {"code": "ERR_SCREENSHOT_FAILED", "message": "screenshot capture failed"},
        }
