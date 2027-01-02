# Extending CatDroid

CatDroid is structured as a layered, plugin-extensible Python host paired with a compact Java agent (`<= 200 KB` DEX, zero JNI/Gradle).

---

## 1. Layered Host Architecture

Dependencies flow strictly downward in a one-way DAG under [`cli/src/catdroid/`](../cli/src/catdroid):

```mermaid
flowchart TB
    Surface["CLI (cmd_*.py) &amp; MCP Server (tools_*.py)"] --> SDK["CatDroidSession &amp; Mixins (sdk/_*.py)"]
    SDK --> Mid["Protocol &amp; Agent Client (protocol/)<br/>Campaigns (campaign/)<br/>Demo Engine (demo/, demo/ops/)"]
    SDK --> ADB["Host ADB Services (adb/)"]
    Mid --> ADB
    Mid --> Spawn["Pure-Python AXML &amp; APK v2 Signer (spawn/)"]
    ADB --> Core["Stdlib Foundation (core/: errors, envelope, registry)"]
    Mid --> Core
    Spawn --> Core
```

### Package Layout

| Layer | Path | Responsibilities |
| --- | --- | --- |
| Foundation | [`catdroid/core/`](../cli/src/catdroid/core) | Stdlib-only `CatDroidError` / `AdbError` / `ProtocolError`, canonical `ok_result` / `error_result`, and generic `NamedRegistry` |
| Host ADB Services | [`catdroid/adb/`](../cli/src/catdroid/adb) | Single-purpose services: `transport` (`AdbTransport`, UTF-8 `errors="replace"`, 10K-line `logcat_since`), `inventory` (`DeviceInventory`), `lockscreen` (`LockscreenController`), `installer` (`ApkInstaller`, `probe_only_conflict_uninstall`), `install_guard` (per-serial auth cooldown), `ui_hierarchy` + `ui_driver` (`UiDriver`, incl. ADB screenshot), `ui_confirm`, `observer` (4-tier priority logcat), `surface` + `surface_filter` (shared component filtering, pagination & compaction), and slim `AdbClient` facade |
| Protocol & Toolchain | `catdroid/protocol/`, `catdroid/toolchain/` | Keep-alive NDJSON `AgentClient`, `ParcelCodec`, `javac`/`d8`/`aidl` compilation with SHA-256 DEX cache |
| Spawn Engine | `catdroid/spawn/` | Pure-Python binary AXML synthesizer (`android:process`, filters, permissions) **and** reader, unified DSL + structured-dict `manifest_spec` coercion, Reuse-First + mutable-slot selector (`reuse.py`), offline-capable APK builder (`build_probe_apk_file`), APK Signature Scheme v2 |
| Local State | [`catdroid/state.py`](../cli/src/catdroid/state.py) | Atomic locked `state.json` probe registry plus cross-file lifecycle cleanup (`clear_probe_leases`) keeping `perm_leases.json` synchronized on slot replace / despawn |
| Campaigns | `catdroid/campaign/` | Bounded `sweeper.py`, cross-session `diff.py`, `report.py` (`evidence.json` + `report.md`) |
| Python SDK | [`catdroid/sdk/`](../cli/src/catdroid/sdk) | Focused mixins (`_base`, `_lifecycle`, `_ui`, `_recon`, `_ipc`, `_lowlevel`, `_perm` + `_perm_runtime` + `_perm_lease_ops`, `_campaign`) composed into `CatDroidSession`, plus lazy `_demo` bridge |
| CLI | [`catdroid/cli/`](../cli/src/catdroid/cli) | Split Typer command groups (`cmd_recon`, `cmd_activity`, `cmd_broadcast`, `cmd_provider`, `cmd_service`, `cmd_sink_bait`, `cmd_m3`, `cmd_perm`, `cmd_ui`, `cmd_campaign`, `cmd_demo`) + `unlock` |
| MCP 2.0 | [`catdroid/mcp/`](../cli/src/catdroid/mcp) | 16 orthogonal tools (`tools_core`, `tools_ui`, `tools_ipc`, `tools_lowlevel`, `tools_campaign`, `tools_demo`) + 3 read-only resources, re-exported via `catdroid.mcp.server` |
| Optional Demo Extension | [`catdroid/demo/`](../cli/src/catdroid/demo) | Optional host-side ADB `ScreenRecorder`, registry-driven `scenario.py` & `runner.py`, and `@register_demo_op` plugins under `demo/ops/`. Never imported by core probe packages (enforced by AST boundary test) |

---

## 2. Adding a Declarative Demo Step (`@register_demo_op`)

Demo operations use `NamedRegistry[DemoOp]` (`DEMO_OPS`) in `catdroid/demo/ops/base.py`. Registering a new `DemoOp` subclass automatically adds it to `catdroid demo schema`, `catdroid demo validate`, and `catdroid demo run` — **no edits to `runner.py` or `scenario.py` are needed**.

```python
# Example custom plugin (inside catdroid/demo/ops/ or imported at startup)
from typing import Any
from catdroid.demo.ops.base import DemoOp, StepContext, register_demo_op

@register_demo_op
class SleepBannerOp(DemoOp):
    name = "sleep_banner"
    description = "Pause briefly while logging a marker into the demo trace."
    required = ["seconds"]
    optional = {"note": {"type": "string", "default": ""}}
    example = {"op": "sleep_banner", "seconds": 1.0, "note": "pause for dialog"}

    def validate(self, step: dict[str, Any], tag: str) -> list[str]:
        sec = step.get("seconds")
        if not isinstance(sec, (int, float)) or sec < 0:
            return [f"{tag}: seconds must be a non-negative number"]
        return []

    def run(self, ctx: StepContext, step: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        seconds = float(step["seconds"])
        ctx.sleep(seconds)
        return "passed", {"slept_s": seconds, "note": step.get("note", "")}
```

Remember to check `cli/src/catdroid/demo/ops/__init__.py` if you add a new `*_ops.py` module so it is imported on package load.

---

## 3. Extending Services, SDK, CLI & MCP

- **Host ADB services (`adb/`)**: Depend on `AdbTransport` (not `AdbClient`) when writing a focused host service, and expose it as a sub-handle property on `AdbClient` / `CatDroidSession` (like `session.lockscreen`, `session.installer`, `session.ui_driver`).
- **SDK mixins (`sdk/_*.py`)**: Add new high-level operations to the domain-matching mixin and return the canonical envelope (`ok_result` / `error_result`).
- **CLI & MCP facade resolution**: Keep symbol lookups going through `catdroid.cli.main` / `catdroid.mcp.server` when calling SDK or ADB helpers so tests can cleanly monkeypatch facade boundaries, and keep CLI error paths wired through `_handle_result` / `_run_with_errors`.
- **Sacred `stdout` in MCP**: Never `print()` inside `catdroid/mcp/` or anything imported when starting `catdroid mcp`.

---

## 4. Boundaries, Compatibility & Testing Conventions

- **Universal device compatibility**: Do **not** add vendor-name or ROM-specific branches (`if "HyperOS" ...` / `if "ColorOS" ...`) in host services, UI drivers, or lockscreen handling. Rely on observable Android framework state and standard signals (`dumpsys power`/`window`/`trust`, standard keyevents, `uiautomator` attributes) so behavior degrades gracefully across Android builds.
- **Core vs. optional extensions**: Core probe layers (`core/`, `adb/`, `spawn/`, `protocol/`, `dex/`, `campaign/`, `state.py`, and core `sdk/_*.py`) must never import optional host extensions such as `catdroid.demo` (or unrelated device/baseband diagnostics). This invariant is checked by `test_core_probe_modules_do_not_depend_on_optional_extensions` in [`cli/tests/test_architecture_extensibility.py`](../cli/tests/test_architecture_extensibility.py).
- **Module-oriented tests**: Place new tests in domain/module files (for example `test_axml_and_signer.py`, `test_perm_lease.py`, `test_process_slot_and_logcat.py`) rather than chronological fix grab-bags (`test_*_fixes.py`).
- **Single-source documentation**: Keep CLI usage in [`docs/QUICKSTART.md`](QUICKSTART.md), MCP tool contracts in [`docs/MCP.md`](MCP.md), protocol & invariants in [`docs/SPEC.md`](SPEC.md), and architecture/extension rules here; link across docs instead of copying paragraphs.

---

## 5. Rebuilding & Testing the Java Agent

Whenever you edit Java files under `agent/src/`:

```bash
python3 scripts/build_agent.py
```

Verify invariants:
1. `cli/src/catdroid/assets/agent-classes.dex` stays **<= 200,000 bytes** with zero external dependencies or JNI.
2. Run the full offline test suite:

```bash
cd cli && uv run pytest -q
```

For repeatable real-device acceptance verification (`-m e2e`), see the [Acceptance Test Suite](../README.md#acceptance-test-suite) section in `README.md`.
