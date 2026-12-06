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
| Host ADB Services | [`catdroid/adb/`](../cli/src/catdroid/adb) | Single-purpose services: `transport` (`AdbTransport`), `inventory` (`DeviceInventory`), `lockscreen` (`LockscreenController`), `installer` (`ApkInstaller`), `ui_hierarchy` + `ui_driver` (`UiDriver`), `ui_confirm`, `observer`, `surface`, and slim `AdbClient` facade |
| Protocol & Toolchain | `catdroid/protocol/`, `catdroid/toolchain/` | Keep-alive NDJSON `AgentClient`, `ParcelCodec`, `javac`/`d8`/`aidl` compilation with SHA-256 DEX cache |
| Spawn Engine | `catdroid/spawn/` | Pure-Python binary AXML synthesizer **and** reader, APK Packaging, APK Signature Scheme v2 |
| Demo Engine | [`catdroid/demo/`](../cli/src/catdroid/demo) | Native ADB `ScreenRecorder`, registry-driven `scenario.py` & `runner.py`, and `@register_demo_op` plugins under `demo/ops/` |
| Campaigns | `catdroid/campaign/` | Bounded `sweeper.py`, cross-session `diff.py`, `report.py` (`evidence.json` + `report.md`) |
| Python SDK | [`catdroid/sdk/`](../cli/src/catdroid/sdk) | Focused mixins (`_base`, `_lifecycle`, `_ui`, `_recon`, `_ipc`, `_lowlevel`, `_perm`, `_campaign`, `_demo`) composed into `CatDroidSession` |
| CLI | [`catdroid/cli/`](../cli/src/catdroid/cli) | Split Typer command groups (`cmd_recon`, `cmd_activity`, `cmd_broadcast`, `cmd_provider`, `cmd_service`, `cmd_sink_bait`, `cmd_m3`, `cmd_perm`, `cmd_ui`, `cmd_campaign`, `cmd_demo`) + `unlock` |
| MCP 2.0 | [`catdroid/mcp/`](../cli/src/catdroid/mcp) | 16 orthogonal tools (`tools_core`, `tools_ui`, `tools_ipc`, `tools_lowlevel`, `tools_campaign`, `tools_demo`) + 3 read-only resources, re-exported via `catdroid.mcp.server` |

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

## 4. Universal Device Compatibility Principle

Do **not** add vendor-name or ROM-specific branches (`if "HyperOS" ...` / `if "ColorOS" ...`) in host services, UI drivers, or lockscreen handling. Rely on observable Android framework state and standard signals — e.g., window state transitions, `dumpsys power`/`window`/`trust` states, standard Android keyevents, and `uiautomator` node attributes — so behavior degrades gracefully and works universally across Android builds.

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
