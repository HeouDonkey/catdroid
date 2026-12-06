# Contributing to CatDroid

Thank you for helping improve CatDroid!

## Development Setup

Requirements: Linux/macOS host, Python 3.11+, [uv](https://docs.astral.sh/uv/), JDK 11+, and an
Android SDK (`platforms/android-*/android.jar`, `build-tools` `d8` / `aidl`, and `adb` for
on-device tests).

```bash
git clone https://github.com/HeouDonkey/catdroid.git
cd catdroid/cli
uv sync
uv run pytest -q
```

Verify your toolchain and connected devices:

```bash
uv run catdroid doctor --json
```

## Rebuilding the Java Agent

Whenever you touch `agent/src/`:

```bash
python3 scripts/build_agent.py
```

This regenerates both `cli/src/catdroid/assets/agent-classes.dex` and
`cli/src/catdroid/assets/catdroid-api.jar`. Keep `agent-classes.dex` **<= 200,000 bytes** and
keep external dependencies at zero.

## Architecture & Invariants

CatDroid follows a strict one-way layered architecture (`core` → `adb` → `protocol`/`demo`/`campaign` → `sdk` → `cli`/`mcp`). See [`docs/EXTENDING.md`](docs/EXTENDING.md) for extension guides.

- **Stdlib foundation (`catdroid/core/`)**: `errors.py`, canonical `envelope.py`, and generic `NamedRegistry` (`registry.py`).
- **Single-purpose ADB services (`catdroid/adb/`)**: `transport`, `inventory`, `lockscreen`, `installer`, `ui_hierarchy` + `ui_driver` (`UiDriver`), `ui_confirm`, `observer`, `surface`, and slim `AdbClient` facade.
- **Registry-driven Demo Ops (`catdroid/demo/ops/`)**: Extend declarative PoC steps via `DemoOp` + `@register_demo_op` without touching `runner.py` or `scenario.py`.
- **Modular SDK, CLI & MCP**:
  - `sdk/_*.py`: focused mixins composed by `CatDroidSession`
  - `cli/cmd_*.py`: split Typer command groups + top-level `catdroid unlock`
  - `mcp/tools_*.py`: **16 orthogonal MCP 2.0 tools + 3 read-only resources**; SDK/CLI symbols are resolved via facade modules (`catdroid.mcp.server`, `catdroid.sdk.session`, `catdroid.cli.main`) so tests can monkeypatch them reliably.
- **Universal compatibility principle**: Prefer universal observable Android framework states and standard keyevents/selectors rather than vendor- or ROM-specific code branches.
- **MCP stdout rule**: Never print to `stdout` when importing `catdroid.mcp.server` or running tools (stdio JSON-RPC owns `stdout`).
- **One canonical envelope**: `ok` reports tool/protocol health; target behavior belongs in `outcome` (`allowed`, `denied`, `target_exception`, `target_died`, `timeout`, `not_found`, `environment_blocked`).
- **Defensive scope**: Keep tooling strictly defensive/observational — no weaponized exploit payloads or unauthorized access bypasses.

## High-Value Areas for Contributions

1. **Universal Device & Android Version Compatibility**: Observable-state diagnostics or fixes for `ui_confirm`, `LockscreenController`, or `HiddenApiBypass` edge cases across stock and customized Android 10–17 builds (without vendor-specific branching).
2. **Declarative Demo Ops (`catdroid/demo/ops/`)**: Useful `@register_demo_op` automation and evidence helpers.
3. **AIDL / `ParcelCodec` coverage**: Safe typed encodings/decodings in `agent/src/dev/catdroid/agent/binder/ParcelCodec.java` and `AidlInspector.java`.
4. **Tests & Documentation**: Every change should add regression tests in `cli/tests/` and pass `cd cli && uv run pytest -q`.

## Submitting a Pull Request

1. Fork the repository and create a branch from `main`.
2. Make focused commits and add tests covering new behavior.
3. Run `cd cli && uv run pytest -q` (and `python3 scripts/build_agent.py` if Java changed).
4. Open a pull request using the PR template.
