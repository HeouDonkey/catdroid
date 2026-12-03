# Contributing to CatDroid

Thank you for helping improve CatDroid!

## Development Setup

Requirements: Linux/macOS host, Python 3.11+, [uv](https://docs.astral.sh/uv/), JDK 11+, and an
Android SDK (`platforms/android-*/android.jar`, `build-tools` `d8` / `aidl`, and `adb` for
on-device tests).

```bash
git clone https://github.com/HeouDonkey/catdroid.git
cd catdroid
cd cli && uv sync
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

- **Modular Python host** (`cli/src/catdroid/`):
  - `sdk/_*.py`: focused mixins composed by `CatDroidSession`
  - `cli/cmd_*.py`: Typer command groups
  - `mcp/tools_*.py`: 13 MCP 2.0 tools + 3 resources; SDK/CLI symbols are resolved via facade
    modules (`catdroid.mcp.server`, `catdroid.sdk.session`, `catdroid.cli.main`) so tests can
    monkeypatch them reliably.
  - `campaign/`: `sweeper.py`, `diff.py`, `report.py`
  - `spawn/`: pure-Python AXML writer & reader plus APK Signature Scheme v2 signer
- **MCP stdout rule**: Never print to `stdout` when importing `catdroid.mcp.server` or running
  tools (stdio JSON-RPC owns `stdout`).
- **One canonical envelope**: `ok` reports tool/protocol health; target behavior belongs in
  `outcome` (`allowed`, `denied`, `target_exception`, `target_died`, `timeout`, `not_found`).
- **Defensive scope**: Keep tooling strictly defensive/observational — no weaponized exploit
  payloads or autonomous lock-screen bypasses.

## High-Value Areas for Contributions

1. **Device & OEM ROM Compatibility**: Button labels/layouts for `ui_confirm`
   (`cli/src/catdroid/adb/ui_confirm.py`) or `HiddenApiBypass` edge cases on ColorOS, HyperOS,
   OneUI, MagicOS, OriginOS, and MIUI.
2. **AIDL / `ParcelCodec` coverage**: Safe typed encodings/decodings in
   `agent/src/dev/catdroid/agent/binder/ParcelCodec.java` and `AidlInspector.java`.
3. **Tests & Documentation**: Every change should add regression tests in `cli/tests/` and pass
   `cd cli && uv run pytest -q`.

## Submitting a Pull Request

1. Fork the repository and create a branch from `main`.
2. Make focused commits and add tests covering new behavior.
3. Run `cd cli && uv run pytest -q` (and `python3 scripts/build_agent.py` if Java changed).
4. Open a pull request using the PR template.
