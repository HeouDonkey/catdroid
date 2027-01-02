<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg" />
  <img src="docs/assets/logo-light.svg" alt="CatDroid" width="460" />
</picture>

<p><strong>Test Android apps from a real zero-permission attacker's perspective — on any normal, non-rooted phone — via CLI, Python SDK, or AI Agents (MCP 2.0).</strong></p>

[![CI](https://github.com/HeouDonkey/catdroid/actions/workflows/ci.yml/badge.svg)](https://github.com/HeouDonkey/catdroid/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](cli/pyproject.toml)
[![Android 10-17](https://img.shields.io/badge/Android-10--17%20(API%2029--37)-3DDC84.svg)](docs/SPEC.md)
[![MCP 2.0](https://img.shields.io/badge/MCP-2.0%20(16%20tools)-6f42c1.svg)](docs/MCP.md)

English · [简体中文](README.zh-CN.md) · [Quick Start](#5-minute-quick-start) · [CLI Cookbook](docs/QUICKSTART.md) · [MCP Guide](docs/MCP.md) · [Extending](docs/EXTENDING.md)

</div>

---

## Why CatDroid?

When auditing Android apps on a real phone, common workflows get stuck between false positives and heavy setup:

- **`adb shell` lies about real exploitability.** `am start` or `content query` runs as privileged shell (`uid=2000`), bypassing normal `untrusted_app` permissions and SELinux checks. Something that works over `adb shell` often fails completely for a real third-party app.
- **Writing throwaway PoC APKs in Android Studio is slow.** Changing package visibility (`<queries>`), permissions, deep links, or component attributes usually means editing Gradle, rebuilding, signing, and reinstalling every time.
- **Classic tools don't fit modern, non-rooted phones or AI agents.** Drozer struggles on Android 11–17 and misses modern package-visibility / BAL protections, while Frida requires root or APK repackaging.

**CatDroid fixes this without root, Frida, or Gradle.** Pure Python synthesizes a tiny (`<= 200 KB` DEX) probe APK with zero permissions by default, signs it with APK Signature Scheme v2, installs it on a stock phone, and executes every IPC, Binder, ContentProvider, socket, and in-memory Java probe *inside that real `untrusted_app` sandbox* — paired with host-side ADB inspection, `logcat`/`avc` observation, and structured JSON envelopes designed for both humans and AI agents.

### How CatDroid Compares

| Capability | CatDroid | `adb shell` | Drozer | Frida |
| --- | :---: | :---: | :---: | :---: |
| Works on stock, non-rooted phones | Yes | Yes | Partial | Needs root / repackage |
| Executes from a real `untrusted_app` sandbox | Yes | No (`uid=2000`) | Partial | Hooks target process |
| Modern Android 10–17 (API 29–37) support | Yes | Yes | Legacy focus | Yes |
| Instant manifest/permission morphing (no Gradle) | Yes (pure Python) | N/A | Static agent APK | N/A |
| AI-Agent-native MCP 2.0 + automated PoC demo recording | Yes (16 tools) | Manual scripting | No | Manual scripting |

---

## How It Works

```mermaid
flowchart LR
    Caller["Human or AI Agent<br/>CLI · Python SDK · MCP 2.0"] -->|"Structured JSON / Commands"| Host["CatDroid Host Engine<br/>AXML Morph · ADB · Observe · Demo"]
    Host -->|"USB / ADB (BootstrapProvider + UID-gated LocalServerSocket)"| Probe["Zero-Permission Probe APK<br/>Real untrusted_app Sandbox"]
    Probe -->|"Activity · Broadcast · Provider · Service · Binder · DEX"| Target["Target App or System Service"]
    Host -.->|"dumpsys · logcat · avc · screencap"| Target
```

Because **every probe executes inside the installed probe app** while **`dumpsys` / `logcat` / UI observation stays on the ADB host**, CatDroid cleanly separates:
- `ok` — whether CatDroid itself transported and ran the command without tooling failure, and
- `outcome` — what Android actually enforced (`allowed`, `denied`, `target_exception`, `target_died`, `timeout`, or `not_found`), plus extracted `missing_permission` hints.

---

## What You Can Do With CatDroid

### 1. Bug Bounty & Android SRC Auditing
Map an app's attack surface from both ADB (`dumpsys` + pure-Python AXML parser) and the zero-permission sandbox (`surface`, `vis deeplinks`), probe exported components and raw Binder interfaces (`activity`, `broadcast`, `provider`, `service`, `binder`, `socket`), capture leaked `PendingIntent`s (`sink` / `bait`), and export bounded `sweep` / `diff` / `report` bundles (`evidence.json` + `report.md`).

### 2. Autonomous AI Security Auditing (MCP 2.0)
Start `catdroid mcp` to expose **16 orthogonal, token-budgeted tools** and **3 read-only resources** (`catdroid://devices`, `catdroid://presets`, `catdroid://probes`) to Claude Code, Cursor, Codex, or any MCP-compatible agent. An agent can spawn isolated probe personas (`--alias`), map attack surfaces, verify exploitability across permission presets or work profiles, and clean up automatically.

### 3. In-Memory Java Probes (`dex run`)
Write a plain Java class against `Context` or `ProbeContext`, compile on the host with `javac` + `d8` (SHA-256 cached), and run it directly in memory inside the probe's `InMemoryDexClassLoader` — no APK rebuild. Maintain stateful named sessions and clean up background threads on demand (`catdroid dex reset --session s1 --clear-state --interrupt-all --json`).

### 4. Automated PoC Video & Evidence Recording (`catdroid demo`)
Define declarative JSON UI steps (`show_app_permissions`, `launch_from_app_info`, `input`, `tap`, `wait_text`, `swipe`, `capture_evidence`) and run `catdroid demo run` to produce a reproducible MP4 screen recording with touch indicators, PNG screenshots, XML UI dumps, execution trace JSON, and SHA-256 checksums.

---

## 5-Minute Quick Start

### Prerequisites

- **Host OS**: Linux or macOS with Python **3.11+** and [uv](https://docs.astral.sh/uv/) (or `pip`)
- **Device connection**: `adb` (Android platform-tools 34+) connected to an authorized, non-rooted Android **10–17** device with USB debugging enabled
- **Optional (only for `dex run` / rebuilding the Java agent)**: JDK 11+ (`javac`) and Android SDK `build-tools` (`d8`, `aidl`) + `android.jar`

### Install

```bash
git clone https://github.com/HeouDonkey/catdroid.git
cd catdroid/cli
uv sync
```

Or install directly with `pip`:

```bash
pip install ./cli
# Or from GitHub:
pip install "git+https://github.com/HeouDonkey/catdroid.git#subdirectory=cli"
```

### First Run (6 Commands)

```bash
export CATDROID_SERIAL=<your-device-serial>   # optional if only one device is attached

# 1. Verify toolchain & connected device readiness
uv run catdroid doctor --json

# 2. Synthesize, sign, install, and ping a zero-permission probe persona (target_sdk=29 default)
uv run catdroid spawn --alias hunt1 --json

# Optional: install one reusable universal probe once and toggle perms via zero-reinstall leases
# uv run catdroid spawn --alias universal --perm-preset universal --json
# uv run catdroid perm lease acquire CAMERA --ttl 120 --alias universal --json
# uv run catdroid perm reset --alias universal --json

# 3. Map target attack surface (dumpsys + parsed manifest + sandbox visibility diff)
uv run catdroid surface com.target.app --json

# 4. Test an exported ContentProvider as a real zero-permission app
uv run catdroid provider query content://com.target.provider/secret --observe --observe-pkg com.target.app --json

# 5. Run a bounded attack-surface sweep or generate an evidence bundle
uv run catdroid sweep com.target.app --limit 30 --json

# 6. Always remove your throwaway probe when done
uv run catdroid despawn --alias hunt1 --json
```

### What the Output Looks Like

Every command returns a consistent JSON envelope when `--json` is passed. When a probe succeeds in executing and hits a target permission boundary, `ok` stays `true` while `outcome` explains what Android did:

```json
// Vulnerable: zero-permission probe read rows from an exported provider
{
  "ok": true,
  "outcome": "allowed",
  "data": {
    "row_count": 3,
    "rows": [{"id": 1, "token": "eyJhbGci..."}]
  },
  "error": null
}
```

```json
// Properly protected: Android enforced the custom signature/runtime permission
{
  "ok": true,
  "outcome": "denied",
  "data": null,
  "error": {
    "code": "ERR_PROVIDER_PERMISSION",
    "message": "SecurityException reading content://com.target.provider/secret",
    "missing_permission": "com.target.permission.READ_SECRETS"
  }
}
```

> Want every command and flag grouped by task? See the **[CLI Cookbook](docs/QUICKSTART.md)**.

---

## Python SDK & MCP 2.0

### Python SDK

```python
from catdroid import CatDroidSession, ManifestSpec

with CatDroidSession(alias="hunt1", pkg="dev.catdroid.demo") as session:
    spec = ManifestSpec(package_name="dev.catdroid.demo", target_sdk=29)
    try:
        session.spawn(spec, alias="hunt1", install_timeout=60.0)
        print(session.env()["data"]["selinux_context"])
        print(session.surface("com.target.app")["data"]["resolver_components"])
        # Optional on a universal probe: with session.perm_lease(["CAMERA"], ttl_s=60): ...
    finally:
        session.despawn(alias="hunt1", pkg="dev.catdroid.demo")
```

Run the full walkthrough: `python examples/sdk_quickstart.py [serial] [target_package]`.

### MCP 2.0 Server

Add CatDroid to your MCP client configuration (stdout is reserved strictly for JSON-RPC):

```json
{
  "mcpServers": {
    "catdroid": {
      "command": "catdroid",
      "args": ["mcp"]
    }
  }
}
```

Read **[`docs/MCP.md`](docs/MCP.md)** for all **16 orthogonal tools** (`catdroid_devices`, `catdroid_device`, `catdroid_spawn`, `catdroid_perm`, `catdroid_recon`, `catdroid_ui`, `catdroid_activity`, `catdroid_broadcast`, `catdroid_provider`, `catdroid_service`, `catdroid_binder`, `catdroid_socket`, `catdroid_sink_bait`, `catdroid_dex_run`, `catdroid_campaign`, `catdroid_demo`) and the 3 read-only orientation resources.

### Acceptance Test Suite

Run the repeatable 5-scenario real-device end-to-end acceptance suite (`cli/tests/test_e2e_acceptance.py`) covering lifecycle/mutable slots/custom `android:process`, recon/IPC/sink-bait/observe, Binder/in-memory DEX sessions, zero-reinstall permissions/leases/campaigns, and MCP 2.0 stdio JSON-RPC:

```bash
cd cli && CATDROID_E2E_SERIAL=<serial> uv run pytest -m e2e -v
```

Set `CATDROID_E2E_ALLOW_STORAGE_THRESHOLD=1` only on low-free-space emulators/VMs to temporarily adjust and restore `sys_storage_threshold_percentage`. Offline unit tests exclude the suite cleanly via `uv run pytest -m "not e2e" -q`, and all state stays isolated outside `~/.config/catdroid/` with created probes and `adb forward` entries cleaned up in `finally:`.

---

## Documentation Hub

| Guide | What You Will Find |
| --- | --- |
| [**CLI Cookbook (`docs/QUICKSTART.md`)**](docs/QUICKSTART.md) | Organized command reference: device/unlock, permissions, surface recon, IPC, Binder, `dex run`, UI automation, demo recording, and campaigns |
| [**MCP Server Guide (`docs/MCP.md`)**](docs/MCP.md) | Client setup, all 16 tools & 3 resources, `batch` mode, and token-budgeting semantics |
| [**Extending CatDroid (`docs/EXTENDING.md`)**](docs/EXTENDING.md) | Layered architecture DAG, `@register_demo_op` plugins, adding ADB services / SDK mixins / CLI & MCP tools, rebuilding the Java agent |
| [**Technical Spec (`docs/SPEC.md`)**](docs/SPEC.md) | Deep architecture: binary AXML synthesizer & parser, UID-gated NDJSON protocol, BAL trampoline, `HiddenApiBypass` fallback chain |
| [**Agent Hunting Playbook (`skills/catdroid/SKILL.md`)**](skills/catdroid/SKILL.md) | Step-by-step autonomous security auditing workflow, typed Parcel shorthands, and DEX templates |
| [**Examples (`examples/`)**](examples) | Java `dex run` snippets, `sdk_quickstart.py`, and declarative [`demo_scenario.json`](examples/demo_scenario.json) |
| [**Contributing (`CONTRIBUTING.md`)**](CONTRIBUTING.md) | Dev setup, invariants, test execution, and PR checklist |
| [**Security (`SECURITY.md`)**](SECURITY.md) | Authorized testing boundaries, reproducible DEX build verification, and disclosure policy |
| [**Changelog (`CHANGELOG.md`)**](CHANGELOG.md) | Release history and recent enhancements |

---

## Safety & License

- **Authorized security testing only.** CatDroid installs a real probe APK on the target device; use only devices you own or have explicit permission to test, keep probes scoped (default `targetSdk=29` Reuse-First for unrestricted package visibility without `<queries>`, or pass `targetSdk=35`/`37` explicitly when testing high-SDK limits), isolate investigations with `--alias`, and always run `catdroid despawn` afterward.
- Guarded UI confirmation (`catdroid ui confirm` / `--auto-confirm`) only taps safe installer/permission prompts and immediately aborts (`ERR_INSTALL_REQUIRES_AUTH`) if credential/account prompts appear.
- Licensed under the [MIT License](LICENSE).
