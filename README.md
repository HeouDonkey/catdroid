# CatDroid

[![CI](https://github.com/HeouDonkey/catdroid/actions/workflows/ci.yml/badge.svg)](https://github.com/HeouDonkey/catdroid/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](cli/pyproject.toml)
[![Android 10-17](https://img.shields.io/badge/Android-10--17%20(API%2029--37)-3DDC84.svg)](docs/SPEC.md)
[![MCP 2.0](https://img.shields.io/badge/MCP-2.0%20(16%20tools)-6f42c1.svg)](skills/catdroid/SKILL.md)

**AI-agent-native, zero-permission dynamic security probe for non-rooted Android.**

CatDroid installs a throwaway third-party app (the *probe*) and runs every IPC, Binder,
filesystem, ContentProvider, service, broadcast, socket, and in-memory DEX action **inside that
real `untrusted_app` sandbox**. You see the enforcement a genuine attacker meets — not the
inflated privileges of `adb shell` (`uid=2000`). A host-side ADB layer adds `dumpsys`
observation, bounded logcat/AVC capture, and instant manifest morphing.

```bash
catdroid spawn --alias hunt1 --json
catdroid surface com.target.app --json
catdroid provider query content://com.target.provider/secret --observe --observe-pkg com.target.app --observe-delay-ms 300 --observe-filter MyTag --json
catdroid dex run --file examples/dex_service_probe.java --class dev.catdroid.examples.ServiceProbe --json
catdroid despawn --alias hunt1 --json
```

- **Android 10–17 (API 29–37)**, no root, no Frida, no Gradle.
- **Zero permissions by default, composable on demand**: zero JNI in the agent; DEX ≤ 200 KB. Add permissions via `--perm` / `--perm-preset` / `--grant`, or toggle them dynamically with `catdroid perm`.
- **Pure-Python `spawn` & automatic `install`**: binary AXML manifest + APK Signature Scheme v2, signed and installed in one call with multi-alias personas, guarded UI auto-confirmation (`--auto-confirm`), and conflict recovery (`--reinstall-on-conflict`).
- **One JSON envelope everywhere**: `ok` (tool worked) is separate from `outcome`
  (`allowed` / `denied` / `target_exception` / `target_died` / `timeout` / `not_found`).
- **Pure-Python AXML reader**: parses manifest components, intent filters, permissions,
  FileProvider paths, and component attributes on the host, so `catdroid surface` reports
  manifest-enriched export details without apktool or Gradle.
- **Deep-link and ContentProvider audits**: `catdroid vis deeplinks` resolves (and optionally
  launches) exported deep links; `catdroid provider audit` maps a provider's read/write
  boundary with safe, non-destructive probes.
- **Campaigns and evidence**: `catdroid sweep` probes every exported component within a budget,
  `catdroid diff` compares two personas/devices/users, and `catdroid report` exports
  `evidence.json` + `report.md` for review.
- **Multi-user aware**: `--user <id>` scopes ADB commands and probe state to work profiles;
  `catdroid devices --users` lists Android users per device.
- **MCP 2.0 server** (`catdroid mcp`) with sixteen orthogonal, token-budgeted tools plus three read-only
  resources (`catdroid://devices`, `catdroid://presets`, `catdroid://probes`).
- **Keep-alive NDJSON transport**: a batch of probes reuses one agent TCP connection and a
  cached `adb forward`, cutting per-call latency, and `catdroid_campaign(action="batch")`
  exposes that path to agents.

## Requirements

- Linux/macOS host with `adb` (Android platform-tools 34+).
- JDK 11+ (`javac`) and Android build-tools `d8` for `dex run`; an `android.jar` from
  `$ANDROID_HOME/platforms/android-*/`.
- Python 3.11+ and [uv](https://docs.astral.sh/uv/) (or plain `pip`).
- A device you are authorised to test, with USB debugging enabled.

`catdroid doctor --json` reports exactly what is missing.

## Install

```bash
git clone https://github.com/HeouDonkey/catdroid.git catdroid && cd catdroid/cli
uv sync                 # runtime + dev deps (mcp, typer, rich, pydantic, cryptography)
uv run catdroid doctor  # toolchain + agent DEX + devices
```

Plain pip (from a local checkout or directly from GitHub):

```bash
pip install ./cli        # exposes the `catdroid` entry point
pip install "git+https://github.com/HeouDonkey/catdroid.git#subdirectory=cli"
```

Optional shell completion: `catdroid --install-completion`.

## Quick start

> In an installed environment use `catdroid ...`; in a repo dev checkout run `uv run --project cli catdroid ...` (or `cd cli && uv run catdroid ...`).

```bash
export CATDROID_SERIAL=<serial>        # scopes devices/doctor & commands before probing any other device

catdroid devices --users --json        # probes only CATDROID_SERIAL (use --all to probe every device)
catdroid doctor --json                 # adb/javac/d8/android.jar/agent DEX (respects -s/CATDROID_SERIAL)
catdroid spawn --alias hunt1 --json    # derives dev.catdroid.agent.hunt1, signs v2, installs, pings
catdroid spawn --alias hunt2 --perm-preset network,contacts --grant --json  # add --unlock-pin-file <path|-> if locked
catdroid install ./target.apk --grant --reinstall-on-conflict --json
catdroid uninstall com.example.poc --json # symmetric standalone package uninstall (also --user <id>)
catdroid unlock --state-only --json    # inspect wakefulness, keyguard, and TrustManager deviceLocked state
catdroid unlock --unlock-pin-file ./pin.txt --json # wake screen and unlock PIN via stdin (never logged)
catdroid ui confirm --kind auto --json # hands-free confirm for install/perm popups
catdroid ui dump --clickable-only --json # inspect foreground UI hierarchy (pickers/SAF)
catdroid ui tap --text Allow --wait 5 --json # selector-based tap (also swipe/key/text)
catdroid ui screenshot screen.png --json # capture PNG screenshot via ADB screencap
catdroid demo schema --json            # inspect all declarative demo ops, selectors, and defaults (offline)
catdroid demo init --out demo.json --json # generate a starter demo scenario template
catdroid demo validate --scenario demo.json --json # offline declarative scenario check
catdroid demo run --scenario demo.json --output-dir ./demo-out --strict --json # ADB MP4 + UI automation (--strict fails on fallbacks/warnings)
catdroid perm presets --json           # list 15 built-in composable presets + AppOps
catdroid perm grant CAMERA SYSTEM_ALERT_WINDOW --alias hunt1 --json # also reports OS auto_added_permissions
catdroid perm request READ_CONTACTS --alias hunt1 --json
catdroid perm revoke --all --alias hunt1 --json
catdroid perm set --preset zero --alias hunt1 --json
catdroid env --json                    # uid/pid/SELinux/permissions/sandbox dirs
catdroid vis packages --filter com.target --json
catdroid surface com.target.app --json # dumpsys + manifest path-permissions + sandbox visibility diff
```

Probe components directly:

```bash
catdroid activity start --component com.target/.SecretActivity --for-result --persist-grant --auto-read-uri --json
catdroid broadcast send --action com.target.ACTION --extra "token=s:abc" --ordered --json
catdroid broadcast listen --action com.target.ACTION --duration-ms 8000 --json
catdroid provider call --uri content://com.target.provider/item/1 --method getSecret --json # positional URI or --uri; auto-injects extras["uri"]
catdroid service bind --action com.target.ACTION --json
catdroid service msg --handle-id sc_001 --what 1 --data cmd=s:dump --expect-reply --json
catdroid binder list --json
catdroid binder inspect --service activity --filter Monkey --json
catdroid binder invoke --service activity --method isUserAMonkey --json
catdroid binder transact --service activity --method isUserAMonkey --reply bool --json
catdroid socket probe com.target.socket --namespace abstract --json
catdroid bait provider --column _id --rows-json '[{"_id":"1"}]' --text bait --apply-updates --json
catdroid sink events --limit 50 --json
catdroid sink pending-intents --json
catdroid sink fire-pi pi_001 --action com.target.ACTION --json
catdroid vis deeplinks com.target.app --limit 25 --json
catdroid provider audit content://com.target.provider --check-write --json
```

Campaigns scale the same primitives into bounded, reviewable runs:

```bash
catdroid sweep com.target.app --limit 30 --json
catdroid diff com.target.app --left-alias hunt1 --right-alias hunt2 --mode sweep --json
catdroid diff com.target.app --left-user 0 --right-user 10 --json   # owner vs work profile
catdroid report --target com.target.app --out catdroid-evidence --include-sweep --json
```

Always finish with `catdroid despawn --alias hunt1 --json` and confirm:

```bash
adb shell pm list packages | grep catdroid   # expect nothing
adb forward --list                            # expect empty
```

## In-memory Java (`dex run`)

Compile on the host (`aidl` + `javac --release 11` + `d8 --min-api 29`, SHA-256 cached) and
execute from an `InMemoryDexClassLoader` inside the probe — no APK rebuild (`HiddenApiBypass` is
enabled by default; pass `--no-exempt-hidden-api` to disable):

```bash
catdroid dex run --file examples/dex_standalone_env.java \
  --class dev.catdroid.examples.StandaloneEnv --json

catdroid dex run --file examples/dex_service_probe.java \
  --class dev.catdroid.examples.ServiceProbe --arg service=activity --json

catdroid dex run --file Probe.java --cp framework-stubs.jar --aidl ICustom.aidl --session s1 --json
catdroid dex run --session s1 --class dev.catdroid.examples.Probe --method poll --json
catdroid dex status --session s1 --stack --json
catdroid dex reset --session s1 --clear-state --interrupt-all --json   # also stops s1's background threads
```

Supported entrypoints:

```java
public static JSONObject run(android.content.Context ctx, org.json.JSONObject args)
public static JSONObject run(dev.catdroid.agent.api.ProbeContext ctx)
```

`ProbeContext` exposes `getService`, `getHandle`, `registerBinder`, `ensureHiddenApiExempt`,
`state`/`getState`/`putState`/`removeState` (shared across calls in the same epoch),
`log`, `epoch`, and the agent `Context`.

## Python SDK

```python
from catdroid import CatDroidSession, ManifestSpec

session = CatDroidSession(alias="hunt1", pkg="dev.catdroid.demo")
spec = ManifestSpec(package_name="dev.catdroid.demo", target_sdk=35)
try:
    session.spawn(spec, alias="hunt1", install_timeout=60.0)
    print(session.env()["data"]["selinux_context"])
    print(session.surface("com.target.app")["data"]["resolver_components"])
    dex = session.dex_run_java(code=open("Snippet.java").read(), class_name="demo.Snippet")
    print(dex["data"]["value"], dex["compile"]["size_bytes"])
finally:
    session.despawn(alias="hunt1", pkg="dev.catdroid.demo")
```

Run the full example: `python examples/sdk_quickstart.py [serial] [target_package]`.

## MCP server

```bash
catdroid mcp     # stdio JSON-RPC; stdout is reserved for the protocol
```

```json
{"mcpServers": {"catdroid": {"command": "catdroid", "args": ["mcp"]}}}
```

Tools: `catdroid_devices` (honors `CATDROID_SERIAL`, optional `serial` / `all_devices`),
`catdroid_device` (`install_apk` / `uninstall_apk` / `unlock` / `lock_state`),
`catdroid_spawn` (`spawn` / `despawn`, plus `unlock_pin_file`),
`catdroid_perm` (`presets` / `status` / `grant` / `revoke` / `set` / `request`),
`catdroid_recon`,
`catdroid_ui` (`confirm` / `dump` / `tap` / `wait` / `swipe` / `key` / `text` / `screenshot`),
`catdroid_activity`, `catdroid_broadcast`, `catdroid_provider`,
`catdroid_service`, `catdroid_binder`, `catdroid_socket`, `catdroid_sink_bait`,
`catdroid_dex_run`,
`catdroid_campaign` (`sweep` / `diff` / `deeplinks` / `provider_audit` / `batch` / `report`), and
`catdroid_demo` (`schema` / `validate` / `run`). `batch` runs 1–25 ops sequentially over the
keep-alive connection with optional `stop_on_error`. Three read-only resources are also
exposed for cheap orientation: `catdroid://devices`, `catdroid://presets`, and
`catdroid://probes`. Errors come back as JSON (`ok: false`), never as protocol failures;
oversized results are trimmed with `"_truncated": true` to protect the model context.

## Architecture

The host is a layered, plugin-extensible Python package:

- `catdroid/core/` — stdlib-only foundation (`errors`, canonical `envelope`, and generic `NamedRegistry`).
- `catdroid/adb/` — focused single-purpose host services: `transport` (`AdbTransport` & port-forward cache),
  `inventory` (`DeviceInventory`), `lockscreen` (`LockscreenController` using universal observable-state
  wake/unlock handling without ROM-specific branches), `installer` (`ApkInstaller`), unified
  `ui_hierarchy` + `ui_driver` (`UiDriver`), `ui_confirm`, `observer`, `surface`, and composed `AdbClient`.
- `catdroid/sdk/_*.py` — session mixins (`_base`, `_lifecycle`, `_ui`, `_recon`, `_ipc`,
  `_lowlevel`, `_perm`, `_campaign`, `_demo`) composed by `CatDroidSession`.
- `catdroid/cli/cmd_*.py` — split Typer command groups (`recon`, `activity`, `broadcast`,
  `provider`, `service`/`handle`, `sink`/`bait`, `m3`, `perm`, `ui`, `campaign`, `demo`) plus `unlock`.
- `catdroid/mcp/tools_*.py` — 16 orthogonal MCP tools (`core`, `ui`, `ipc`, `lowlevel`, `campaign`, `demo`);
  `catdroid/campaign/` — sweeper, diff engine, and report renderer.
- `catdroid/demo/` — native ADB `screenrecord` (`recorder.py`), registry-driven `scenario.py`/`runner.py`,
  and extensible `demo/ops/` (`DemoOp` subclasses decorated with `@register_demo_op` auto-wire schema,
  validation, and execution with zero runner/scenario edits).
- `catdroid/spawn/` — pure-Python AXML synthesis **and parsing** (components, intent filters,
  permissions, FileProvider paths); `catdroid/protocol/` — NDJSON protocol and `ParcelCodec`.

`AgentClient` keeps the NDJSON socket alive and reuses a cached `adb forward` per probe, so
sweeps, diffs, and MCP `batch` runs avoid reconnect cost, while warming cold connections before
non-idempotent ops and guarding against unsafe retries (`ERR_AMBIGUOUS_EXECUTION`,
`CommandRouter` same-epoch request-ID deduplication). `ProviderHandler` distinguishes missing or
invisible providers (`not_found`) from exported/permission denials (`denied`, `ERR_PROVIDER_PERMISSION`
with `missing_permission`); `--queries-*` declares Android 11+ `<queries>` package visibility only
and never grants access permissions. `SinkStore` atomically persists bait routes and captured sink
events in app-private files across probe process restarts. `ParcelCodec` covers the usual
primitives plus `parcelable:clip_data`, `parcelable:pending_intent`, and `parcelable:pfd`.

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md) — architecture, security model, protocol, roadmap.
- [`skills/catdroid/SKILL.md`](skills/catdroid/SKILL.md) — agent hunting playbook: loop, outcome
  semantics, typed Parcel shorthand, DEX templates.
- [`examples/`](examples) — DEX snippets, SDK quickstart, and declarative [`demo_scenario.json`](examples/demo_scenario.json).
- [`SECURITY.md`](SECURITY.md) — authorized testing scope, reproducible agent DEX verification, and vulnerability disclosure.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — dev setup, invariants, and PR checklist.
- [`CHANGELOG.md`](CHANGELOG.md) — release history.
- Reproducible agent DEX: `python3 scripts/build_agent.py` rebuilds
  `cli/src/catdroid/assets/agent-classes.dex` and `catdroid-api.jar` directly from `agent/src/`.

## Safety and limitations

CatDroid is for **authorised security testing only**. It installs a real app on the device;
only use devices you own or have explicit permission to test. Prefer `targetSdk >= 30` on
production devices, use one alias per investigation, and always despawn.

No root, no hooking, no decompilation: results reflect the probe's real app sandbox
(zero permissions by default, or the permission combination configured via `--perm` /
`--perm-preset` / `catdroid perm`). Hidden-API access uses a pure-Java `HiddenApiBypass` fallback
chain (`unsafe_dynamic` → `double_reflection` → `direct_reflection`, best-effort across ROMs). Guarded UI auto-confirmation (`--auto-confirm`) taps
safe installer/permission confirmation buttons only and aborts immediately (`ERR_INSTALL_REQUIRES_AUTH`)
if password/PIN/account verification appears.

## License

MIT — see [LICENSE](LICENSE).