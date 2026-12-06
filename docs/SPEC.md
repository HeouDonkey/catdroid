# CatDroid Technical Specification (v0.1)

**CatDroid** is an AI-Agent-native, CLI-first dynamic security probe for **non-rooted Android devices (Android 10–17 / API 29–37)**. It runs IPC, Binder, filesystem, and in-memory DEX probes from a **real zero-permission third-party app sandbox** (`untrusted_app`), paired with host-side ADB observation and instant binary-rewritten probe spawning (`spawn`).

---

## 1. Scope & Non-Goals

CatDroid focuses strictly on **device-side sandbox execution + host-side observation**:
- **Does**: Zero-permission sandbox execution (`env`, `vis`, `fs`, `activity`, `broadcast`, `provider`, `service`, `binder`, in-memory `dex`, passive `sink`, active `bait`), instant manifest morphing (`spawn`), and host-side `surface` + `--observe` evidence capture.
- **Does NOT**:
  - Static analysis / decompilation (no bundled JADX or apktool).
  - Server-side runtime hooking (does not replace Frida or `binder-trace`).
  - Standalone SRC submission PoC APK generator (though `dex run` entrypoints are clean Java).

---

## 2. Dual-Perspective Architecture

1. **Execution Layer (100% Zero-Permission `untrusted_app` Sandbox)**
   - Every probe/exploit action executes inside the installed CatDroid agent process.
   - `adb shell` (`uid=2000`) NEVER impersonates the attacker for component/Binder/filesystem probes, preserving real SELinux, package visibility, and permission enforcement results.
   - Default probe APK requests **zero `<uses-permission>`** (not even `INTERNET`).

2. **Host ADB Control & Observation Layer**
   - Manages device selection (`-s/--serial` / `CATDROID_SERIAL`), `adb forward` socket tunnels, and silent process wakeup via `BootstrapProvider`. Multi-device safety: `list_devices`, `catdroid devices`, `catdroid doctor`, and MCP `catdroid_devices` filter by `-s`/`CATDROID_SERIAL` **before** issuing any per-device `getprop`/`pm`/`users` call (use `--all` / `all_devices=True` to explicitly probe every connected device).
   - `surface <pkg>`: Parses `adb shell dumpsys package <pkg>` (shell view) and optionally merges zero-permission `vis.package` (sandbox view) to highlight visibility and export gaps.
   - `--observe`: Captures bounded time-window `logcat` exceptions, SELinux `avc: denied` lines, top Activity transitions, and target PID crash/restart status (with `--observe-delay-ms` settle wait and case-insensitive `--observe-filter` substrings).

---

## 3. Pure-Python `spawn` Engine

- **Zero Gradle / Zero `R.java`**: The Java agent uses zero external dependencies and zero Android resources (`resources.arsc`), referencing all components by absolute class name under `dev.catdroid.agent.*`.
- **Static `agent-classes.dex`**: Precompiled with `javac --release 11` + `d8 --min-api 29` and bundled in `catdroid/assets/agent-classes.dex`.
- **Binary Manifest Synthesis**: Pure Python compiles `ManifestSpec` directly into binary AXML (`UTF-16LE` string pool, `0x0180` resource ID map, `android:attr` IDs strictly sorted ascending per element for `ResXMLParser` binary search, strongly typed int/bool/ref attributes, auto `exported="true"` when `<intent-filter>` is present and `targetSdk >= 31`).
- **APK Packaging & Signing**:
  - 4-byte-aligned `classes.dex` (`ZIP_STORED`) + compressed `AndroidManifest.xml` (`ZIP_DEFLATED`).
  - Pure-Python **APK Signature Scheme v2** (`RSASSA-PKCS1-v1_5` SHA-256, `0x0103`), compatible with Android 7–17 (`targetSdk >= 30` compliant).
  - Persistent per-machine signing key at `~/.config/catdroid/keys/default.pem` (`0600`) for fast `-r` upgrades, with `--fresh-key` to test signature changes.
- **Dual-Mode Permissions & `<queries>`**: Default probe APK requests **zero `<uses-permission>`** (`ManifestSpec` baseline), while `spawn --perm / --perm-preset / --grant` and `catdroid perm` (`grant`, `revoke`, `set`, `request`) support shorthand normalization, 15 composable presets, AppOps special permissions (`appops set`), hot `pm grant/revoke`, seamless Manifest morphing with full `ManifestSpec` state preservation, disclosure of OS-synthesized `auto_added_permissions` (e.g., `ACCESS_LOCAL_NETWORK`), and real on-device `Activity.requestPermissions()` via `TrampolineActivity` (`perm.prepare` / `perm.await`). `--queries-pkg` / `--queries-action` / `--queries-authority` only expand Android 11+ package visibility (`<queries>`); they never grant component or ContentProvider access permissions (`resolveContentProvider` separates visibility `not_found` from `denied` via `ERR_PROVIDER_NOT_EXPORTED` / `ERR_PROVIDER_PERMISSION` + `missing_permission`).
- **Automated APK Install, Uninstall & Guarded UI Confirmation**: `ApkInstaller` (composed by `AdbClient`) supports both synthesized probe APKs and standalone local APKs (`catdroid install` / MCP `catdroid_device(action="install_apk")`), handles `INSTALL_FAILED_DEPRECATED_SDK_VERSION` (`--bypass-low-target-sdk-block`) and signature/downgrade conflicts (`reinstall_on_conflict`), and runs a `uiautomator`-based confirmation watcher (`--auto-confirm`) for safe install and `GrantPermissionsActivity` dialogs—aborting immediately (`ERR_INSTALL_REQUIRES_AUTH`) whenever a password/PIN/input field is present, flagging lockscreens (`screen_locked`, `lockscreen_detected`), and supporting `--unlock-pin-file <path|->` and standalone `catdroid unlock` / `catdroid_device(action="unlock"|"lock_state")` (`LockscreenController` uses universal observable-state `KEYCODE_WAKEUP` → `KEYCODE_POWER` wake fallback and `KEYCODE_VOLUME_UP` pocket/anti-mistouch dismissal without ROM-specific branches, pipes PIN strictly over stdin using per-digit `KEYCODE_0..KEYCODE_9` for numeric PINs or `input text` fallback for alphanumeric passwords, verifies keyguard dismissal plus `dumpsys trust` `deviceLocked=false`, and fails fast with `ERR_ENVIRONMENT_BLOCKED` / `outcome="environment_blocked"` + `next_steps` if AOD/anti-mistouch cannot be cleared or `ERR_UNLOCK_FAILED` if PIN entry leaves the screen locked; never logged). Symmetric standalone package removal is exposed via `catdroid uninstall <pkg>` / `CatDroidSession.uninstall_apk()` / `catdroid_device(action="uninstall_apk")`.
- **Multi-Persona Isolation (`--alias`)**:
  - When `--pkg` is omitted, `--alias <alias>` automatically derives `dev.catdroid.agent.<alias>` (`derive_package_for_alias`, while `"default"` keeps `dev.catdroid.agent`), so multiple personas (`default`, `victim`, `atk`, `legacy` with `targetSdk=27`, `spoof`) coexist without package conflicts; each binds its own socket (`localabstract:catdroid_<pkg>`) and authorities (`<pkg>.catdroid.bootstrap`, `<pkg>.catdroid.sink`).
  - Low `targetSdk` installations on Android 14–17 automatically pass `--bypass-low-target-sdk-block`.

---

## 4. Zero-Perm Communication, Security & NDJSON Protocol

1. **Dual-Channel Wakeup**:
   - **Default Silent Wakeup**: `adb -s <serial> shell content call --uri content://<pkg>.catdroid.bootstrap --method wakeup` unfreezes Cached App Freezer / OEM tombstones in ~40ms with no UI flash.
   - **Foreground Trampoline (M2)**: Two-phase `TrampolineActivity` (`@android:style/Theme.Translucent.NoTitleBar`, no `screenOrientation`) bypasses Android 10+ BAL (`--mode trampoline|direct`).

2. **Peer UID Gate (Closing Drozer's Local Hijack Flaw)**:
   - `BootstrapProvider` enforces `Binder.getCallingUid() ∈ {2000 (SHELL), 0 (ROOT), Process.myUid()}`.
   - `LocalServerSocket("catdroid_" + pkg)` enforces `client.getPeerCredentials().getUid() ∈ {2000, 0, Process.myUid()}` before reading any byte.

3. **NDJSON Framing & `ok` vs `outcome` Semantics**:
   - Request: `{"id":"req_01","op":"<op>","timeout_ms":5000,"params":{...}}\n`
   - Event (optional streaming, e.g. `broadcast.listen`): `{"id":"req_01","type":"event","ts":...,"data":{...}}\n`
   - Result:
     ```json
     {
       "id": "req_01",
       "type": "result",
       "ok": true,
       "outcome": "allowed|denied|target_exception|target_died|timeout|not_found|error",
       "epoch": "a1b2c3d4",
       "pid": 12345,
       "duration_ms": 12,
       "data": {},
       "error": null
     }
     ```
   - `ok: false` is strictly for tool/protocol/argument errors; target `SecurityException` or crashes return `ok: true` with structured `outcome` and extracted `missing_permission`, keeping `--json` exit code `0` for AI agents.
   - Process `epoch` scopes `HandleRegistry` Binder/ServiceConnection handles across restarts (`ERR_STALE_HANDLE`).
4. **Keep-Alive Transport, Replay Safety & Persistence**: `AgentClient` holds the NDJSON TCP connection open across requests and reuses one cached `adb forward` per probe/alias, so surface sweeps, diffs, and `catdroid_campaign(action="batch")` pay the handshake cost once instead of per operation. Only `IDEMPOTENT_OPS` retry freely with `retried` / `retry_count` / `retry_reason` metadata; non-idempotent ops warm cold/stale connections with `ping` first, retry solely via `same_epoch_dedupe` when `CommandRouter`'s epoch-scoped `req_id` dedupe cache is intact (`deduped: true`), and fail safely with `ERR_AMBIGUOUS_EXECUTION` if the agent restarts or times out after send. `SinkStore` atomically persists sink events and bait routes (`--apply-updates` included) in app-private storage so captures survive `am force-stop` or LMK kills.

---

## 5. Host Modularity, Campaigns & Agent Surface

### 5.1 Modular host layout

The Python host follows a layered one-way DAG (`core` → `adb` → `protocol`/`demo`/`campaign` → `sdk` → `cli`/`mcp`):

- `catdroid/core/` — stdlib-only foundation (`errors.py`, canonical `envelope.py`, and generic `NamedRegistry` in `registry.py`).
- `catdroid/adb/` — focused host services: `transport.py` (`AdbTransport`, `_FORWARD_CACHE`), `inventory.py` (`DeviceInventory`, `list_devices`), `lockscreen.py` (`LockscreenController`, universal observable-state wake/unlock), `installer.py` (`ApkInstaller`), unified `ui_hierarchy.py` + `ui_driver.py` (`UiDriver`), `ui_confirm.py`, `observer.py`, `surface.py`, and slim composed facade `client.py`.
- `catdroid/sdk/_base.py`, `_lifecycle.py`, `_ui.py`, `_recon.py`, `_ipc.py`, `_lowlevel.py`, `_perm.py`, `_campaign.py`, and `_demo.py` — session mixins composed by `CatDroidSession` (plus `transport`/`inventory`/`lockscreen`/`installer`/`ui_driver` sub-handles).
- `catdroid/cli/cmd_recon.py`, `cmd_activity.py`, `cmd_broadcast.py`, `cmd_provider.py`, `cmd_service.py`, `cmd_sink_bait.py`, `cmd_m3.py`, `cmd_perm.py`, `cmd_ui.py`, `cmd_campaign.py`, and `cmd_demo.py` — split Typer command groups (with `cmd_ipc.py` re-exports) plus top-level `catdroid unlock`.
- `catdroid/mcp/_core.py`, `tools_core.py`, `tools_ui.py`, `tools_ipc.py`, `tools_lowlevel.py`, `tools_campaign.py`, and `tools_demo.py` — 16 orthogonal MCP tools + 3 resources, with SDK names re-exported through `catdroid.mcp.server`.
- `catdroid/campaign/` — bounded sweeper, cross-session diff, and evidence report renderer.
- `catdroid/demo/` — native ADB `screenrecord` (`ScreenRecorder`, `ShowTouchesScope`, screenshot/ffprobe helpers), registry-driven `scenario.py` + `runner.py`, and extensible plugin ops in `demo/ops/` (`DemoOp` subclasses registered via `@register_demo_op`).

### 5.2 Manifest analysis and morphing

- A pure-Python AXML **parser** reads components, attributes, intent filters, permissions, `<path-permission>` (`path`/`pathPrefix`/`pathPattern`/`pathSuffix`/`pathAdvancedPattern` with shared `android:permission` filling both `read_permission` and `write_permission`), `<grant-uri-permission>` patterns, and FileProvider `meta-data` paths on the host; `catdroid surface` merges that manifest view with `dumpsys` and sandbox visibility.
- Manifest morph extensions cover `--probe-task-affinity`, `--probe-launch-mode`, `--sink-read-perm`, and `--sink-write-perm` (plus filters, queries, authorities, and meta-data).
- Guarded `catdroid ui confirm` / `catdroid_ui(action="confirm")` auto-taps safe install and permission dialogs and aborts on credentialed prompts; general `catdroid ui dump|tap|wait|swipe|key|text|screenshot` (and corresponding `catdroid_ui` actions) drive SAF pickers and arbitrary system/target UIs via selector or coordinate matching. `catdroid demo schema`, `catdroid demo init`, `catdroid demo validate`, and `catdroid demo run` (and `catdroid_demo`) provide schema discovery (built dynamically from `DEMO_OPS`), starter templates, offline scenario checks, and end-to-end ADB MP4 recording + declarative JSON UI playback (`demo-trace.json` with relative paths within `output_dir`, top-level `warnings` / `passed_with_warnings`, `--strict` enforcement against launcher fallback or black screens, APK-manifest vs OS-auto-added permission comparison via `allow_os_auto_added`, `video-sha256.txt`, PNG/XML captures).
- Activity launch observation (`activity start --observe`) wraps the full `activity.prepare` → `start_trampoline` → `activity.await` lifecycle, waits out `--observe-delay-ms` and transient Trampoline transitions before sampling `top_activity_after`, reports `resolved_component`/`resolved_candidates`, and flags `observation.component_mismatch` whenever an OEM framework (e.g. HyperOS/MIUI) redirects an implicit intent at runtime.
- `--persist-grant` calls `takePersistableUriPermission()` inside `TrampolineActivity.onActivityResult()` before finishing (with process-scoped `grantUriPermission` fallback), and `env.info` reports `persisted_uri_permissions`. `--auto-read-uri` detects SAF tree/directory URIs and lists children via `DocumentsContract.buildChildDocumentsUriUsingTree()` instead of calling `openInputStream()`. `provider call` accepts either a positional URI or `--uri`, shows usage examples in `--help`, and automatically populates `extras["uri"]` (Parcelable `Uri`) when the URI includes a non-trivial path or query (`--uri-extra`/`--no-uri-extra` overrides).
- Persistent `dex run --session <name>` caches the `InMemoryDexClassLoader` and static fields inside the agent epoch, `ProbeContext.state()`/`getState()`/`putState()` share in-memory objects across calls, and `dex status` / `dex reset` inspect and manage live DEX-spawned background threads (`--interrupt-all` interrupts every live DEX-spawned thread, scoped to `--session` when given; `--interrupt-name`/`--interrupt-thread-id` target a subset).

### 5.3 Deep links, providers, PendingIntents, multi-user

- `catdroid vis deeplinks <pkg>` synthesizes sample VIEW URIs from manifest filters and the resolver table, resolves them from the sandbox, and optionally launches them.
- `catdroid provider audit <authority|uri>` probes read/call/write boundaries with safe `/catdroid_probe` paths instead of destructive mutations.
- The sink captures PendingIntents (`catdroid sink pending-intents`) and can fire them back with fill-in Intents (`catdroid sink fire-pi`).
- `--user <id>` threads the Android user id through ADB commands, state records, spawn/despawn, and sessions; `catdroid devices --users` lists work profiles.
- `ParcelCodec` extends typed shorthands with `parcelable:clip_data`, `parcelable:pending_intent`, and `parcelable:pfd`.
- **Hidden AIDL & DEX ergonomics**: `HiddenApiBypass` uses a verified fallback chain (`unsafe_dynamic` → FreeReflection-style `double_reflection` → `direct_reflection`). `catdroid binder inspect` reflects `<descriptor>$Stub` methods and `TRANSACTION_*` codes, `catdroid binder invoke` calls hidden AIDL methods directly through `Stub.asInterface(IBinder)`, `catdroid binder transact --method <name>` resolves transaction codes automatically, and `dex run` enables HiddenApiBypass by default while supporting `--cp/--classpath` compile-only JARs and `--aidl` compilation against `framework.aidl`.

### 5.4 Campaigns, MCP tools, and resources

- `catdroid sweep <pkg>` probes exported activities/services/receivers/providers within `--limit`, with `--active`, `--launch-activities`, and `--include-protected` controls.
- `catdroid diff <pkg>` compares `surface`, bounded `sweep`, or one replayed `op` across two aliases, devices, packages, or Android users.
- `catdroid report` writes `evidence.json` + `report.md` from env/surface/sink/sweep sections; a single unavailable section is captured as `ok: false` rather than losing the report.
- The MCP server exposes sixteen orthogonal tools: `catdroid_devices`, `catdroid_device` (`install_apk`/`uninstall_apk`/`unlock`/`lock_state`), `catdroid_spawn` (`spawn`/`despawn`), `catdroid_perm`, `catdroid_recon`, `catdroid_ui` (`confirm`/`dump`/`tap`/`wait`/`swipe`/`key`/`text`/`screenshot`), `catdroid_activity`, `catdroid_broadcast`, `catdroid_provider`, `catdroid_service`, `catdroid_binder`, `catdroid_socket`, `catdroid_sink_bait`, `catdroid_dex_run`, `catdroid_campaign` (`sweep`, `diff`, `deeplinks`, `provider_audit`, `batch` for 1–25 ops over one keep-alive connection, and `report`), and `catdroid_demo` (`schema`, `validate`, `run`).
- Three read-only MCP resources — `catdroid://devices`, `catdroid://presets`, `catdroid://probes` — return JSON for cheap agent orientation without consuming a tool call.

---

## 6. v0.1 Milestone Roadmap (M1–M4)

All four v0.1 milestones are complete; the current release is **v0.1.0**.

- **M1 (done)**: Monorepo skeleton, zero-Gradle `build_agent.py`, pure-Python `spawn` (AXML + Sig v2 + multi-alias), `BootstrapProvider` + `LocalServerSocket` UID-gated NDJSON channel, `doctor`, `devices`, `env`, `vis`, `fs` (via `android.system.Os`), `surface`, `--observe`, and Android 17 `HiddenApiBypass` spike.
- **M2 (done)**: 4-component IPC (`TrampolineActivity` 2-phase BAL bypass + `for_result` + `auto_read_uri`, `broadcast` ordered/dynamic listen with `RECEIVER_EXPORTED`, `provider` `UnstableClient`, `service` start/bind/Messenger) + passive `sink` ring buffer + active `bait` (`ProbeProvider`/`ProbeActivity`).
- **M3 (done)**: Pure-Java `HiddenApiBypass` + `ServiceManager` + declarative `Parcel` (`binder transact` with common `Parcelable`s & shared `HandleRegistry`) + `LocalSocket` UNIX/abstract socket probing + in-memory `dex run` (`javac + d8` -> `InMemoryDexClassLoader`, dual `(Context, JSONObject)` and `ProbeContext` entrypoints).
- **M4 (done)**: Release polish — stable Python SDK (`CatDroidSession`, `ManifestSpec`, typed errors, `dex_run_java`, `install_timeout`), thin stdio MCP server (`catdroid mcp`, token-budgeted tools with `truncate_for_llm`), agent `SKILL.md`, README/LICENSE/examples, and an automated regression suite (`cli/tests/`).
- **v0.1.x+ enhancements**: Standalone `catdroid install`, guarded `uiautomator` auto-confirm for install and runtime permission dialogs, conflict reinstall recovery, composable permission presets & AppOps mapping, `catdroid perm` (`presets`/`status`/`grant`/`revoke`/`set`/`request`), 12th MCP tool `catdroid_perm`, keep-alive NDJSON transport with cached ADB forwards, pure-Python AXML manifest/FileProvider parsing and manifest-enriched `surface`, `catdroid_spawn(action="ui_confirm")`, PendingIntent capture (`sink pending-intents`/`sink fire-pi`), manifest morph extensions (`--probe-task-affinity`/`--probe-launch-mode`/`--sink-read-perm`/`--sink-write-perm`), deep-link audit (`vis deeplinks`), ContentProvider audit (`provider audit`), `ParcelCodec` `clip_data`/`pending_intent`/`pfd`, multi-user `--user`/`devices --users`, campaigns (`sweep`/`diff`/`report`), the 13th MCP tool `catdroid_campaign` with `catdroid://devices`, `catdroid://presets`, and `catdroid://probes` resources, plus hidden-AIDL `binder inspect`/`invoke`/`transact --method`, multi-strategy `HiddenApiBypass` fallbacks, and `dex run` default exemption with `--cp`/`--aidl`.

Post-0.1 candidates (not in scope): vendor-ART hidden-API fallbacks, richer `Parcelable`
coverage, and MCP prompts/templates around captured evidence.
