# Changelog

All notable changes to CatDroid are documented in this file.

## [0.1.0] - 2026-12-03

Initial open-source release of CatDroid — an AI-agent-native, zero-permission dynamic security
probe for non-rooted Android 10–17 (API 29–37).

### Highlights

- **Pure-Python APK morphing & agent protocol (`M1`–`M2`)**
  - Zero-Gradle `build_agent.py` compiling `agent-classes.dex` (<= 200 KB, zero JNI) and
    `catdroid-api.jar`.
  - Pure-Python binary AXML synthesizer + APK Signature Scheme v2 signer (`catdroid spawn`).
  - UID-gated `BootstrapProvider` + `LocalServerSocket` NDJSON transport (`CatDroidSession`).
  - 4-component IPC probing (`activity` BAL trampoline + `for_result` + `auto_read_uri`,
    `broadcast` ordered/dynamic listen, `provider` `UnstableClient` query/call/read/write,
    `service` start/stop/bind/Messenger), passive `sink` ring buffer, and `bait` responders.
- **Raw Binder, Hidden API bypass, sockets & in-memory DEX (`M3`)**
  - Pure-Java `HiddenApiBypass` fallback chain (`unsafe_dynamic` -> FreeReflection-style
    `double_reflection` -> `direct_reflection`) with post-exemption verification.
  - Hidden AIDL introspection and direct invocation: `catdroid binder inspect`,
    `catdroid binder invoke`, and `catdroid binder transact --method <name>`.
  - `catdroid socket probe` across abstract/filesystem/reserved UNIX-domain sockets.
  - In-memory `catdroid dex run` (`aidl` + `javac` + `d8`, SHA-256 cached) with Hidden API
    exemption enabled by default (`--no-exempt-hidden-api` to disable), compile-only `--cp`, and
    on-the-fly `--aidl` compilation against `framework.aidl`.
- **Installation UI automation & composable permissions**
  - Standalone `catdroid install` with guarded `uiautomator` auto-confirm (`catdroid ui confirm`)
    and `--reinstall-on-conflict`.
  - Dynamic permission & AppOps control (`catdroid perm presets/status/grant/revoke/set/request`
    + `catdroid_perm`).
- **Modular host, keep-alive transport & AXML reader**
  - Modular `sdk/_*.py`, `cli/cmd_*.py`, `mcp/tools_*.py`, and `campaign/` architecture.
  - Persistent keep-alive NDJSON TCP connections with cached `adb forward`.
  - Pure-Python AXML parser enriching `catdroid surface` with manifest components, deep links,
    and FileProvider XML paths directly from installed APKs.
- **Security audit campaigns, multi-user & MCP 2.0 (`M4`+)**
  - `PendingIntent` sink capture & fill-in replay (`sink pending-intents`, `sink fire-pi`),
    extended Manifest morph flags, `catdroid vis deeplinks`, `catdroid provider audit`,
    `ParcelCodec` support for `clip_data`/`pending_intent`/`pfd`, and `--user` / `devices --users`.
  - `catdroid sweep`, `catdroid diff`, and `catdroid report` (`evidence.json` + `report.md`).
  - MCP 2.0 stdio server (`catdroid mcp`) exposing 13 token-budgeted tools (including
    `catdroid_campaign` with `batch` 1–25 ops) and 3 read-only resources (`catdroid://devices`,
    `catdroid://presets`, `catdroid://probes`).
- **Reliability, SAF grants, UI automation & DEX sessions**
  - Replay-safe NDJSON transport (`CommandRouter` epoch-scoped request deduplication,
    `expected_epoch` enforcement, `ERR_AMBIGUOUS_EXECUTION`, explicit `retried`/`deduped` flags).
  - ContentProvider permission denial classification (`resolveContentProvider` separating
    `ERR_PROVIDER_PERMISSION` / `ERR_PROVIDER_NOT_EXPORTED` from `not_found`), stateful
    `--apply-updates` bait provider, atomic disk-backed `SinkStore` persistence across process
    restarts, and `devices -s --json`.
  - Settled `activity start --observe` (`--observe-delay-ms` / `--observe-filter`) with OEM
    intent redirect detection (`component_mismatch`, `vis resolve`
    `default_component`/`resolution_note`), `--activity-multiple-task` trampoline isolation,
    `--for-result --persist-grant` (`takePersistableUriPermission` + `self_grant` fallback + `env`
    `persisted_uri_permissions`), `provider call` auto `extras["uri"]` injection, and SAF
    tree/directory listing in `--auto-read-uri`.
  - Native ADB UI automation (`catdroid ui dump/tap/wait/swipe/key/text` + MCP `catdroid_spawn`
    UI actions) with Android 17 `uiautomator` teardown resilience.
  - Persistent named DEX sessions (`catdroid dex run --session`), epoch-scoped `ProbeContext`
    shared state, and `catdroid dex status` / `dex reset --interrupt-all`.
