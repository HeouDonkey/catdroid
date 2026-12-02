# Changelog

All notable changes to CatDroid are documented in this file.

## [0.1.0] - 2026-12-02

Initial open-source release of CatDroid — an AI-agent-native, zero-permission dynamic security
probe for non-rooted Android 10–17 (API 29–37).

### Highlights

- **Pure-Python APK morphing & agent protocol (`M1`–`M2`)**
  - Zero-Gradle `build_agent.py` compiling `agent-classes.dex` (<= 180 KB, zero JNI) and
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
