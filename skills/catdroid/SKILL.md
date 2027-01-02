---
name: catdroid
description: >
  Use CatDroid to hunt Android IPC, Binder, filesystem, and DEX trust-boundary bugs on a
  non-rooted device from a real zero-permission third-party app sandbox. Triggers: Android
  security testing, Android IPC fuzzing, Binder transact, exported component probing,
  ContentProvider/SELinux checks, service or broadcast exploitation, dynamic analysis,
  Frida-free probing, CatDroid, catdroid spawn/binder/dex, "test this app on my phone".
---

# CatDroid hunting skill

CatDroid installs a throwaway, **zero-permission** Android app (the *probe*) and executes every
IPC/Binder/filesystem/DEX action **inside that sandbox** (`uid=10xxx`, SELinux
`untrusted_app`). Results therefore show the *real* enforcement a third-party attacker would
hit, which `adb shell` (`uid=2000`) cannot reproduce. A host-side ADB layer adds observation
(`dumpsys`, logcat, AVC denials) and fast manifest morphing.

## Preflight (always)

```bash
catdroid doctor --json                   # toolchain, agent DEX, devices
catdroid devices -s <serial> --json       # filter devices + installed probe aliases
export CATDROID_SERIAL=<serial>   # or pass -s on every command
```

Safety rules that are never optional:

- Only touch devices you are authorised to test. Ask before installing on a physical phone
  that is not yours; **never** install on a device belonging to another person.
- `targetSdk=29` is the default and installs cleanly on Android 10–17 without
  `--bypass-low-target-sdk-block`, giving unrestricted package visibility so most `<queries>`
  reinstalls disappear. Pass `--target-sdk 35` / `37` explicitly only when testing Android 11+
  high-SDK visibility or behavior restrictions.
- Reuse installed probes before spawning new ones (do not `spawn` unless required).
  Serialize runs with one alias per investigation (`--alias hunt1`). Clean up afterwards
  (`catdroid despawn --alias hunt1`; shared/reused aliases remove only the alias without
  uninstalling the backing probe). Verify `adb forward --list` is empty when tearing down fully.

## The hunting loop

### 1. Identify and spawn (Reuse-First) or pre-build reusable probes

```bash
# Default target_sdk=29 (full package visibility without <queries>); reuses compatible live probes:
catdroid spawn --alias hunt1 --json
# Reserve a reusable mutable slot once, then morph in-place via `adb install -r` without new package names:
catdroid spawn --alias slot --mutable-slot --json
catdroid spawn --alias proc_test --process com.example.target --json   # sets <application android:process>
# Force rebuild + install only when truly needed:
catdroid spawn --alias hunt1 --force-reinstall --json
# Explicitly test high-SDK (Android 11+ / 15+) behavior restrictions:
catdroid spawn --alias sdk35 --target-sdk 35 --queries-pkg com.target.app --json
# Reconcile live probes / clear cooldown without installing:
catdroid reconcile --json
catdroid spawn --reconcile --json
# Pre-build/install reusable long-lived probes (zero vendor hardcoding):
catdroid spawn --alias universal --perm-preset universal --build-only --out ./universal.apk --json
catdroid spawn --alias permbox --perm-preset permbox --build-only --out ./permbox.apk --json
catdroid spawn --alias normal-all --device-normal-perms --build-only --out ./normal-all.apk --json
# Note: --perm-preset normal-all is equivalent to --device-normal-perms (scans protectionLevel=normal on device).
# Note: --queries-* only adds Android 11+ <queries> visibility; it NEVER grants access permissions.
# install any standalone target/PoC APK with auto-confirm & conflict recovery:
catdroid install ./target.apk --grant --reinstall-on-conflict --json
# inspect lock state or unlock a PIN-locked device (stdin/file only, never logged):
catdroid unlock --state-only --json
catdroid unlock --unlock-pin-file ./pin.txt --json
```

`spawn` runs **Reuse-First** before building or calling `adb install`: it reconciles live
installed probes from `dumpsys package` (healing stale `state.json` aliases such as `default`)
and reuses any compatible online probe (`reused: true`, `reused_reason`: e.g.
`queries_skipped_for_target_sdk_le_29`, `exact_probe_match`, or `existing_probe_covers_spec`).
Zero-permission requests never reuse a high-permission probe (`permbox`/`normal-all`), custom
spoofed packages never reuse `dev.catdroid.agent`, custom `process_name` (`--process`) requests
only reuse probes running with the exact matching process name, and explicit `target_sdk=35`/`37`
requests never reuse a `target_sdk=29` probe.

When `--pkg` is not pinned and Reuse-First finds no matching probe, `spawn` (`--reuse-slot auto`,
the default) can reuse an already-installed **mutable slot** (`dev.catdroid.agent.slot*` or a
probe created with `--mutable-slot`) by recompiling AXML for that slot's package name and running
in-place `adb install -r` (`replaced_slot: true`), syncing `state.json` and clearing stale
permission leases on the slot while strictly protecting baseline probes (`default`, `universal`,
`normal-all`, `permbox`). Pass `--reuse-slot <alias_or_pkg>` to replace a specific non-protected
probe in place, or `--reuse-slot never` to force a new package name.

If an installer demands interactive authentication/CAPTCHA on a new package install, `spawn`/`install`
aborts with `ERR_INSTALL_REQUIRES_AUTH` and trips a per-device circuit breaker (default **600s**,
configured via `CATDROID_INSTALL_AUTH_COOLDOWN_S`, `0` disables). During a new-package cooldown,
new-package installs fail fast with `ERR_INSTALL_AUTH_COOLDOWN` listing installed probes to reuse,
while in-place `adb install -r` upgrades of already-installed mutable slots remain permitted (unless
an upgrade itself triggers auth). After finishing a manual install on the phone, run
`catdroid_spawn(action="reconcile")` (or `catdroid devices`) to sync `state.json` and clear the
cooldown automatically.

### 1b. Dynamic & composable permissions (`catdroid perm`)

```bash
catdroid perm presets --json                              # built-in presets (incl. normal-aosp, permbox) + AppOps
catdroid perm scan-normal --json                          # scan device generically for protectionLevel=normal perms
catdroid perm scan-dangerous --json                       # scan device generically for protectionLevel=dangerous perms
catdroid perm status --alias hunt1 --json                 # declared/granted/denied/appops
catdroid perm reset --alias universal --json              # zero-reinstall reset of dangerous/AppOps + clear active leases
catdroid perm grant CAMERA SYSTEM_ALERT_WINDOW --json     # hot pm grant/appops first; auto-morphs only if allowed
catdroid perm revoke READ_CONTACTS --json                 # hot revoke (L1 pm revoke -> L2 Android 13+ self-kill revoke)
catdroid perm set --preset zero --no-auto-morph --json    # converge without silent reinstall
catdroid perm request READ_CONTACTS --json                # real TrampolineActivity runtime prompt

# Temporary TTL-backed zero-reinstall Permission Leases (auto_morph disabled by default):
catdroid perm lease acquire CAMERA SYSTEM_ALERT_WINDOW --ttl 120 --owner hunt1 --reason "camera test" --alias universal --json
catdroid perm lease list --alias universal --json         # reaps expired leases by default (--no-reap / --include-expired)
catdroid perm lease renew <lease_id> --ttl 180 --alias universal --json
catdroid perm lease reap --alias universal --json         # reap expired leases and revoke orphaned permissions
catdroid perm lease release <lease_id> --alias universal --json   # or --all to release every active lease on this probe

catdroid ui confirm --kind auto --json                    # wake + auto-tap visible confirm UI
catdroid ui dump --clickable-only --json                  # normalize current foreground UI hierarchy
catdroid ui tap --text Allow --wait 5 --json              # tap element by text/desc/id/class or x/y
catdroid ui wait --activity DocumentsActivity --json      # wait for activity/element (also swipe/key/text)
```

Notes:
- **Single-install universal probe**: `build_universal_probe(alias="universal", target_sdk=29)`
  (or `catdroid spawn --alias universal --perm-preset universal`) installs once without `-g` and
  bundles device `normal` + `dangerous` + AOSP special permissions. `build_universal_probe`
  defaults to `include_health=False` to skip the 200+ `android.permission.health.*` permissions,
  avoiding AOSP `PermissionControllerServiceImpl.onOneTimePermissionSessionTimeout()`'s `O(G^2)`
  slowdown over large permission groups during self-revoke (opt in with `include_health=True` or
  `extra_permissions`).
- Shorthands (`CAMERA`) expand to `android.permission.CAMERA`; dotted names stay verbatim.
- `perm` always prefers hot `pm grant` / `pm revoke` / `appops` changes. Silent `auto_morph`
  reinstalls are blocked automatically during an active `ERR_INSTALL_REQUIRES_AUTH` cooldown
  (`ERR_INSTALL_AUTH_COOLDOWN`) or when `CATDROID_NO_AUTO_MORPH=1` (`ERR_AUTO_MORPH_DISABLED`),
  returning `missing_permissions`, `installed_probes`, and `matching_probes`.
- Restricted devices may deny `adb shell` `pm grant`/`revoke` (`shell_denied`): `spawn --grant` /
  `perm grant` automatically fall back to `perm request` UI confirmation when `--auto-confirm` is
  enabled; `perm revoke` / `perm reset` / lease release fall back from L1 `pm revoke` to L2
  Android 13+ `revokeSelfPermissionsOnKill` (zero reinstall) and only reinstall if auto-morph is
  explicitly permitted.
- **`perm reset`**: revokes all granted dangerous and special AppOps permissions without
  reinstalling, keeps normal install-time permissions, clears active leases for the probe, and
  reports `environment_clean`.
- **Permission Leases** (`catdroid perm lease ...`, MCP `catdroid_perm(action="lease_*")`, Python
  `with session.perm_lease(["CAMERA"], ttl_s=60) as lease:`): scoped by
  `(serial, user_id, package_name)` with TTL `1.0..3600.0`s (default `120.0`s), persisted
  atomically with file locking (`CATDROID_PERM_LEASE_FILE`). Overlapping leases are refcounted
  (releasing one keeps shared permissions live until all holding leases are released/expired),
  preexisting permissions outside active leases are never revoked, partial-grant failures roll
  back newly granted permissions and return `outcome="denied"`, and `auto_morph` defaults to
  `False` (raising `ERR_PERMISSION_NOT_DECLARED` rather than reinstalling silently).
- `SYSTEM_ALERT_WINDOW` and other special permissions are toggled via `appops set` and reported under `appops_allowed` (even when `checkSelfPermission` stays `denied`).
- On `targetSdk >= 36` / Android 17, requesting `INTERNET` causes the system to also synthesize `ACCESS_LOCAL_NETWORK` into `declared`; `perm set --preset zero` strips both cleanly.

### 2. Reconnaissance

```bash
catdroid env --json                                   # uid/pid/SELinux/granted perms/sandbox
catdroid vis packages --filter com.target --json       # what the sandbox can see
catdroid vis package com.target.app --json             # exported components, perms, flags
catdroid vis resolve --kind activity --action android.intent.action.VIEW \
  --data-uri https://example.com --json                    # who does the target resolve to?
catdroid vis deeplinks com.target.app --limit 25 --json    # synthesize + resolve exported deep links
catdroid surface com.target.app --json                 # dumpsys + manifest + sandbox visibility diff
catdroid fs /data/data/com.target.app --list-dir --json
```

`surface` is the fastest way to find **exported components with no permission** and
**components visible to a zero-permission app**. It is manifest-enriched: a pure-Python AXML
parser adds intent filters, attributes, permissions, and FileProvider paths even when
`dumpsys` output is sparse.

Add `--launch` to `vis deeplinks` to start each resolvable URI through the trampoline. Add
`--user <id>` to any session-scoped command (or use `catdroid devices --users`) to target a
work profile; state is scoped per user so the same alias can coexist across users.

### 3. Probe the component / kernel boundary

```bash
# Activities (BAL bypass trampoline by default)
catdroid activity start --action com.target.ACTION --component com.target/.SecretActivity --json
catdroid activity start --component com.target/.FileProviderActivity \
  --for-result --persist-grant --auto-read-uri --json
catdroid activity start --action android.intent.action.OPEN_DOCUMENT \
  --mime-type '*/*' --observe --observe-delay-ms 1200 --json  # checks component_mismatch

# Broadcasts (send, or passively listen)
catdroid broadcast send --action com.target.ACTION --extra "token=s:abc" --ordered --json
catdroid broadcast listen --action com.target.ACTION --duration-ms 8000 --json

# ContentProviders
catdroid provider query content://com.target.provider/secret --limit 5 --json
catdroid provider call content://com.target.provider/document/1 --method getSecret --json  # auto extras["uri"]
catdroid provider read content://com.target.provider/files/secret.txt --json
catdroid provider audit content://com.target.provider --check-write --json   # read/write boundary map

# Services + Messenger
catdroid service bind --action com.target.ACTION --json
catdroid service msg --handle-id sc_001 --what 1 --data cmd=s:dump --expect-reply --json
catdroid handle list --json

# Raw & hidden-AIDL Binder (no root)
catdroid binder list --json
catdroid binder ping --service activity --json
catdroid binder inspect --service activity --filter Monkey --json
catdroid binder invoke --service activity --method isUserAMonkey --json
catdroid binder transact --service activity --method isUserAMonkey --reply bool --json
catdroid binder transact --service activity --code PING --json

# UNIX-domain sockets the sandbox can reach
catdroid socket probe com.target.socket --namespace abstract --json
```

Every command accepts `--observe` to capture a bounded logcat window with target exceptions,
`avc: denied` lines, and Activity transitions. Add `--observe-delay-ms <ms>` for async
services/broadcasts and `--observe-filter <substring>` (repeatable, case-insensitive) for custom tags:

```bash
catdroid provider query content://com.target.provider/secret \
  --observe --observe-pkg com.target.app --observe-delay-ms 300 --observe-filter MyTag --json
```

### 4. Drop into Java for anything the CLI cannot express

`dex run` compiles Java on the host (`aidl` + `javac --release 11` + `d8 --min-api 29`, SHA-256
cached) and executes it **from memory** inside the probe — no APK rebuild, no root.
`HiddenApiBypass` is active by default (`--no-exempt-hidden-api` disables it).

```bash
catdroid dex run --file examples/dex_standalone_env.java \
  --class dev.catdroid.examples.StandaloneEnv --json

catdroid dex run --file examples/dex_service_probe.java \
  --class dev.catdroid.examples.ServiceProbe --arg service=activity --json

catdroid dex run --file Probe.java --cp hidden-stubs.jar --aidl ICustom.aidl --json

catdroid dex run --dex ./classes.dex --class com.x.Entry --method run --json

catdroid dex run --session s1 --code '...' --class com.x.Stateful --json
catdroid dex run --session s1 --class com.x.Stateful --method poll --json
catdroid dex status --session s1 --stack --json
catdroid dex reset --session s1 --clear-state --interrupt-all --json   # or --interrupt-name worker for a subset
```

Two entrypoint shapes are supported:

```java
// A. plain Android API only
public static org.json.JSONObject run(android.content.Context ctx, org.json.JSONObject args)

// B. full probe context (handles, ServiceManager, HiddenApiBypass)
public static org.json.JSONObject run(dev.catdroid.agent.api.ProbeContext ctx)
```

`ProbeContext` gives `context()`, `args()`, `packageName()`, `epoch()`, `getService(name)`,
`getHandle(id)`, `registerBinder(binder, source)`, `ensureHiddenApiExempt()`,
`state()`/`getState(k)`/`putState(k, v)`/`removeState(k)`, and `log(msg)`.
Return a `JSONObject`; captured stdout/stderr and `logs` come back in the result.

### 5. Passive and active interception

```bash
catdroid bait provider --column _id --column name \
  --rows-json '[{"_id":"1","name":"alice"}]' \
  --text "bait payload" --mime-type text/plain --apply-updates --json # mutating exported sink provider
catdroid bait activity --result-code -1 --action x.RESULT --extra token=s:ok --json
catdroid sink events --limit 50 --json                    # what the target sent us (persisted across restarts)
catdroid sink pending-intents --json                      # PendingIntents captured by the sink
catdroid sink fire-pi pi_001 --action com.target.ACTION --json  # fire one back with a fill-in Intent
catdroid despawn --alias hunt1 --json                     # cleanup
```

### 6. Campaigns and evidence

Scale single probes into bounded, reviewable campaigns:

```bash
# Sweep every exported component with a hard probe budget
catdroid sweep com.target.app --limit 30 --kinds activities,providers --json
catdroid sweep com.target.app --active --launch-activities --include-protected --json

# Compare two personas, devices, packages, or Android users
catdroid diff com.target.app --left-alias hunt1 --right-alias hunt2 --json
catdroid diff com.target.app --left-user 0 --right-user 10 --mode sweep --json
catdroid diff com.target.app --left-alias hunt1 --right-alias hunt2 --mode op --op env.info --json   # alias `env` also maps to `env.info`

# Export defensive evidence
catdroid report --target com.target.app --out catdroid-evidence --include-sweep --json
```

`report` always writes `evidence.json` and `report.md`; a section that cannot be collected is
recorded as `ok: false` instead of aborting the report. Campaigns are additive: active probes
and handle clean-up behave exactly as they do for their single-command equivalents.

## Reading results

Every `--json` command returns the same envelope:

```json
{"ok": true, "outcome": "denied", "epoch": "a1b2c3d4", "pid": 12345,
 "duration_ms": 12, "data": {}, "error": null}
```

**`ok` is about the tool, `outcome` is about the target.** A denied probe is a *successful
measurement* and exits `0`.

| `ok` | `outcome` | Meaning |
| --- | --- | --- |
| `true` | `allowed` | The sandbox action succeeded. Inspect `data` for what leaked. |
| `true` | `denied` | Target/SELinux refused. `data.missing_permission`, `error_type`, `message` explain why. |
| `true` | `target_exception` | The target component threw; details are usually the bug hint. |
| `true` | `target_died` | Target process crashed (`--observe-pkg` shows the tombstone window). |
| `true` | `timeout` | Binder/service call did not answer in time. |
| `true` | `not_found` | Component/authority/service/socket does not exist or is not visible. |
| `false` | `environment_blocked` | Screen asleep, AOD/dozing, or anti-mistouch blocked physical unlock/UI interaction (`ERR_ENVIRONMENT_BLOCKED`). |
| `false` | `error` | **You** made a mistake: bad args, stale handle, no device, protocol failure. |

Useful error codes: `ERR_NO_DEVICES`, `ERR_DEVICE_OFFLINE`, `ERR_ADB_TIMEOUT`,
`ERR_INSTALL_FAILED`, `ERR_INSTALL_BLOCKED_BY_UI`, `ERR_STALE_HANDLE`, `ERR_AMBIGUOUS_EXECUTION`,
`ERR_PROVIDER_PERMISSION`, `ERR_PROVIDER_NOT_EXPORTED`, `ERR_PROTOCOL`, `ERR_DEX_COMPILE`,
`ERR_SHELL_PERMISSION`.

Escalation heuristics:

- `not_found` (`ERR_NO_PROVIDER` / `provider_resolved: false`) on a component that `surface` says
  exists → it is not visible; add `--queries-pkg` / `--queries-authority` on spawn and retry.
  `<queries>` only controls package visibility and never grants access permissions.
- `denied` (`ERR_PROVIDER_PERMISSION` with `error.missing_permission`, `ERR_PROVIDER_NOT_EXPORTED`,
  or `avc: denied` in `--observe`) → permission/SELinux enforcement. Do NOT expect `<queries>` to
  bypass this; inspect permissions, test from another entry point, or use `--perm` intentionally.
- `target_exception` → often a missing permission check or a null-extra dereference; craft the
  intent precisely (extras, data URI, MIME, clip data) and replay.
- `allowed` + no visible data → look for side channels (`fs check`, `sink events`, logcat).

## Typed shorthand for Binder parcels

`--arg` (and MCP `args`) accepts shorthand strings or explicit typed dicts
(`{"t":"str","v":"x"}`), so you rarely need to hand-build JSON:

| Prefix | Parcel write | Example |
| --- | --- | --- |
| `s:`, `string:`, `str:` | `writeString` | `s:hello` |
| `str8:` | `writeString8` | `str8:abc` |
| `i:`, `int:`, `i32:` | `writeInt` | `i32:123` |
| `l:`, `long:`, `i64:` | `writeLong` | `i64:9007199254740993` |
| `z:`, `bool:` | `writeInt(0/1)` | `z:true` |
| `f:`, `float:`, `f32:` | `writeFloat` | `f:1.5` |
| `d:`, `double:`, `f64:` | `writeDouble` | `d:2.5` |
| `byte:` | `writeByte` | `byte:7` |
| `b64:`, `bytes:` | `writeByteArray` (base64) | `b64:AAECAw==` |
| `token:` | `writeInterfaceToken` | `token:android.app.IActivityManager` |
| `binder:` | existing `b_` handle | `binder:b_001` |
| `ia:`, `i32a:` | `int[]` | `i32a:1,2,3` |
| `la:`, `i64a:` | `long[]` | `i64a:10,20` |
| `sa:`, `stra:` | `String[]` | `sa:a,b,c` |
| `sal:`, `strl:` | `ArrayList<String>` | `sal:a,b` |
| `null` / `binder_null` | `writeNull*` | `null` |
| `parcelable:intent:{...}` | `Intent` | `parcelable:intent:{"action":"android.intent.action.VIEW"}` |
| `parcelable:bundle:{...}` | `Bundle` | `parcelable:bundle:{"k":"v"}` |
| `parcelable:uri:...` | `Uri` | `parcelable:uri:content://x/y` |
| `parcelable:component:pkg/cls` | `ComponentName` | `parcelable:component:com.x/.Y` |
| `parcelable:user_handle:0` | `UserHandle` | `parcelable:user_handle:0` |
| `parcelable:clip_data:{...}` | `ClipData` | `parcelable:clip_data:{"label":"x","texts":["t"]}` |
| `parcelable:pending_intent:pi_001` | captured `PendingIntent` | `parcelable:pending_intent:pi_001` |
| `parcelable:pfd:{...}` | `ParcelFileDescriptor` | `parcelable:pfd:{"mode":"pipe_read","text":"hi"}` |
| `parcel_blob:[...]` | nested sub-Parcel ops | `parcel_blob:[{"t":"i32","v":1}]` |

`--reply` takes an ordered list of codec types (`s`, `i32`, `i64`, `z`, `b64`, `ia`, `bundle`,
`intent`, `binder`, `pending_intent`, ...). `--code` accepts `PING`, `INTERFACE`, `DUMP`,
`SHELL`, or a numeric transaction code (or use `--method <name>` / `binder invoke`).

## MCP server (for agent runtimes)

```bash
catdroid mcp        # stdio JSON-RPC; stdout is reserved for the protocol
```

```json
{"mcpServers": {"catdroid": {"command": "catdroid", "args": ["mcp"]}}}
```

Sixteen orthogonal, token-budgeted tools, each returning the same `ok`/`outcome` envelope (errors are
returned as JSON, never raised, and large payloads are trimmed with `_truncated: true`):

- `catdroid_devices` — enumerate devices + doctor diagnostics.
- `catdroid_device` — `install_apk`, `uninstall_apk`, `lock_state`, `unlock`.
- `catdroid_spawn` — `spawn` (Reuse-First, default `target_sdk=29`, `universal`/`permbox`/`normal-all`/`build_only`/`force_reinstall`), `reconcile`, and `despawn`.
- `catdroid_perm` — `presets`, `scan_normal`, `scan_dangerous`, `status`, `reset`, `grant`, `revoke`, `set`, `request`, `lease_acquire`, `lease_release`, `lease_renew`, `lease_list`, `lease_reap` (hot-first; zero-reinstall TTL/refcounted Permission Leases with `auto_morph=false` default; large perm lists compacted unless `include_permissions=true`; auto-morph guarded by cooldown & `CATDROID_NO_AUTO_MORPH=1`).
- `catdroid_recon` — `env`, `vis_packages`, `vis_package`, `vis_resolve`, `fs`, `surface` (`surface`/`vis_package` accept `exported_only`, `unprotected_only`, `kinds`, `filter_str`, `offset`, `limit` and auto-compact >16KB apps to exported unprotected-first views with `summary_counts`).
- `catdroid_ui` — `confirm`, `dump`, `tap`, `wait`, `swipe`, `key`, `text`, `screenshot`.
- `catdroid_activity`, `catdroid_broadcast`, `catdroid_provider`, `catdroid_service`,
  `catdroid_binder`, `catdroid_socket`, `catdroid_sink_bait`, `catdroid_dex_run`.
- `catdroid_campaign` — `sweep`, `diff`, `deeplinks`, `provider_audit`, `batch` (1–25 `{op, params}` items), `report`.
- `catdroid_demo` — `schema`, `validate`, `run` (declarative ADB demo automation + MP4 recording).

`catdroid_campaign` actions:

- `sweep` — bounded exported-component sweep (`target_pkg`, `kinds`, `limit`, `active`,
  `launch_activities`, `include_protected`).
- `diff` — compare two sessions (`left_*`/`right_*` alias/serial/pkg/user) with
  `diff_mode=surface|sweep|op`.
- `deeplinks` — resolve and optionally launch exported deep links.
- `provider_audit` — map a provider's read/write boundary (`authority_or_uri`, `paths`,
  `check_write`).
- `batch` — run 1–25 `{op, params}` items sequentially on one keep-alive connection;
  `stop_on_error` halts after the first `ok: false` item.
- `report` — write `evidence.json` + `report.md` into `out_dir`.

Three read-only resources give cheap orientation without a tool call:
`catdroid://devices` (devices + probes), `catdroid://presets` (permission presets/AppOps),
and `catdroid://probes` (local probe state file). Within a single `batch`, `sweep`, `diff`,
`deeplinks`, `provider_audit`, or Python `CatDroidSession`, `AgentClient` reuses one keep-alive
NDJSON connection and cached `adb forward`; standalone MCP tool calls close their session on
exit so sockets and forwards never leak across independent calls.

The usual agent loop is:
`catdroid_devices` → `catdroid_spawn` → (`catdroid_perm`) → `catdroid_recon(mode="surface")` →
component tools → `catdroid_dex_run` → `catdroid_spawn(action="despawn")`.
For multi-step work use `catdroid_campaign(action="batch")` to keep one session; for triage
use `sweep` → `diff` → `report`.

## Host internals (for extending CatDroid)

The Python host is layered and plugin-extensible so CLI, SDK, and MCP stay in sync:

- `catdroid/core/` — stdlib-only `errors`, canonical `envelope`, and `NamedRegistry`.
- `catdroid/adb/` — focused host services (`transport`, `inventory`, `lockscreen`, `installer`,
  `ui_hierarchy`, `ui_driver`, `ui_confirm`, `observer`, `surface`, and composed `AdbClient`).
- `catdroid/sdk/_*.py` — session mixins (`_base`, `_lifecycle`, `_ui`, `_recon`, `_ipc`,
  `_lowlevel`, `_perm`, `_campaign`, `_demo`) composed by `CatDroidSession`.
- `catdroid/cli/cmd_*.py` — split Typer command groups (`recon`, `activity`, `broadcast`,
  `provider`, `service`, `sink_bait`, `m3`, `perm`, `ui`, `campaign`, `demo`); `_common.py`
  holds shared option aliases, `_intent_from`/`_values_from`, and error/JSON handling.
- `catdroid/mcp/tools_*.py` — 16 MCP tools (`core`, `ui`, `ipc`, `lowlevel`, `campaign`, `demo`);
  `_core.py` holds the server, `_guard`, and session factory; `server.py` re-exports SDK names so
  `monkeypatch("catdroid.mcp.server.<name>")` works.
- `catdroid/campaign/` — `sweeper.py`, `diff.py`, and `report.py`.
- `catdroid/demo/ops/` — `@register_demo_op` plugin classes (`DemoOp`) automatically drive
  `scenario.py` schema/validation and `runner.py` step dispatch.
- `ParcelCodec` lives in `catdroid/protocol/`; AXML synthesis/parsing in `catdroid/spawn/`.

`AgentClient` keeps the NDJSON connection open and reuses a cached `adb forward` per probe,
which is why sweep/diff/batch stay fast even across dozens of ops.

## Limitations

- No root, no Frida, no runtime hooking, no static decompilation: results reflect the probe's
  real app sandbox.
- Hidden-API access uses a pure-Java `HiddenApiBypass` fallback chain (`unsafe_dynamic` →
  FreeReflection-style `double_reflection` → `direct_reflection`, active by default in
  `binder` and `dex run`; pass `--no-exempt-hidden-api` on `dex run` to opt out).
- Default baseline stays at **zero permissions, zero JNI, DEX <= 200 KB**; use `--perm` /
  `--perm-preset` / `catdroid perm` intentionally for differential testing rather than masking
  unrelated denials.
- Long-lived handles (`b_*`, `sc_*`) are epoch-scoped; a target restart invalidates them
  (`ERR_STALE_HANDLE`). Re-bind and retry.