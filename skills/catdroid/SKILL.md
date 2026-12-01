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
catdroid doctor --json            # toolchain, agent DEX, devices
catdroid devices --json           # serials + installed probe aliases
export CATDROID_SERIAL=<serial>   # or pass -s on every command
```

Safety rules that are never optional:

- Only touch devices you are authorised to test. Ask before installing on a physical phone
  that is not yours; **never** install on a device belonging to another person.
- Keep `targetSdk >= 30` on production/Pixel devices. Lower SDK installs need
  `--bypass-low-target-sdk-block` and can trip Play Protect.
- Serialize runs: one probe alias per investigation (`--alias hunt1`). Clean up afterwards
  (`catdroid despawn --alias hunt1`), then verify `adb forward --list` is empty and
  `adb shell pm list packages | grep catdroid` returns nothing.

## The hunting loop

### 1. Identify and spawn (or install) a probe

```bash
catdroid spawn --alias hunt1 --target-sdk 35 --json
# optional manifest morphing & composable permissions:
catdroid spawn --alias hunt1 --perm-preset network,contacts --perm CAMERA --grant \
  --queries-pkg com.target.app --queries-action android.intent.action.VIEW --json
# install any standalone target/PoC APK with auto-confirm & conflict recovery:
catdroid install ./target.apk --grant --reinstall-on-conflict --json
```

`spawn` synthesizes a binary AXML manifest in pure Python, signs with APK Signature v2, installs
with `-r` (auto-retrying signature/downgrade conflicts when `--reinstall-on-conflict` is active
and auto-tapping safe OEM/Play Protect confirm prompts unless `--no-auto-confirm` is set), and
pings the probe. Password/PIN confirmation prompts always abort with `ERR_INSTALL_REQUIRES_AUTH`.

### 1b. Dynamic & composable permissions (`catdroid perm`)

```bash
catdroid perm presets --json                              # 15 presets + AppOps mappings
catdroid perm status --alias hunt1 --json                 # declared/granted/denied/appops
catdroid perm grant CAMERA SYSTEM_ALERT_WINDOW --json     # hot pm grant/appops, or auto-morphs
catdroid perm revoke READ_CONTACTS --json                 # hot revoke (or morph if install-time)
catdroid perm set --preset zero --json                    # converge to exact permission combo
catdroid perm request READ_CONTACTS --json                # real TrampolineActivity runtime prompt
catdroid ui confirm --kind auto --json                    # wake + auto-tap visible confirm UI
```

Notes:
- Shorthands (`CAMERA`) expand to `android.permission.CAMERA`; dotted names stay verbatim.
- Restricted OEM ROMs (ColorOS/OnePlus/MIUI) may deny `adb shell` `pm grant`/`revoke` (`shell_denied`): `spawn --grant` / `perm grant` automatically fall back to `perm request` UI confirmation when `--auto-confirm` is enabled, and `perm revoke` / `perm set` cleanly uninstall+reinstall to clear cached OEM grants.
- `SYSTEM_ALERT_WINDOW` and other special permissions are toggled via `appops set` and reported under `appops_allowed` (even when `checkSelfPermission` stays `denied`).
- On `targetSdk >= 36` / Android 17, requesting `INTERNET` causes the system to also synthesize `ACCESS_LOCAL_NETWORK` into `declared`; `perm set --preset zero` strips both cleanly.

### 2. Reconnaissance

```bash
catdroid env --json                                   # uid/pid/SELinux/granted perms/sandbox
catdroid vis packages --filter com.target --json       # what the sandbox can see
catdroid vis package com.target.app --json             # exported components, perms, flags
catdroid vis resolve --kind activity --action android.intent.action.VIEW \
  --data-uri https://example.com --json                    # who does the target resolve to?
catdroid surface com.target.app --json                 # dumpsys + sandbox visibility diff
catdroid fs /data/data/com.target.app --list-dir --json
```

`surface` is the fastest way to find **exported components with no permission** and
**components visible to a zero-permission app**.

### 3. Probe the component / kernel boundary

```bash
# Activities (BAL bypass trampoline by default)
catdroid activity start --action com.target.ACTION --component com.target/.SecretActivity --json
catdroid activity start --component com.target/.FileProviderActivity \
  --for-result --auto-read-uri --json

# Broadcasts (send, or passively listen)
catdroid broadcast send --action com.target.ACTION --extra "token=s:abc" --ordered --json
catdroid broadcast listen --action com.target.ACTION --duration-ms 8000 --json

# ContentProviders
catdroid provider query content://com.target.provider/secret --limit 5 --json
catdroid provider call content://com.target.provider --method getSecret --json
catdroid provider read content://com.target.provider/files/secret.txt --json

# Services + Messenger
catdroid service bind --action com.target.ACTION --json
catdroid service msg --handle-id sc_001 --what 1 --data cmd=s:dump --expect-reply --json
catdroid handle list --json

# Raw Binder (no root)
catdroid binder list --json
catdroid binder ping --service activity --json
catdroid binder transact --service activity --code PING --json

# UNIX-domain sockets the sandbox can reach
catdroid socket probe com.target.socket --namespace abstract --json
```

Every command accepts `--observe` to capture a bounded logcat window with target exceptions,
`avc: denied` lines, and Activity transitions:

```bash
catdroid provider query content://com.target.provider/secret --observe --observe-pkg com.target.app --json
```

### 4. Drop into Java for anything the CLI cannot express

`dex run` compiles Java on the host (`javac --release 11` + `d8 --min-api 29`, SHA-256 cached)
and executes it **from memory** inside the probe — no APK rebuild, no root.

```bash
catdroid dex run --file examples/dex_standalone_env.java \
  --class dev.catdroid.examples.StandaloneEnv --json

catdroid dex run --file examples/dex_service_probe.java \
  --class dev.catdroid.examples.ServiceProbe --arg service=activity --json

catdroid dex run --dex ./classes.dex --class com.x.Entry --method run --json
```

Two entrypoint shapes are supported:

```java
// A. plain Android API only
public static org.json.JSONObject run(android.content.Context ctx, org.json.JSONObject args)

// B. full probe context (handles, ServiceManager, HiddenApiBypass)
public static org.json.JSONObject run(dev.catdroid.agent.api.ProbeContext ctx)
```

`ProbeContext` gives `context()`, `args()`, `packageName()`, `epoch()`, `getService(name)`,
`getHandle(id)`, `registerBinder(binder, source)`, `ensureHiddenApiExempt()`, and `log(msg)`.
Return a `JSONObject`; captured stdout/stderr and `logs` come back in the result.

### 5. Passive and active interception

```bash
catdroid bait provider --column _id --column name \
  --rows-json '[{"_id":"1","name":"alice"}]' \
  --text "bait payload" --mime-type text/plain --json    # exported sink provider
catdroid bait activity --result-code -1 --action x.RESULT --extra token=s:ok --json
catdroid sink events --limit 50 --json                    # what the target sent us
catdroid despawn --alias hunt1 --json                     # cleanup
```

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
| `false` | `error` | **You** made a mistake: bad args, stale handle, no device, protocol failure. |

Useful error codes: `ERR_NO_DEVICES`, `ERR_DEVICE_OFFLINE`, `ERR_ADB_TIMEOUT`,
`ERR_INSTALL_FAILED`, `ERR_INSTALL_BLOCKED_BY_UI`, `ERR_STALE_HANDLE`,
`ERR_PROTOCOL`, `ERR_DEX_COMPILE`, `ERR_SHELL_PERMISSION`.

Escalation heuristics:

- `not_found` on a component that `surface` says exists → it is not exported or not visible;
  add `<queries>`/visibility intent filters on spawn and retry.
- `denied` with `avc: denied` in `--observe` → SELinux. Try the same action from a different
  component type or through a different Binder service.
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
| `parcel_blob:[...]` | nested sub-Parcel ops | `parcel_blob:[{"t":"i32","v":1}]` |

`--reply` takes an ordered list of codec types (`s`, `i32`, `i64`, `z`, `b64`, `ia`, `bundle`,
`intent`, `binder`, `pending_intent`, ...). `--code` accepts `PING`, `INTERFACE`, `DUMP`,
`SHELL`, or a numeric transaction code.

## MCP server (for agent runtimes)

```bash
catdroid mcp        # stdio JSON-RPC; stdout is reserved for the protocol
```

```json
{"mcpServers": {"catdroid": {"command": "catdroid", "args": ["mcp"]}}}
```

Twelve token-budgeted tools, each returning the same `ok`/`outcome` envelope (errors are
returned as JSON, never raised, and large payloads are trimmed with `_truncated: true`):

`catdroid_devices`, `catdroid_spawn` (`spawn` / `install_apk` / `despawn`), `catdroid_perm`,
`catdroid_recon`, `catdroid_activity`, `catdroid_broadcast`, `catdroid_provider`,
`catdroid_service`, `catdroid_binder`, `catdroid_socket`, `catdroid_sink_bait`,
`catdroid_dex_run`.

The usual agent loop is:
`catdroid_devices` → `catdroid_spawn` → (`catdroid_perm`) → `catdroid_recon(mode="surface")` →
component tools → `catdroid_dex_run` → `catdroid_spawn(action="despawn")`.

## Limitations

- No root, no Frida, no runtime hooking, no static decompilation: results reflect the probe's
  real app sandbox.
- Hidden-API access uses a pure-Java `HiddenApiBypass`; vendor ART forks may need
  `--exempt-hidden-api` and may still refuse.
- Default baseline stays at **zero permissions, zero JNI, DEX <= 180 KB**; use `--perm` /
  `--perm-preset` / `catdroid perm` intentionally for differential testing rather than masking
  unrelated denials.
- Long-lived handles (`b_*`, `sc_*`) are epoch-scoped; a target restart invalidates them
  (`ERR_STALE_HANDLE`). Re-bind and retry.