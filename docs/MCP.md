# CatDroid MCP 2.0 Server Guide

CatDroid ships a thin, token-budgeted stdio [Model Context Protocol](https://modelcontextprotocol.io/) server that lets AI agents test Android applications from a real zero-permission `untrusted_app` sandbox.

---

## 1. Client Configuration

Add CatDroid to your MCP client configuration (Claude Code, Cursor, Codex, etc.):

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

If developing from a local clone without global installation:

```json
{
  "mcpServers": {
    "catdroid": {
      "command": "uv",
      "args": ["run", "--project", "/path/to/catdroid/cli", "catdroid", "mcp"],
      "env": {
        "CATDROID_SERIAL": "<optional-device-serial>"
      }
    }
  }
}
```

> **Protocol invariant**: `stdout` is strictly reserved for MCP JSON-RPC frames. Importing `catdroid.mcp.server` produces zero bytes on `stdout`; diagnostics and errors are formatted inside the JSON tool envelope (`ok: false`).

---

## 2. Sixteen Orthogonal Tools

All tools return CatDroid's canonical envelope (`ok`, `outcome`, `duration_ms`, `data`, `error`) and automatically trim oversized payloads (`"_truncated": true`) to protect model context windows.

### Device, Probe Lifecycle & Recon

| Tool | Primary Actions / Operations | Purpose |
| --- | --- | --- |
| `catdroid_devices` | — | List online devices (honors `CATDROID_SERIAL`; pass `serial` or `all_devices=True` to expand) and attached probes |
| `catdroid_device` | `install_apk`, `uninstall_apk`, `lock_state`, `unlock` | Manage local APK install/removal and inspect/unlock screen state (`unlock_pin_file`) |
| `catdroid_spawn` | `spawn`, `despawn` | Pure-Python binary AXML synthesis, APK v2 signing, install/wakeup (`spawn`), and full teardown (`despawn`) |
| `catdroid_perm` | `presets`, `status`, `grant`, `revoke`, `set`, `request` | Inspect presets and toggle or request runtime/AppOps permissions on a probe persona |
| `catdroid_recon` | `env`, `vis_packages`, `vis_package`, `vis_resolve`, `fs_stat`, `fs_read`, `surface`, `spike_hidden_api` | Sandbox identity, visibility checks, sandbox filesystem probes, attack-surface mapping, and hidden-API checks |
| `catdroid_ui` | `confirm`, `dump`, `tap`, `wait`, `swipe`, `key`, `text`, `screenshot` | Host-side ADB UI inspection, permission/installer dialog confirmation, SAF picker driving, and screenshots |

### Component IPC, Sinks & Baits

| Tool | Primary Actions / Operations | Purpose |
| --- | --- | --- |
| `catdroid_activity` | `mode="trampoline" \| "direct"` | Launch Activities from the probe sandbox (`for_result`, `persist_grant`, `auto_read_uri`, `--observe`) |
| `catdroid_broadcast` | `send`, `listen` | Send normal/ordered broadcasts or capture broadcasts from dynamic receivers |
| `catdroid_provider` | `query`, `insert`, `update`, `delete`, `call`, `read`, `write` | Exercise exported ContentProviders (`missing_permission` vs `not_found`, auto `extras["uri"]`) |
| `catdroid_service` | `start`, `stop`, `bind`, `msg`, `handle_list`, `handle_release` | Start, stop, and bind services or exchange `Messenger` messages via persistent handle IDs |
| `catdroid_sink_bait` | `sink_events`, `sink_clear`, `sink_pending_intents`, `sink_fire_pi`, `bait_set_provider`, `bait_set_activity`, `bait_show`, `bait_clear` | Capture leaked Intents/`PendingIntent`s across process restarts and configure custom bait responders |

### Low-Level Surfaces, Campaigns & Demo Automation

| Tool | Primary Actions / Operations | Purpose |
| --- | --- | --- |
| `catdroid_binder` | `list`, `ping`, `inspect`, `invoke`, `transact` | Enumerate `ServiceManager`, reflect hidden AIDL stubs, invoke methods, or send raw Parcel transacts |
| `catdroid_socket` | — | Connect to abstract or filesystem UNIX-domain sockets from the sandbox |
| `catdroid_dex_run` | `run`, `status`, `reset` | Compile and run host Java (`+ --cp` / `+ --aidl`) inside `InMemoryDexClassLoader` with persistent named sessions |
| `catdroid_campaign` | `sweep`, `diff`, `deeplinks`, `provider_audit`, `batch`, `report` | Bounded component sweeps, cross-persona/user diffs, deep-link & provider audits, keep-alive `batch` (1–25 ops), and evidence reports |
| `catdroid_demo` | `schema`, `validate`, `run` | Inspect `DEMO_OPS` schema offline, validate scenarios, and run MP4 screen-recorded PoC UI flows |

---

## 3. Three Read-Only Orientation Resources

Agents can read these lightweight MCP resources before calling device tools:

- `catdroid://devices` — online devices and installed CatDroid probe packages.
- `catdroid://presets` — built-in composable permission & AppOps presets.
- `catdroid://probes` — currently active spawned probe personas and handles.

---

## 4. Best Practices for AI Agents

1. **Pin a target device** when multiple phones are attached (`CATDROID_SERIAL` or explicit `serial`).
2. **Use `ok` vs `outcome` accurately**: `"ok": true, "outcome": "denied"` means CatDroid worked and Android blocked access; `"ok": false` means tooling/arguments/unlock failed.
3. **Batch repetitive probes**: pass multiple `{op, params}` items to `catdroid_campaign(action="batch")` so calls reuse one keep-alive TCP socket and cached `adb forward`.
4. **Always pair every investigation with `catdroid_spawn(action="despawn")`** at teardown.
5. **Follow the hunting loop** in [`skills/catdroid/SKILL.md`](../skills/catdroid/SKILL.md) for systematic reconnaissance, verification, and evidence collection.
