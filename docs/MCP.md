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
| `catdroid_spawn` | `spawn`, `reconcile`, `despawn` | Reuse-First probe lifecycle: defaults to `target_sdk=29` (full visibility without `<queries>`), reuses compatible live probes (`reused: true`), supports custom `process_name` (`<application android:process>`), in-place mutable slot replacement via `adb install -r` (`mutable_slot`, `reuse_slot`), `universal` / `permbox` / `normal-all` / `build_only` / `force_reinstall`, reconciles state after manual install, and honors `ERR_INSTALL_AUTH_COOLDOWN` |
| `catdroid_perm` | `presets`, `scan_normal`, `scan_dangerous`, `status`, `reset`, `grant`, `revoke`, `set`, `request`, `lease_acquire`, `lease_release`, `lease_renew`, `lease_list`, `lease_reap` | Inspect presets (incl. `permbox`), scan device `normal`/`dangerous` perms, reset dangerous/AppOps without reinstall, toggle/request perms (hot-first; Android 13+ self-kill fallback), and manage TTL-backed refcounted Permission Leases (`auto_morph=false` default; large perm lists compacted unless `include_permissions=true`) |
| `catdroid_recon` | `env`, `vis_packages`, `vis_package`, `vis_resolve`, `fs`, `surface` | Sandbox identity, visibility checks, sandbox filesystem probes, and attack-surface mapping (`surface`/`vis_package` support `exported_only`, `unprotected_only`, `kinds`, `filter_str`, `offset`, `limit` and auto-compact large >16KB apps; large perm lists compacted unless `include_permissions=true`) |
| `catdroid_ui` | `confirm`, `dump`, `tap`, `wait`, `swipe`, `key`, `text`, `screenshot` | Host-side ADB UI inspection, permission/installer dialog confirmation, SAF picker driving, and screenshots |

### Component IPC, Sinks & Baits

| Tool | Primary Actions / Operations | Purpose |
| --- | --- | --- |
| `catdroid_activity` | `mode="trampoline" \| "direct"` | Launch Activities from the probe sandbox (`for_result`, `persist_grant`, `auto_read_uri`, `--observe`) |
| `catdroid_broadcast` | `send`, `listen` | Send normal/ordered broadcasts or capture broadcasts from dynamic receivers |
| `catdroid_provider` | `query`, `insert`, `update`, `delete`, `call`, `read`, `write` | Exercise exported ContentProviders (`missing_permission` vs `not_found`, auto `extras["uri"]`) |
| `catdroid_service` | `start`, `stop`, `bind`, `msg`, `handle_list`, `handle_release` | Start, stop, and bind services or exchange `Messenger` messages via persistent handle IDs |
| `catdroid_sink_bait` | `sink_events`, `sink_clear`, `sink_pending_intents`, `sink_fire_pending_intent`, `bait_provider`, `bait_activity`, `bait_get`, `bait_clear` | Capture leaked Intents/`PendingIntent`s across process restarts and configure custom bait responders |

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
- `catdroid://presets` — built-in composable permission & AppOps presets (plus `dynamic_presets`: `normal-all`, `universal`).
- `catdroid://probes` — currently active spawned probe personas and handles (large `permissions` arrays compacted to `permissions_count`).

All 14 session-scoped tools accept optional `user_id` (to target work profiles / secondary Android users), unknown tool arguments are strictly rejected (`additionalProperties: false`) with canonical `ERR_INVALID_ARGS` JSON envelopes, wire outputs are serialized as single-line compact JSON, and primary discriminator parameters (`action`, `mode`, `operation`, `resolve_kind`, `kind`, `namespace`, `sock_type`, `diff_mode`) publish strict JSON Schema `enum` values.

---

## 4. Best Practices for AI Agents

1. **Pin a target device** when multiple phones are attached (`CATDROID_SERIAL` or explicit `serial`).
2. **Prefer Reuse-First & Mutable Slots to avoid new-package installs**: `catdroid_spawn` defaults to `target_sdk=29`, which grants full Android 10–17 package visibility without `<queries>` (eliminating most rebuilds). Pass `target_sdk=35`/`37` only when specifically testing high-SDK restrictions. Compatible installed probes are reused automatically (`reused: true`, `reused_reason`). When you need custom manifest attributes (`process_name` for `<application android:process>`, custom `intent-filter`s as JSON objects or DSL strings, different `target_sdk`, or different permissions) without pinning a new `pkg`, pre-install a dedicated mutable slot once (`alias="slot"`, `mutable_slot=true`) — subsequent unpinned spawns automatically rebuild AXML for that slot and upgrade it in place via `adb install -r` (`replaced_slot: true`) while strictly protecting baseline probes (`default`, `universal`, `normal-all`, `permbox`). You can also target an existing non-protected probe via `reuse_slot="<alias_or_pkg>"` or opt out with `reuse_slot="never"`. Pass `force_reinstall=true` only when a fresh APK install is actually required.
3. **Single-install universal probe & zero-reinstall toggling**: install a reusable multi-permission probe once without `-g` — via `catdroid_spawn(alias="universal", perm_presets=["universal"])` (MCP, with optional `permissions=[...]` for extra permissions), `catdroid spawn --alias universal --perm-preset universal` (CLI; also `perm_presets=["permbox"]` or `perm_presets=["normal-all"]` / `include_device_normal_perms=true`, optionally with `build_only=true, output_path="..."` for manual install), or `session.build_universal_probe(alias="universal", target_sdk=29)` (Python SDK). Both `catdroid_spawn(perm_presets=["universal"])` and `build_universal_probe` exclude the 200+ Health Connect **dangerous** `android.permission.health.*` permissions by default to avoid AOSP `PermissionControllerServiceImpl.onOneTimePermissionSessionTimeout()`'s `O(G^2)` slowdown over large permission groups during self-revoke (the OS may still associate 1–3 normal or split-permission `health.*` entries on `targetSdk=29`; on the Python SDK helper `build_universal_probe`, you can opt in via `include_health=True`, or pass specific `permissions=[...]` on `catdroid_spawn`). Toggle dangerous/AppOps permissions in place via `catdroid_perm` (large permission lists >25 items are compacted to `*_count` across `spawn`/`reconcile`, `perm`, `recon`, and `campaign` unless `include_permissions=true`), and call `catdroid_perm(action="reset")` (`catdroid perm reset`) to zero-reinstall reset all granted dangerous and special AppOps permissions (also clearing active leases for the probe).
4. **Use TTL-backed Permission Leases for temporary grants**: prefer `catdroid_perm(action="lease_acquire" | "lease_list" | "lease_renew" | "lease_reap" | "lease_release")` (CLI `catdroid perm lease ...`, Python `with session.perm_lease(...):`) over manual grant/revoke pairs:
   - Leases are scoped by `(serial, user_id, package_name)` with TTL `1.0..3600.0`s (default `120.0`s) and persisted atomically with file locking (`CATDROID_PERM_LEASE_FILE` or `~/.config/catdroid/perm_leases.json`).
   - Overlapping leases are **refcounted**: releasing lease A keeps shared permissions active until every active lease holding them is released or expires; preexisting permissions outside active leases are never revoked.
   - `lease_acquire` defaults to **`auto_morph=false`**, raising `ERR_PERMISSION_NOT_DECLARED` instead of silently reinstalling; partial-grant failures immediately roll back newly granted permissions/AppOps and return `outcome="denied"`.
   - `lease_release` and `lease_reap` auto-revoke only orphaned permissions without reinstalling (L1 `pm revoke` / `appops deny`, falling back to L2 Android 13+ `revokeSelfPermissionsOnKill`) and report `environment_clean`.
5. **Respect the install-auth circuit breaker**: when `ERR_INSTALL_REQUIRES_AUTH` fires on a device, CatDroid enters a per-serial cooldown (default `600s`, configurable via `CATDROID_INSTALL_AUTH_COOLDOWN_S`, `0` disables; cooldown file path via `CATDROID_INSTALL_GUARD_FILE`, or alias `CATDROID_INSTALL_AUTH_FILE`). Subsequent installs fast-fail with `ERR_INSTALL_AUTH_COOLDOWN` listing installed probes to reuse, and `catdroid_perm` blocks silent auto-morph reinstalls (also controllable independently via `CATDROID_NO_AUTO_MORPH=1`). After completing a manual install on the phone, call `catdroid_spawn(action="reconcile")` to sync `state.json` and clear cooldown automatically.
6. **Use `ok` vs `outcome` accurately**: `"ok": true, "outcome": "denied"` means CatDroid worked and Android blocked access; `"ok": false` means tooling/arguments/unlock/cooldown blocked the action (`"outcome": "environment_blocked"` when blocked by lockscreen, AOD/doze, or anti-mistouch).
7. **Batch repetitive probes**: standalone MCP tool calls close their probe socket on exit to avoid leaking forwards; pass multiple `{op, params}` items to `catdroid_campaign(action="batch")` (or run `sweep`/`diff`/`deeplinks`/`provider_audit`) so operations within that campaign reuse one keep-alive TCP socket and cached `adb forward`.
8. **Always clean up intentionally**: `catdroid_spawn(action="despawn")` drops shared aliases without uninstalling probes still referenced by another alias.
9. **Follow the hunting loop** in [`skills/catdroid/SKILL.md`](../skills/catdroid/SKILL.md) for systematic reconnaissance, verification, and evidence collection.
