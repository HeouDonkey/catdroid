# CatDroid

**AI-agent-native, zero-permission dynamic security probe for non-rooted Android (API 29–37).**

CatDroid installs a morphed third-party probe APK synthesized in pure Python and executes every
IPC, Binder, ContentProvider, service, broadcast, socket, and in-memory DEX probe from inside
that real `untrusted_app` sandbox — paired with host-side `dumpsys`/AXML inspection and logcat/AVC
observation.

## Quick Start

```bash
pip install catdroid   # or: uvx catdroid mcp
catdroid doctor --json
catdroid spawn --alias hunt1 --json
catdroid surface com.target.app --json
catdroid binder inspect --service activity --filter Monkey --json
catdroid sweep com.target.app --limit 30 --json
catdroid despawn --alias hunt1 --json
```

## MCP 2.0 Server

```json
{"mcpServers": {"catdroid": {"command": "catdroid", "args": ["mcp"]}}}
```

Exposes 13 token-budgeted tools (`catdroid_devices`, `catdroid_spawn`, `catdroid_perm`,
`catdroid_recon`, `catdroid_activity`, `catdroid_broadcast`, `catdroid_provider`,
`catdroid_service`, `catdroid_binder`, `catdroid_socket`, `catdroid_sink_bait`,
`catdroid_dex_run`, `catdroid_campaign`) plus 3 read-only resources (`catdroid://devices`,
`catdroid://presets`, `catdroid://probes`).

## Links

- Repository & full documentation: https://github.com/HeouDonkey/catdroid
- Architecture & security model: https://github.com/HeouDonkey/catdroid/blob/main/docs/SPEC.md
- Agent hunting playbook: https://github.com/HeouDonkey/catdroid/blob/main/skills/catdroid/SKILL.md
- Security policy: https://github.com/HeouDonkey/catdroid/blob/main/SECURITY.md
