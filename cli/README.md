# CatDroid

**Test Android apps from a real zero-permission attacker's perspective — on any normal, non-rooted phone — via CLI, Python SDK, or MCP 2.0.**

CatDroid synthesizes and signs a throwaway zero-permission probe APK in pure Python (no root, no Frida, no Gradle) and runs IPC, Binder, ContentProvider, socket, and in-memory Java DEX probes *inside that real `untrusted_app` sandbox* — paired with host-side `dumpsys`/AXML inspection, `logcat`/AVC observation, and automated MP4 PoC demo recording.

## Quick Start

```bash
pip install catdroid   # or: uvx catdroid mcp
catdroid doctor --json
catdroid spawn --alias hunt1 --json                          # Reuse-First, target_sdk=29 default
catdroid spawn --alias universal --perm-preset universal --json
catdroid perm lease acquire CAMERA --ttl 120 --alias universal --json
catdroid perm reset --alias universal --json
catdroid reconcile --json
catdroid surface com.target.app --json
catdroid binder inspect --service activity --filter Monkey --json
catdroid sweep com.target.app --limit 30 --json
catdroid despawn --alias hunt1 --json
```

## MCP 2.0 Server

```json
{"mcpServers": {"catdroid": {"command": "catdroid", "args": ["mcp"]}}}
```

Exposes **16 orthogonal, token-budgeted tools** (`catdroid_devices`, `catdroid_device`, `catdroid_spawn`, `catdroid_perm`, `catdroid_recon`, `catdroid_ui`, `catdroid_activity`, `catdroid_broadcast`, `catdroid_provider`, `catdroid_service`, `catdroid_binder`, `catdroid_socket`, `catdroid_sink_bait`, `catdroid_dex_run`, `catdroid_campaign`, `catdroid_demo`) plus **3 read-only resources** (`catdroid://devices`, `catdroid://presets`, `catdroid://probes`).

## Links

- Repository & overview: https://github.com/HeouDonkey/catdroid
- CLI Cookbook: https://github.com/HeouDonkey/catdroid/blob/main/docs/QUICKSTART.md
- MCP Server Guide: https://github.com/HeouDonkey/catdroid/blob/main/docs/MCP.md
- Architecture & Extending: https://github.com/HeouDonkey/catdroid/blob/main/docs/EXTENDING.md
- Technical Specification: https://github.com/HeouDonkey/catdroid/blob/main/docs/SPEC.md
- Agent Hunting Playbook: https://github.com/HeouDonkey/catdroid/blob/main/skills/catdroid/SKILL.md
- Security Policy: https://github.com/HeouDonkey/catdroid/blob/main/SECURITY.md
