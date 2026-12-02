# Security Policy

## Scope & Authorized Use

CatDroid is designed strictly for **authorized security research, defensive auditing, and
reproducible Android dynamic analysis** on devices you own or have explicit written
permission to test.

Key defensive boundaries built into CatDroid:

- **Real `untrusted_app` sandbox**: CatDroid does not root the device, patch system partitions,
  or inject Frida gadgets. Every probe reflects the permissions granted to a normal third-party
  app (`--perm`, `--perm-preset`, or `catdroid perm`).
- **UID-gated probe channel**: `BootstrapProvider` enforces `Binder.getCallingUid()` in
  `{2000 (SHELL), 0 (ROOT), Process.myUid()}` and `LocalServerSocket` verifies peer credentials
  via `getPeerCredentials().getUid()` before reading any bytes, closing local hijack paths.
- **No exploit / PoC APK generation**: Campaign and evidence commands (`sweep`, `diff`, `report`,
  `vis deeplinks`, `provider audit`) export observational findings and reproduction commands
  only.
- **Guarded UI automation**: `catdroid ui confirm` / `--auto-confirm` only clicks non-credential
  installer/permission confirmation buttons and immediately aborts (`ERR_INSTALL_REQUIRES_AUTH`)
  whenever PIN, password, biometric, or account verification prompts appear.

## Reproducible Agent Binaries

Prebuilt binaries checked into the repository (`cli/src/catdroid/assets/agent-classes.dex` and
`catdroid-api.jar`) are compiled directly from `agent/src/` without external dependencies:

```bash
python3 scripts/build_agent.py
```

CI rebuilds the DEX from Java source on every push and pull request and enforces the 180 KB
budget.

## Reporting a Vulnerability

If you discover a security vulnerability in CatDroid itself (for example, host-side command
injection, unsafe deserialization, UI confirmation bypasses, or peer-credential checks):

- **Do not** open a public GitHub issue.
- Report it privately via GitHub Security Advisories:
  https://github.com/HeouDonkey/catdroid/security/advisories/new
- Include affected version/commit, reproduction steps, and potential impact. We aim to
  acknowledge reports within 72 hours.
