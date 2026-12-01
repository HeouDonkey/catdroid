# CatDroid

**AI-agent-native, zero-permission dynamic security probe for non-rooted Android.**

CatDroid installs a throwaway third-party app (the *probe*) and runs every IPC, Binder,
filesystem, ContentProvider, service, broadcast, socket, and in-memory DEX action **inside that
real `untrusted_app` sandbox**. You see the enforcement a genuine attacker meets — not the
inflated privileges of `adb shell` (`uid=2000`). A host-side ADB layer adds `dumpsys`
observation, bounded logcat/AVC capture, and instant manifest morphing.

```bash
catdroid spawn --alias hunt1 --json
catdroid surface com.target.app --json
catdroid provider query content://com.target.provider/secret --observe --observe-pkg com.target.app --json
catdroid dex run --file examples/dex_service_probe.java --class dev.catdroid.examples.ServiceProbe --json
catdroid despawn --alias hunt1 --json
```

- **Android 10–17 (API 29–37)**, no root, no Frida, no Gradle.
- **Zero permissions by default, composable on demand**: zero JNI in the agent; DEX ≤ 180 KB. Add permissions via `--perm` / `--perm-preset` / `--grant`, or toggle them dynamically with `catdroid perm`.
- **Pure-Python `spawn` & automatic `install`**: binary AXML manifest + APK Signature Scheme v2, signed and installed in one call with multi-alias personas, guarded UI auto-confirmation (`--auto-confirm`), and conflict recovery (`--reinstall-on-conflict`).
- **One JSON envelope everywhere**: `ok` (tool worked) is separate from `outcome`
  (`allowed` / `denied` / `target_exception` / `target_died` / `timeout` / `not_found`).
- **MCP server** (`catdroid mcp`) with twelve token-budgeted tools for agent runtimes.

## Requirements

- Linux/macOS host with `adb` (Android platform-tools 34+).
- JDK 11+ (`javac`) and Android build-tools `d8` for `dex run`; an `android.jar` from
  `$ANDROID_HOME/platforms/android-*/`.
- Python 3.11+ and [uv](https://docs.astral.sh/uv/) (or plain `pip`).
- A device you are authorised to test, with USB debugging enabled.

`catdroid doctor --json` reports exactly what is missing.

## Install

```bash
git clone https://github.com/HeouDonkey/catdroid.git catdroid && cd catdroid/cli
uv sync                 # runtime + dev deps (mcp, typer, rich, pydantic, cryptography)
uv run catdroid doctor  # toolchain + agent DEX + devices
```

Plain pip:

```bash
pip install ./cli        # exposes the `catdroid` entry point
```

Optional shell completion: `catdroid --install-completion`.

## Quick start

```bash
export CATDROID_SERIAL=<serial>        # or pass -s/--serial to every command

catdroid devices --json                # serials + installed probe aliases
catdroid doctor --json                 # adb/javac/d8/android.jar/agent DEX
catdroid spawn --alias hunt1 --json    # synthesize, sign v2, auto-install, ping
catdroid spawn --alias hunt2 --pkg dev.catdroid.hunt2 --perm-preset network,contacts --grant --json
catdroid install ./target.apk --grant --reinstall-on-conflict --json
catdroid ui confirm --kind auto --json # hands-free confirm for install/perm popups
catdroid perm presets --json           # list 15 built-in composable presets + AppOps
catdroid perm grant CAMERA SYSTEM_ALERT_WINDOW --alias hunt1 --json
catdroid perm request READ_CONTACTS --alias hunt1 --json
catdroid perm revoke --all --alias hunt1 --json
catdroid perm set --preset zero --alias hunt1 --json
catdroid env --json                    # uid/pid/SELinux/permissions/sandbox dirs
catdroid vis packages --filter com.target --json
catdroid surface com.target.app --json # dumpsys + sandbox visibility diff
```

Probe components directly:

```bash
catdroid activity start --component com.target/.SecretActivity --for-result --auto-read-uri --json
catdroid broadcast send --action com.target.ACTION --extra "token=s:abc" --ordered --json
catdroid broadcast listen --action com.target.ACTION --duration-ms 8000 --json
catdroid provider call content://com.target.provider --method getSecret --json
catdroid service bind --action com.target.ACTION --json
catdroid service msg --handle-id sc_001 --what 1 --data cmd=s:dump --expect-reply --json
catdroid binder list --json
catdroid binder transact --service activity --code PING --arg token:android.app.IActivityManager --json
catdroid socket probe com.target.socket --namespace abstract --json
catdroid bait provider --column _id --rows-json '[{"_id":"1"}]' --text bait --json
catdroid sink events --limit 50 --json
```

Always finish with `catdroid despawn --alias hunt1 --json` and confirm:

```bash
adb shell pm list packages | grep catdroid   # expect nothing
adb forward --list                            # expect empty
```

## In-memory Java (`dex run`)

Compile on the host (`javac --release 11` + `d8 --min-api 29`, SHA-256 cached) and execute from
an `InMemoryDexClassLoader` inside the probe — no APK rebuild:

```bash
catdroid dex run --file examples/dex_standalone_env.java \
  --class dev.catdroid.examples.StandaloneEnv --json

catdroid dex run --file examples/dex_service_probe.java \
  --class dev.catdroid.examples.ServiceProbe --arg service=activity --json
```

Supported entrypoints:

```java
public static JSONObject run(android.content.Context ctx, org.json.JSONObject args)
public static JSONObject run(dev.catdroid.agent.api.ProbeContext ctx)
```

`ProbeContext` exposes `getService`, `getHandle`, `registerBinder`, `ensureHiddenApiExempt`,
`log`, `epoch`, and the agent `Context`.

## Python SDK

```python
from catdroid import CatDroidSession, ManifestSpec

session = CatDroidSession(alias="hunt1", pkg="dev.catdroid.demo")
spec = ManifestSpec(package_name="dev.catdroid.demo", target_sdk=35)
try:
    session.spawn(spec, alias="hunt1", install_timeout=60.0)
    print(session.env()["data"]["selinux_context"])
    print(session.surface("com.target.app")["data"]["resolver_components"])
    dex = session.dex_run_java(code=open("Snippet.java").read(), class_name="demo.Snippet")
    print(dex["data"]["value"], dex["compile"]["size_bytes"])
finally:
    session.despawn(alias="hunt1", pkg="dev.catdroid.demo")
```

Run the full example: `python examples/sdk_quickstart.py [serial] [target_package]`.

## MCP server

```bash
catdroid mcp     # stdio JSON-RPC; stdout is reserved for the protocol
```

```json
{"mcpServers": {"catdroid": {"command": "catdroid", "args": ["mcp"]}}}
```

Tools: `catdroid_devices`, `catdroid_spawn` (`spawn` / `install_apk` / `despawn`),
`catdroid_perm` (`presets` / `status` / `grant` / `revoke` / `set` / `request`),
`catdroid_recon`, `catdroid_activity`, `catdroid_broadcast`, `catdroid_provider`,
`catdroid_service`, `catdroid_binder`, `catdroid_socket`, `catdroid_sink_bait`,
`catdroid_dex_run`. Errors come back as JSON (`ok: false`), never as protocol failures;
oversized results are trimmed with `"_truncated": true` to protect the model context.

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md) — architecture, security model, protocol, roadmap.
- [`skills/catdroid/SKILL.md`](skills/catdroid/SKILL.md) — agent hunting playbook: loop, outcome
  semantics, typed Parcel shorthand, DEX templates.
- [`examples/`](examples) — DEX snippets and SDK quickstart.

## Safety and limitations

CatDroid is for **authorised security testing only**. It installs a real app on the device;
only use devices you own or have explicit permission to test. Prefer `targetSdk >= 30` on
production devices, use one alias per investigation, and always despawn.

No root, no hooking, no decompilation: results reflect the probe's real app sandbox
(zero permissions by default, or the permission combination configured via `--perm` /
`--perm-preset` / `catdroid perm`). Hidden-API use is best-effort (pure-Java `HiddenApiBypass`)
and vendor ART forks may still refuse. Guarded UI auto-confirmation (`--auto-confirm`) taps
safe installer/permission confirmation buttons only and aborts immediately (`ERR_INSTALL_REQUIRES_AUTH`)
if password/PIN/account verification appears.

## License

MIT — see [LICENSE](LICENSE).