# CatDroid CLI Cookbook

> **Quick rule**: In an installed environment use `catdroid ...`; in a repo checkout run `uv run --project cli catdroid ...` (or `cd cli && uv run catdroid ...`).
> Add `--json` to any command for a machine-readable JSON envelope, and `--user <id>` to target a specific Android user / work profile.

---

## 1. Setup, Devices & Screen Lock

Pin one device serial before running multi-step flows so CatDroid only probes that device:

```bash
export CATDROID_SERIAL=<serial>          # overrides multi-device probing unless --all is passed
catdroid devices --users --json          # inspect connected devices + work profiles
catdroid doctor --json                   # verify adb / javac / d8 / android.jar / agent DEX
```

Manage APKs and screen lock state on the target phone:

```bash
catdroid install ./target.apk --grant --reinstall-on-conflict --json
catdroid uninstall com.example.poc --json
catdroid unlock --state-only --json      # check wakefulness, keyguard & deviceLocked
catdroid unlock --unlock-pin-file ./pin.txt --json   # wake + unlock PIN (file or '-' stdin; never logged)
```

---

## 2. Probe Personas (`spawn` / `despawn`) & Permissions (`perm`)

Synthesize a morphed third-party probe APK in pure Python, sign it with APK v2, install it, and verify the wakeup ping:

```bash
# Default zero-permission probe persona (target_sdk=29 for full package visibility; package: dev.catdroid.agent.hunt1)
catdroid spawn --alias hunt1 --json

# Single-install reusable universal probe (device normal + dangerous + AOSP special, no -g)
catdroid spawn --alias universal --perm-preset universal --json

# Sync local state.json with live installed probes and clear recovered install-auth cooldown
catdroid reconcile --json
catdroid spawn --reconcile --json

# Probe with presets, auto-granted runtime permissions, and lockscreen unlock if needed
catdroid spawn --alias hunt2 --perm-preset network,contacts --grant --json
catdroid spawn --alias hunt2 --unlock-pin-file ./pin.txt --json

# Reserve a reusable mutable slot once, then morph in-place via `adb install -r` (e.g. custom android:process)
catdroid spawn --alias slot --mutable-slot --json
catdroid spawn --alias proc_test --process com.example.target --json
```

Useful manifest morphing flags for `catdroid spawn`:
- `--perm <PERMISSION>` / `--perm-preset <names>` / `--grant`: request & grant permissions (`perm presets` lists all 17 static presets + AppOps; dynamic presets `normal-all` and `universal` scan the connected device).
- `--target-sdk`: defaults to `29` (full Android 10–17 package visibility without `<queries>`); pass `35`/`37` explicitly only when testing high-SDK limits.
- `--process` / `--process-name <name>`: set `<application android:process="...">` (global name like `com.example.target` or private `:suffix`).
- `--mutable-slot` / `--reuse-slot <auto|never|alias_or_pkg>`: mark a dedicated reusable slot or reuse an installed non-protected slot in place via `adb install -r` when `--pkg` is not pinned (never overwrites `default`/`universal`/`normal-all`/`permbox`).
- `--queries-pkg <pkg>` / `--queries-action <act>` / `--queries-authority <auth>`: declare Android 11+ `<queries>` package visibility (**visibility only — never grants access permissions**).
- `--probe-task-affinity`, `--probe-launch-mode`, `--sink-read-perm`, `--sink-write-perm`: customize probe component & bait attributes.
- `--auto-confirm`: tap safe installer/permission dialogs via UI automation (`ERR_INSTALL_REQUIRES_AUTH` if credentials appear).
- `--fresh-key`: generate a new signing key to test signature-mismatch scenarios.

Inspect, reset, or lease permissions dynamically after `spawn` (zero reinstall on `universal`):

```bash
catdroid perm presets --json
catdroid perm scan-normal --json                                       # scan protectionLevel=normal perms
catdroid perm scan-dangerous --json                                    # scan protectionLevel=dangerous perms
catdroid perm status --alias hunt1 --json
catdroid perm grant CAMERA SYSTEM_ALERT_WINDOW --alias hunt1 --json    # reports OS auto_added_permissions
catdroid perm request READ_CONTACTS --alias hunt1 --json               # real Activity.requestPermissions() flow
catdroid perm revoke --all --alias hunt1 --json
catdroid perm set --preset zero --alias hunt1 --json
catdroid perm reset --alias universal --json                           # zero-reinstall reset + clear active leases

# TTL-backed, refcounted zero-reinstall Permission Leases (auto_morph disabled by default)
catdroid perm lease acquire CAMERA --ttl 120 --owner hunt1 --reason "audit" --alias universal --json
catdroid perm lease list --alias universal --json                      # reaps expired leases by default
catdroid perm lease renew <lease_id> --ttl 180 --alias universal --json
catdroid perm lease reap --alias universal --json                      # reap expired leases & revoke orphans
catdroid perm lease release <lease_id> --alias universal --json        # or --all
```

Always clean up when finished and verify zero residual probe state:

```bash
catdroid despawn --alias hunt1 --json
adb shell pm list packages | grep catdroid   # expect nothing
adb forward --list                            # expect empty
```

---

## 3. Reconnaissance & Attack-Surface Mapping

```bash
# Always pass --alias when multiple probes exist (when exactly 1 probe is registered, it is auto-selected):
catdroid env --alias hunt1 --json                           # probe uid, pid, SELinux context, permissions, sandbox dirs
catdroid vis packages --alias hunt1 --filter com.target --json
catdroid vis package --alias hunt1 com.target.app --json
catdroid vis resolve --alias hunt1 --action android.intent.action.VIEW --data-uri myapp://home --json
catdroid vis deeplinks --alias hunt1 com.target.app --limit 25 --json
catdroid surface --alias hunt1 com.target.app --json        # merges dumpsys + AXML manifest + sandbox visibility diff
catdroid surface --alias hunt1 com.target.app --exported-only --unprotected-only --kind providers --limit 20 --json
```

Use `--observe`, `--observe-pkg <pkg>`, `--observe-delay-ms <ms>`, and `--observe-filter <substr>` on any probe command to capture a bounded host-side `logcat` / `avc: denied` / top-Activity / crash window alongside the sandbox result.

---

## 4. IPC, Providers, Services, Sinks & Baits

### Activities & Deep Links

```bash
catdroid activity start --component com.target/.SecretActivity --for-result --persist-grant --auto-read-uri --json
catdroid activity start --action android.intent.action.VIEW --data-uri "myapp://open?id=1" --observe --observe-pkg com.target.app --observe-delay-ms 400 --json
```

### Broadcasts

```bash
catdroid broadcast send --action com.target.ACTION --extra "token=s:abc" --ordered --json
catdroid broadcast listen --action com.target.ACTION --duration-ms 8000 --json
```

### ContentProviders

```bash
catdroid provider audit content://com.target.provider --check-write --json
catdroid provider query content://com.target.provider/secret --observe --observe-pkg com.target.app --observe-delay-ms 300 --observe-filter MyTag --json
catdroid provider call content://com.target.provider/item/1 --method getSecret --json   # positional or --uri
catdroid provider insert content://com.target.provider/items --values "k=s:v" --json
catdroid provider update content://com.target.provider/items --selection "id=1" --values "k=s:v2" --json
catdroid provider delete content://com.target.provider/items --selection "id=1" --json
catdroid provider read content://com.target.provider/file/1 --json
catdroid provider write content://com.target.provider/file/1 --text "test" --json
```

### Services & Managed Handles

```bash
catdroid service start --component com.target/.WorkerService --json
catdroid service stop --component com.target/.WorkerService --json
catdroid service bind --action com.target.ACTION --json
catdroid service msg --handle-id sc_001 --what 1 --data cmd=s:dump --expect-reply --json
catdroid handle list --json
catdroid handle release sc_001 --json
```

### Passive Sinks & Active Baits

```bash
catdroid bait provider --column _id --rows-json '[{"_id":"1"}]' --text bait --apply-updates --json
catdroid bait activity --json
catdroid bait show --json
catdroid bait clear --json

catdroid sink events --limit 50 --json
catdroid sink pending-intents --json
catdroid sink fire-pi pi_001 --action com.target.ACTION --json
catdroid sink clear --json
```

---

## 5. Raw Binder, Sockets & In-Memory Java (`dex run`)

### Binder & Hidden AIDL

```bash
catdroid binder list --json
catdroid binder ping --service activity --json
catdroid binder inspect --service activity --filter Monkey --json
catdroid binder invoke --service activity --method isUserAMonkey --json
catdroid binder transact --service activity --method isUserAMonkey --reply bool --json
```

### UNIX Domain Sockets

```bash
catdroid socket probe com.target.socket --namespace abstract --json
```

### In-Memory Java (`dex run`)

Compile Java (+ optional `--cp` compile-only JARs and `--aidl` interfaces against `framework.aidl`) on the host with `javac` + `d8`, and run in memory inside the probe's `InMemoryDexClassLoader` (`HiddenApiBypass` enabled by default; pass `--no-exempt-hidden-api` to disable):

```bash
catdroid dex run --file examples/dex_standalone_env.java \
  --class dev.catdroid.examples.StandaloneEnv --json

catdroid dex run --file examples/dex_service_probe.java \
  --class dev.catdroid.examples.ServiceProbe --arg service=activity --json

catdroid dex run --file Probe.java --cp framework-stubs.jar --aidl ICustom.aidl --session s1 --json
catdroid dex run --session s1 --class dev.catdroid.examples.Probe --method poll --json
catdroid dex status --session s1 --stack --json
catdroid dex reset --session s1 --clear-state --interrupt-all --json
```

Supported Java entrypoints:

```java
public static JSONObject run(android.content.Context ctx, org.json.JSONObject args)
public static JSONObject run(dev.catdroid.agent.api.ProbeContext ctx)
```

`ProbeContext` exposes `getService`, `getHandle`, `registerBinder`, `ensureHiddenApiExempt`, `state` / `getState` / `putState` / `removeState` (shared across calls in the same epoch), `log`, `epoch`, and `Context`.

---

## 6. UI Automation & Automated PoC Demo Recording

### UI Inspection & Actions

```bash
catdroid ui confirm --kind auto --json         # tap safe install/permission popups
catdroid ui dump --clickable-only --json       # dump foreground UI tree
catdroid ui tap --text Allow --wait 5 --json   # selector or coordinate tap
catdroid ui wait --text-contains Success --timeout 8 --json
catdroid ui swipe --direction up --json
catdroid ui key BACK --json
catdroid ui text "hello" --json
catdroid ui screenshot screen.png --json
```

### Declarative PoC Demo Video & Evidence (`demo`)

```bash
catdroid demo schema --json                    # inspect all registered demo ops offline
catdroid demo init --out demo.json --json      # scaffold a starter scenario
catdroid demo validate --scenario demo.json --json
catdroid demo run --scenario examples/demo_scenario.json --output-dir ./demo-out --strict --json
```

`demo run` records an ADB `screenrecord` MP4 with optional touch indicator, executes steps via UI selectors, verifies app permissions against the installed APK manifest, and outputs `demo-trace.json`, screenshots, UI XML captures, and `video-sha256.txt`.

---

## 7. Bounded Campaigns & Evidence Bundles

```bash
catdroid sweep com.target.app --limit 30 --json
catdroid diff com.target.app --left-alias hunt1 --right-alias hunt2 --mode sweep --json
catdroid diff com.target.app --left-user 0 --right-user 10 --json
catdroid report --target com.target.app --out catdroid-evidence --include-sweep --limit 30 --json
```

`catdroid report` writes `evidence.json` and `report.md` combining environment identity, attack surface, sink captures, and optional bounded sweep results.
