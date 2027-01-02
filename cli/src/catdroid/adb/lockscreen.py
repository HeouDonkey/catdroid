"""Universal observable-state display wake, pocket/anti-mistouch dismissal, and PIN unlock."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from catdroid.adb.transport import AdbTransport
from catdroid.core.errors import AdbError

_LOCKSCREEN_UNLOCK_HINT = (
    "Device screen is locked. Unlock the device or retry with --unlock-pin-file <path> "
    "(PIN is read from file/stdin and never logged)."
)
# Universal keyguard markers emitted by `dumpsys window policy` / `dumpsys window` across AOSP and OEM builds.
_KEYGUARD_LOCKED_MARKERS = (
    "showing=true",
    "mshowinglockscreen=true",
    "showingkeyguard=true",
    "isstatusbarkeyguard=true",
    "iskeyguardshowing=true",
    "mdreaminglockscreen=true",
)
_ANTI_MISTOUCH_PHRASES = (
    "防误触",
    "请勿遮挡",
    "遮挡屏幕",
    "do not cover",
    "don't cover",
    "pocket mode",
    "mistouch",
)
_PROXIMITY_GUIDE_WINDOW_MARKERS = (
    "screenonproximitysensorguide",
    "miuiscreenonproximitylock",
)
_PIN_KEYPAD_ID_MARKERS = (
    "keyguard_pin_view",
    "keyguard_password_view",
    "pinentry",
    "passwordentry",
    "miui_num_pad",
    "num_pad",
    "numeric_keyboard",
)
_DIGIT_BUTTON_RE = re.compile(
    r"""(?:text|content-desc)=["']([0-9])["']|resource-id=["'][^"']*?(?:key|digit|num|pad)_?([0-9])["']""",
    re.IGNORECASE,
)
_DEFAULT_SCREEN_SIZE = (1080, 2400)
_SAFE_SERIAL_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _is_pin_keypad_visible(ui_xml: str) -> bool:
    """Return True when the UI hierarchy already shows a PIN/password entry keypad."""
    if not ui_xml or not ui_xml.strip():
        return False
    lowered = ui_xml.lower()
    if any(marker in lowered for marker in _PIN_KEYPAD_ID_MARKERS):
        return True
    digits = {m.group(1) or m.group(2) for m in _DIGIT_BUTTON_RE.finditer(ui_xml)}
    return len(digits) >= 3


class LockscreenController:
    """Observable-state screen wake, anti-mistouch dismissal, lock inspection, and PIN unlock."""

    def __init__(self, transport: AdbTransport) -> None:
        self.transport = transport

    def _get_wakefulness(self) -> str:
        try:
            proc = self.transport.shell("dumpsys power | grep -E 'mWakefulness='", timeout=5.0)
        except Exception:
            return "unknown"
        if proc.returncode != 0:
            return "unknown"
        m = re.search(r"mWakefulness=(Awake|Dozing|Dreaming|Asleep)", proc.stdout or "", re.IGNORECASE)
        return m.group(1).lower() if m else "unknown"

    def _is_keyguard_showing(self) -> bool:
        try:
            proc = self.transport.shell(
                "dumpsys window policy | grep -E 'showing=|KeyguardShowing=|isStatusBarKeyguard=|mDreamingLockscreen='",
                timeout=5.0,
            )
        except Exception:
            return False
        if proc.returncode == 0 and any(marker in proc.stdout.lower() for marker in _KEYGUARD_LOCKED_MARKERS):
            return True
        # Some Android builds expose keyguard status only in full `dumpsys window` output.
        try:
            proc = self.transport.shell(
                "dumpsys window | grep -iE 'KeyguardShowing|StatusBarKeyguard|ShowingLockscreen|ShowingKeyguard|DreamingLockscreen'",
                timeout=5.0,
            )
        except Exception:
            return False
        if proc.returncode != 0:
            return False
        lowered = proc.stdout.lower()
        return any(marker in lowered for marker in _KEYGUARD_LOCKED_MARKERS[1:])

    def _is_device_locked_trust(self) -> bool | None:
        try:
            proc = self.transport.shell("dumpsys trust | grep -i 'deviceLocked='", timeout=5.0)
        except Exception:
            return None
        if proc.returncode != 0 or not (proc.stdout or "").strip():
            return None
        uid = self.transport.user_id if self.transport.user_id is not None else 0
        lines = [line.strip() for line in proc.stdout.splitlines() if "devicelocked=" in line.lower()]
        if not lines:
            return None
        selected = lines[0]
        user_pat = re.compile(rf"(?:\(id={uid}\)|user\s+{uid}\b)", re.IGNORECASE)
        for line in lines:
            if user_pat.search(line):
                selected = line
                break
        m = re.search(r"deviceLocked=(1|0|true|false)", selected, re.IGNORECASE)
        if not m:
            return None
        return m.group(1).lower() in ("1", "true")

    def _detect_lockscreen_blocker(self, wakefulness: str, ui_xml: str = "") -> str | None:
        if wakefulness in ("dozing", "dreaming"):
            return "aod_or_dozing"
        if wakefulness == "asleep":
            return "screen_asleep"
        lowered = (ui_xml or "").lower()
        if any(phrase in lowered for phrase in _ANTI_MISTOUCH_PHRASES):
            return "anti_mistouch"
        return None

    def _is_proximity_guide_visible(self) -> bool:
        try:
            proc = self.transport.shell(
                "dumpsys window windows | grep -iE 'ScreenOnProximitySensorGuide|MiuiScreenOnProximityLock'",
                timeout=5.0,
            )
        except Exception:
            return False
        if proc.returncode != 0:
            return False
        lowered = (proc.stdout or "").lower()
        return any(marker in lowered for marker in _PROXIMITY_GUIDE_WINDOW_MARKERS)

    def _dismiss_anti_mistouch(self, *, ui_xml: str = "") -> dict[str, bool]:
        detected = self._is_proximity_guide_visible() or (
            bool(ui_xml) and any(phrase in ui_xml.lower() for phrase in _ANTI_MISTOUCH_PHRASES)
        )
        if not detected:
            return {"detected": False, "attempted": False, "dismissed": False}
        try:
            self.transport.run(["shell", "input", "keyevent", "KEYCODE_VOLUME_UP"], timeout=5.0)
        except Exception:
            return {"detected": True, "attempted": False, "dismissed": False}
        # Wait for overlay fade-out animation to clear before subsequent input/inspection.
        still_visible = True
        deadline = time.monotonic() + 1.0
        while True:
            time.sleep(0.2)
            still_visible = self._is_proximity_guide_visible()
            if not still_visible or time.monotonic() >= deadline:
                break
        return {"detected": True, "attempted": True, "dismissed": not still_visible}

    def get_lock_state(self) -> dict[str, Any]:
        """Return structured wakefulness, keyguard, and TrustManager ``deviceLocked`` state."""
        wakefulness = self._get_wakefulness()
        kg = self._is_keyguard_showing()
        dev_locked = self._is_device_locked_trust()
        return {
            "wakefulness": wakefulness,
            "keyguard_showing": kg,
            "device_locked": dev_locked,
            "locked": bool(kg or (dev_locked is True)),
            "aod_or_dozing": wakefulness in ("dozing", "dreaming"),
        }

    def is_screen_locked(self) -> bool:
        if self._is_keyguard_showing():
            return True
        return self._is_device_locked_trust() is True

    def _raise_unlock_failed(self, unlock_res: dict[str, Any], *, stage: str) -> None:
        blocker = unlock_res.get("blocker")
        wakefulness = unlock_res.get("wakefulness")
        reason = unlock_res.get("reason")
        if not reason:
            if blocker == "aod_or_dozing":
                reason = f"device remained in AOD/dozing state (wakefulness={wakefulness}) before {stage}"
            elif blocker == "screen_asleep":
                reason = f"device remained asleep (wakefulness={wakefulness}) before {stage}"
            elif blocker == "anti_mistouch":
                reason = "anti-mistouch / pocket mode overlay is blocking the lockscreen"
            else:
                reason = "device remained locked after --unlock-pin-file unlock attempt"

        is_env_blocked = bool(unlock_res.get("environment_blocked")) or (
            not unlock_res.get("attempted")
            and blocker in ("aod_or_dozing", "screen_asleep", "anti_mistouch")
        )
        details: dict[str, Any] = {
            "stage": stage,
            "attempted": bool(unlock_res.get("attempted", False)),
            "unlocked": bool(unlock_res.get("unlocked", False)),
            "still_locked": bool(unlock_res.get("still_locked", True)),
            "screen_locked": True,
            "lockscreen_detected": True,
        }
        for key in (
            "wakefulness",
            "keyguard_showing",
            "device_locked",
            "blocker",
            "input_method",
            "wake_method",
            "dismissed_anti_mistouch",
        ):
            if key in unlock_res and unlock_res[key] is not None:
                details[key] = unlock_res[key]
        if is_env_blocked:
            details["environment_blocked"] = True
            details["next_steps"] = list(
                unlock_res.get("next_steps")
                or [
                    "Uncover the top proximity sensor (avoid placing the device face-down) or disable pocket/anti-mistouch mode.",
                    "Wake the device with the physical power button (and Volume Up if pocket guide appears), then retry.",
                ]
            )
            raise AdbError(
                "ERR_ENVIRONMENT_BLOCKED",
                f"Device environment blocked before unlock ({stage}): {reason}",
                details,
            )
        raise AdbError("ERR_UNLOCK_FAILED", f"Device unlock failed ({stage}): {reason}", details)

    def resolve_unlock_pin_file(self, explicit: str | Path | None = None) -> str | Path | None:
        """Resolve an unlock PIN file via explicit arg, env var, or local per-serial config."""
        if explicit is not None and str(explicit).strip():
            return explicit
        env_file = (os.environ.get("CATDROID_UNLOCK_PIN_FILE") or "").strip()
        if env_file:
            return Path(env_file).expanduser()
        pin_dir_raw = (os.environ.get("CATDROID_PIN_DIR") or "").strip()
        pin_dir = (
            Path(pin_dir_raw).expanduser()
            if pin_dir_raw
            else Path.home() / ".config" / "catdroid" / "pins"
        )
        if not pin_dir.is_dir():
            return None
        serial = str(getattr(self.transport, "serial", "") or "").strip()
        if serial and _SAFE_SERIAL_RE.fullmatch(serial):
            direct = pin_dir / f"{serial}.pin"
            if direct.is_file():
                return direct
        try:
            proc = self.transport.shell("getprop ro.serialno", timeout=5.0)
            hw_serial = (proc.stdout or "").strip() if proc.returncode == 0 else ""
        except Exception:
            hw_serial = ""
        if hw_serial and hw_serial != serial and _SAFE_SERIAL_RE.fullmatch(hw_serial):
            by_hw = pin_dir / f"{hw_serial}.pin"
            if by_hw.is_file():
                return by_hw
        return None

    def unlock_device(self, pin_file: str | Path) -> dict[str, Any]:
        """Dismiss a secure keyguard with a PIN read from ``pin_file`` (or stdin when ``-``)."""
        if str(pin_file) == "-":
            raw = sys.stdin.read()
        else:
            raw = Path(pin_file).expanduser().read_text(encoding="utf-8")
        secret = raw.rstrip("\r\n")
        if not secret:
            raise ValueError("PIN file is empty")
        if any(ch in secret for ch in ("\n", "\r", "\x00")):
            raise ValueError("PIN must be a single line without control characters")

        awake_res = self.ensure_screen_awake()
        wake_method = awake_res.get("wake_method")
        dismissed_anti_mistouch = bool(awake_res.get("dismissed_anti_mistouch", False))
        if not self.is_screen_locked():
            return {"attempted": False, "unlocked": True, "already_unlocked": True, "still_locked": False}

        wakefulness = str(awake_res.get("wakefulness") or self._get_wakefulness())
        if wakefulness in ("asleep", "dozing", "dreaming"):
            try:
                self.transport.run(["shell", "input", "keyevent", "KEYCODE_POWER"], timeout=5.0)
                wake_method = "power_key_fallback"
            except AdbError:
                pass
            time.sleep(0.5)
            wakefulness = self._get_wakefulness()
            if wakefulness == "awake":
                am_post = self._dismiss_anti_mistouch()
                dismissed_anti_mistouch = dismissed_anti_mistouch or bool(am_post.get("dismissed"))
            if wakefulness in ("asleep", "dozing", "dreaming"):
                blocker = "aod_or_dozing" if wakefulness in ("dozing", "dreaming") else "screen_asleep"
                return {
                    "attempted": False,
                    "unlocked": False,
                    "still_locked": True,
                    "environment_blocked": True,
                    "wakefulness": wakefulness,
                    "wake_method": wake_method,
                    "keyguard_showing": self._is_keyguard_showing(),
                    "device_locked": self._is_device_locked_trust(),
                    "blocker": blocker,
                    "reason": (
                        f"Device remained in wakefulness={wakefulness} (AOD/sleep) after "
                        "KEYCODE_WAKEUP and KEYCODE_POWER fallback"
                    ),
                    "next_steps": [
                        "Uncover the top proximity sensor (avoid placing the phone face-down) or disable pocket/anti-mistouch mode.",
                        "Wake the screen manually with the physical power button and retry.",
                    ],
                }

        try:
            ui_xml = self.transport.dump_ui_hierarchy()
        except Exception:
            ui_xml = ""
        guide_visible = self._is_proximity_guide_visible()
        pre_blocker = (
            "anti_mistouch"
            if guide_visible
            else self._detect_lockscreen_blocker(wakefulness, ui_xml)
        )
        if pre_blocker == "anti_mistouch":
            am_retry = self._dismiss_anti_mistouch(ui_xml=ui_xml)
            if am_retry.get("dismissed"):
                dismissed_anti_mistouch = True
                try:
                    ui_xml = self.transport.dump_ui_hierarchy()
                except Exception:
                    ui_xml = ""
                guide_visible = self._is_proximity_guide_visible()
                pre_blocker = (
                    "anti_mistouch"
                    if guide_visible
                    else self._detect_lockscreen_blocker(wakefulness, ui_xml)
                )
            if pre_blocker == "anti_mistouch":
                return {
                    "attempted": False,
                    "unlocked": False,
                    "still_locked": True,
                    "environment_blocked": True,
                    "wakefulness": wakefulness,
                    "wake_method": wake_method,
                    "dismissed_anti_mistouch": dismissed_anti_mistouch,
                    "keyguard_showing": self._is_keyguard_showing(),
                    "device_locked": self._is_device_locked_trust(),
                    "blocker": "anti_mistouch",
                    "reason": "Anti-mistouch / pocket mode overlay remained active on lockscreen after KEYCODE_VOLUME_UP",
                    "next_steps": [
                        "Uncover the top proximity sensor (avoid placing the phone face-down) or disable pocket/anti-mistouch mode.",
                        "Press Volume Up on the device to dismiss the pocket-mode guard, then retry.",
                    ],
                }

        if not _is_pin_keypad_visible(ui_xml):
            width, height = _DEFAULT_SCREEN_SIZE
            try:
                size_proc = self.transport.run(["shell", "wm", "size"], timeout=5.0)
                size_out = size_proc.stdout or ""
                m = re.search(r"Override size:\s*(\d+)x(\d+)", size_out) or re.search(
                    r"Physical size:\s*(\d+)x(\d+)", size_out
                )
                if m:
                    width, height = int(m.group(1)), int(m.group(2))
            except AdbError:
                pass
            self.transport.swipe(width // 2, int(height * 0.80), width // 2, int(height * 0.25), 300)
            time.sleep(0.45)

        if secret.isdigit():
            input_method = "digit_keyevents"
            stdin_script = "\nsleep 0.08\n".join(f"input keyevent KEYCODE_{ch}" for ch in secret) + "\n"
        else:
            input_method = "input_text"
            encoded = secret.replace(" ", "%s")
            stdin_script = f"input text {shlex.quote(encoded)}\ninput keyevent KEYCODE_ENTER\n"

        try:
            subprocess.run(
                [self.transport.adb, "-s", self.transport.serial, "shell", "sh"],
                input=stdin_script,
                capture_output=True,
                text=True,
                timeout=12.0,
            )
        except subprocess.TimeoutExpired:
            raise AdbError("ERR_ADB_TIMEOUT", "ADB unlock input command timed out") from None

        locked = self.is_screen_locked()
        poll_window = 1.5 if input_method == "digit_keyevents" else 2.4
        deadline = time.monotonic() + poll_window
        while locked and time.monotonic() < deadline:
            time.sleep(0.3)
            locked = self.is_screen_locked()

        if locked and input_method == "digit_keyevents":
            try:
                self.transport.keyevent("KEYCODE_ENTER")
            except AdbError:
                pass
            locked = self.is_screen_locked()
            enter_deadline = time.monotonic() + 2.0
            while locked and time.monotonic() < enter_deadline:
                time.sleep(0.3)
                locked = self.is_screen_locked()

        final_wakefulness = self._get_wakefulness()
        if not locked:
            return {
                "attempted": True,
                "unlocked": True,
                "still_locked": False,
                "input_method": input_method,
                "wakefulness": final_wakefulness,
                "keyguard_showing": False,
                "device_locked": False,
            }

        kg = self._is_keyguard_showing()
        dev_locked = self._is_device_locked_trust()
        try:
            after_xml = self.transport.dump_ui_hierarchy()
        except Exception:
            after_xml = ""
        final_blocker = self._detect_lockscreen_blocker(final_wakefulness, after_xml)
        if final_blocker == "anti_mistouch":
            reason = "Anti-mistouch / pocket mode overlay blocked lockscreen unlock"
        elif final_blocker in ("aod_or_dozing", "screen_asleep"):
            reason = f"Device fell back to wakefulness={final_wakefulness} during unlock"
        else:
            reason = (
                f"Device remained locked after {input_method} unlock attempt "
                f"(keyguard_showing={kg}, device_locked={dev_locked})"
            )
        out: dict[str, Any] = {
            "attempted": True,
            "unlocked": False,
            "still_locked": True,
            "input_method": input_method,
            "wakefulness": final_wakefulness,
            "keyguard_showing": kg,
            "device_locked": dev_locked,
            "reason": reason,
        }
        if final_blocker:
            out["blocker"] = final_blocker
        return out

    def ensure_screen_awake(self) -> dict[str, Any]:
        """Wake the display and dismiss non-secure keyguards (never bypasses PIN/password)."""
        woke = False
        wake_method = "already_awake"
        dismissed_anti_mistouch = False
        wakefulness = self._get_wakefulness()
        try:
            proc = self.transport.shell("dumpsys power | grep -E 'mWakefulness='", timeout=5.0)
            non_awake_output = (
                proc.returncode == 0
                and bool((proc.stdout or "").strip())
                and "mwakefulness=awake" not in proc.stdout.lower()
            )
        except Exception:
            non_awake_output = False
        if wakefulness in ("asleep", "dozing", "dreaming") or non_awake_output:
            try:
                self.transport.run(["shell", "input", "keyevent", "KEYCODE_WAKEUP"], timeout=5.0)
                woke = True
                wake_method = "wake_key"
            except Exception:
                pass
            deadline = time.monotonic() + 0.75
            while time.monotonic() < deadline:
                time.sleep(0.25)
                wakefulness = self._get_wakefulness()
                if wakefulness == "awake":
                    break
        # Observable fallback when KEYCODE_WAKEUP leaves wakefulness non-awake (e.g. proximity guard
        # reverting wake within ms): try KEYCODE_POWER, then dismiss any visible pocket guide.
        if wakefulness in ("asleep", "dozing", "dreaming"):
            try:
                self.transport.run(["shell", "input", "keyevent", "KEYCODE_POWER"], timeout=5.0)
                woke = True
                wake_method = "power_key_fallback"
            except Exception:
                pass
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                time.sleep(0.25)
                wakefulness = self._get_wakefulness()
                if wakefulness == "awake":
                    break
        if wakefulness == "awake":
            if wake_method == "power_key_fallback":
                time.sleep(0.25)
            am_res = self._dismiss_anti_mistouch()
            dismissed_anti_mistouch = bool(am_res.get("dismissed"))
        still_locked = False
        try:
            if self.is_screen_locked():
                self.transport.run(["shell", "wm", "dismiss-keyguard"], timeout=5.0)
                time.sleep(0.25)
                still_locked = self.is_screen_locked()
        except Exception:
            pass
        return {
            "woke": woke,
            "still_locked": still_locked,
            "wakefulness": wakefulness,
            "wake_method": wake_method,
            "dismissed_anti_mistouch": dismissed_anti_mistouch,
        }
