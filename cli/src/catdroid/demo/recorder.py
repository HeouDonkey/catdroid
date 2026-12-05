"""ADB screen recording, screenshot capture, and video validation helpers.

Every ADB invocation in this module is built strictly as ``[adb.adb, "-s", adb.serial, ...]`` so a
recording can never target the wrong device when multiple devices are attached.
"""

from __future__ import annotations

import hashlib
import json
import select
import shlex
import shutil
import struct
import subprocess
import time
import zlib
from pathlib import Path
from typing import Any

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _adb_argv(adb: Any) -> list[str]:
    return [str(adb.adb), "-s", str(adb.serial)]


def _run(adb: Any, args: list[str], *, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(_adb_argv(adb) + list(args), capture_output=True, text=True, timeout=timeout)


def _run_bytes(adb: Any, args: list[str], *, timeout: float = 15.0) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(_adb_argv(adb) + list(args), capture_output=True, timeout=timeout)


def compute_video_size(
    width: int,
    height: int,
    override: dict[str, Any] | None = None,
) -> tuple[int, int]:
    """Pick a screenrecord ``--size``: <=720px wide and 16-aligned by default, or an even override.

    An explicit override is rounded down to an even number and clamped to a minimum of 16.
    """
    if override:
        w = int(override.get("width", 0))
        h = int(override.get("height", 0))
        w = max(16, w - (w % 2))
        h = max(16, h - (h % 2))
        return w, h
    scale = min(1.0, 720.0 / max(1, int(width)))
    w = int(round(int(width) * scale))
    h = int(round(int(height) * scale))
    w = max(16, int(round(w / 16.0)) * 16)
    h = max(16, int(round(h / 16.0)) * 16)
    return w, h


def capture_screenshot(adb: Any, local_path: Path) -> bool:
    """Capture a PNG screenshot, preferring ``exec-out screencap -p`` and falling back to a remote file."""
    local_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        cp = _run_bytes(adb, ["exec-out", "screencap", "-p"], timeout=15.0)
        if cp.returncode == 0 and cp.stdout and cp.stdout.startswith(_PNG_SIGNATURE):
            local_path.write_bytes(cp.stdout)
            return True
    except Exception:
        pass

    remote = f"/sdcard/catdroid-cap-{int(time.time() * 1000)}.png"
    try:
        _run(adb, ["shell", f"screencap -p {shlex.quote(remote)}"], timeout=15.0)
        _run(adb, ["pull", remote, str(local_path)], timeout=30.0)
    finally:
        try:
            _run(adb, ["shell", f"rm -f {shlex.quote(remote)}"], timeout=8.0)
        except Exception:
            pass
    return local_path.is_file() and local_path.stat().st_size > 0


def _png_bytes_mostly_black(png_bytes: bytes) -> bool | None:
    """Decode a common 8-bit non-interlaced PNG and report whether >95% of sampled pixels are near-black."""
    try:
        if not png_bytes.startswith(_PNG_SIGNATURE):
            return None
        pos = 8
        width = height = bit_depth = color_type = interlace = None
        idat = bytearray()
        while pos + 8 <= len(png_bytes):
            length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
            ctype = png_bytes[pos + 4 : pos + 8]
            data = png_bytes[pos + 8 : pos + 8 + length]
            if ctype == b"IHDR" and len(data) >= 13:
                width, height, bit_depth, color_type, _compress, _filter, interlace = struct.unpack(
                    ">IIBBBBB", data[:13]
                )
            elif ctype == b"IDAT":
                idat += data
            elif ctype == b"IEND":
                break
            pos += 12 + length
        if width is None or height is None or bit_depth != 8 or interlace != 0 or not idat:
            return None
        channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color_type)
        if channels is None:
            return None
        raw = zlib.decompress(bytes(idat))
        stride = width * channels
        bpp = channels
        out = bytearray()
        prev = bytearray(stride)
        i = 0
        for _y in range(height):
            f = raw[i]
            i += 1
            line = bytearray(raw[i : i + stride])
            i += stride
            if f == 0:
                pass
            elif f == 1:  # Sub
                for x in range(bpp, stride):
                    line[x] = (line[x] + line[x - bpp]) & 0xFF
            elif f == 2:  # Up
                for x in range(stride):
                    line[x] = (line[x] + prev[x]) & 0xFF
            elif f == 3:  # Average
                for x in range(stride):
                    a = line[x - bpp] if x >= bpp else 0
                    b = prev[x]
                    line[x] = (line[x] + ((a + b) // 2)) & 0xFF
            elif f == 4:  # Paeth
                for x in range(stride):
                    a = line[x - bpp] if x >= bpp else 0
                    b = prev[x]
                    c = prev[x - bpp] if x >= bpp else 0
                    p = a + b - c
                    pa = abs(p - a)
                    pb = abs(p - b)
                    pc = abs(p - c)
                    pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                    line[x] = (line[x] + pr) & 0xFF
            else:
                return None
            out += line
            prev = line

        total = width * height
        sample_step = max(1, total // 20000)
        black = 0
        count = 0
        for idx in range(0, total, sample_step):
            off = idx * channels
            r = out[off]
            g = out[off + 1] if channels >= 3 else r
            b = out[off + 2] if channels >= 3 else r
            if r < 24 and g < 24 and b < 24:
                black += 1
            count += 1
        return (black / count) > 0.95
    except Exception:
        return None


def png_mostly_black(path: Path | bytes) -> bool | None:
    """Report whether a PNG is >95% near-black (FLAG_SECURE heuristic).

    Accepts either a ``Path`` (optional ffmpeg fast path, then pure-Python decode) or raw PNG bytes.
    Returns ``None`` when the image cannot be decoded.
    """
    if isinstance(path, (str, Path)):
        p = Path(path)
        ffmpeg = shutil.which("ffmpeg")
        if ffmpeg and p.is_file():
            try:
                cp = subprocess.run(
                    [
                        ffmpeg,
                        "-v",
                        "error",
                        "-i",
                        str(p),
                        "-vf",
                        "scale=64:64",
                        "-f",
                        "rawvideo",
                        "-pix_fmt",
                        "rgb24",
                        "-",
                    ],
                    capture_output=True,
                    timeout=10.0,
                )
                data = cp.stdout or b""
                if cp.returncode == 0 and len(data) >= 64 * 64 * 3:
                    total = 64 * 64
                    black = sum(
                        1
                        for idx in range(total)
                        if data[idx * 3] < 24 and data[idx * 3 + 1] < 24 and data[idx * 3 + 2] < 24
                    )
                    return (black / total) > 0.95
            except Exception:
                pass
        if p.is_file():
            return _png_bytes_mostly_black(p.read_bytes())
        return None
    return _png_bytes_mostly_black(bytes(path))


def ffprobe_video(path: Path) -> dict[str, Any]:
    """Probe a video with ``ffprobe`` (when installed), returning structured metadata or ``available=False``."""
    ffprobe = shutil.which("ffprobe")
    if not ffprobe:
        return {"available": False, "reason": "ffprobe not installed"}
    cp = subprocess.run(
        [ffprobe, "-v", "error", "-show_streams", "-show_format", "-of", "json", str(path)],
        capture_output=True,
        text=True,
        timeout=30.0,
    )
    if cp.returncode != 0:
        return {"available": True, "error": (cp.stderr or "").strip()}
    try:
        data = json.loads(cp.stdout or "{}")
    except json.JSONDecodeError:
        return {"available": True, "error": "ffprobe returned non-JSON"}
    streams = data.get("streams", [])
    video = next((s for s in streams if s.get("codec_type") == "video"), None)
    fmt = data.get("format", {})
    duration_raw = (video or {}).get("duration") or (fmt or {}).get("duration") or 0
    try:
        duration = float(duration_raw)
    except (TypeError, ValueError):
        duration = 0.0
    return {
        "available": True,
        "duration_s": duration,
        "has_video": video is not None,
        "width": video.get("width") if video else None,
        "height": video.get("height") if video else None,
        "codec_name": video.get("codec_name") if video else None,
        "format_name": fmt.get("format_name"),
        "size_bytes": path.stat().st_size if path.is_file() else None,
    }


def _settings_get(adb: Any, key: str) -> str | None:
    cp = _run(adb, ["shell", f"settings get system {shlex.quote(key)}"], timeout=8.0)
    if cp.returncode != 0:
        return None
    value = (cp.stdout or "").strip()
    return value if value and value.lower() != "null" else None


def _settings_put(adb: Any, key: str, value: str) -> None:
    _run(adb, ["shell", f"settings put system {shlex.quote(key)} {shlex.quote(value)}"], timeout=8.0)


class ShowTouchesScope:
    """Enable ``show_touches`` on enter and always restore the original value (or ``0``) on exit."""

    def __init__(self, adb: Any):
        self.adb = adb
        self.original: str | None = None

    def __enter__(self) -> "ShowTouchesScope":
        self.original = _settings_get(self.adb, "show_touches")
        _settings_put(self.adb, "show_touches", "1")
        return self

    def __exit__(self, *exc: Any) -> bool:
        target = self.original if self.original is not None else "0"
        try:
            _settings_put(self.adb, "show_touches", target)
        except Exception:
            pass
        return False


def _remote_alive(adb: Any, pid: str) -> bool:
    cp = _run(adb, ["shell", f"kill -0 {shlex.quote(pid)}"], timeout=5.0)
    return cp.returncode == 0


class ScreenRecorder:
    """Launch ``screenrecord`` on the device and finalize/pull the MP4 on stop."""

    def __init__(self, adb: Any):
        self.adb = adb
        self.proc: subprocess.Popen[str] | None = None
        self.pid: str | None = None
        self.remote: str | None = None
        self.used_size: tuple[int, int] | None = None

    def _launch(
        self,
        remote_path: str,
        *,
        size: tuple[int, int] | None,
        bit_rate: int,
        time_limit_s: int,
    ) -> tuple[subprocess.Popen[str] | None, str | None]:
        parts: list[str] = []
        if size:
            parts += ["--size", f"{size[0]}x{size[1]}"]
        parts += ["--bit-rate", str(int(bit_rate)), "--time-limit", str(int(time_limit_s))]
        command = f"echo $$; exec screenrecord {' '.join(parts)} {shlex.quote(remote_path)}"
        proc = subprocess.Popen(
            _adb_argv(self.adb) + ["shell", command],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        pid: str | None = None
        try:
            if proc.stdout is not None:
                rlist, _, _ = select.select([proc.stdout], [], [], 3.0)
                if rlist:
                    first = proc.stdout.readline().strip()
                    if first and first.isdigit():
                        pid = first
        except Exception:
            pass
        return proc, pid

    def start(
        self,
        remote_path: str,
        *,
        size: tuple[int, int] | None = None,
        bit_rate: int = 4000000,
        time_limit_s: int = 120,
    ) -> dict[str, Any]:
        """Launch screenrecord, parse the remote PID, verify it is alive, and retry once without ``--size``."""
        self.remote = remote_path
        attempts: list[tuple[int, int] | None] = [size, None] if size else [None]
        seen: set[tuple[int, int] | None] = set()
        for attempt in attempts:
            if attempt in seen:
                continue
            seen.add(attempt)
            proc, pid = self._launch(
                remote_path, size=attempt, bit_rate=bit_rate, time_limit_s=time_limit_s
            )
            time.sleep(0.6)
            if pid and proc is not None and proc.poll() is None and _remote_alive(self.adb, pid):
                self.proc = proc
                self.pid = pid
                self.used_size = attempt
                return {
                    "proc": proc,
                    "pid": pid,
                    "remote": remote_path,
                    "used_size": attempt,
                    "failed": False,
                }
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
            time.sleep(0.2)
        self.proc = None
        self.pid = None
        self.used_size = None
        return {"proc": None, "pid": None, "remote": remote_path, "used_size": None, "failed": True}

    def stop(
        self,
        local_path: Path,
        *,
        max_size_mb: int = 18,
        write_sha256_in: Path | None = None,
    ) -> dict[str, Any]:
        """SIGINT the recorder, pull the MP4, always remove the remote file, and validate the result."""
        proc = self.proc
        pid = self.pid
        remote = self.remote
        local_path.parent.mkdir(parents=True, exist_ok=True)
        meta: dict[str, Any] = {"path": str(local_path), "requested_size": self.used_size}
        if proc is None and pid is None:
            meta["ok"] = False
            meta["error"] = "recording never started"
            return meta

        if pid:
            try:
                _run(self.adb, ["shell", f"kill -2 {shlex.quote(pid)}"], timeout=8.0)
            except Exception:
                pass
        if proc is not None:
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

        if remote is not None:
            try:
                _run(self.adb, ["pull", remote, str(local_path)], timeout=60.0)
            finally:
                try:
                    _run(self.adb, ["shell", f"rm -f {shlex.quote(remote)}"], timeout=8.0)
                except Exception:
                    pass

        if local_path.is_file() and local_path.stat().st_size > 0:
            meta["size_bytes"] = local_path.stat().st_size
            meta["ffprobe"] = ffprobe_video(local_path)
            probe = meta["ffprobe"]
            if probe.get("available"):
                meta["ok"] = bool(
                    not probe.get("error")
                    and probe.get("has_video")
                    and float(probe.get("duration_s") or 0) > 0
                )
            else:
                meta["ok"] = local_path.stat().st_size > 0
            meta["over_max_size_mb"] = local_path.stat().st_size > max_size_mb * 1024 * 1024
            sha = hashlib.sha256(local_path.read_bytes()).hexdigest()
            meta["sha256"] = sha
            if write_sha256_in is not None:
                write_sha256_in.write_text(f"{sha}  {local_path.name}\n", encoding="utf-8")
        else:
            meta["ok"] = False
            meta["error"] = "video file missing or empty after pull"
        return meta
