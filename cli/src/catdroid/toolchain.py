"""Auto-discovery of Android SDK tools (adb, javac, d8, aapt2, apksigner, zipalign, android.jar)."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

SDK_CANDIDATES = [
    os.environ.get("ANDROID_HOME"),
    os.environ.get("ANDROID_SDK_ROOT"),
    "/opt/android-sdk",
    "/usr/local/lib/android/sdk",
    str(Path.home() / "android-sdk"),
    str(Path.home() / "Android" / "Sdk"),
]


@dataclass(frozen=True)
class ToolchainInfo:
    sdk_roots: list[str]
    adb: str | None
    javac: str | None
    d8: str | None
    aapt2: str | None
    apksigner: str | None
    zipalign: str | None
    android_jars: list[dict[str, object]]
    aidl: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "sdk_roots": self.sdk_roots,
            "adb": self.adb,
            "javac": self.javac,
            "d8": self.d8,
            "aapt2": self.aapt2,
            "apksigner": self.apksigner,
            "zipalign": self.zipalign,
            "aidl": self.aidl,
            "android_jars": self.android_jars,
        }


def find_sdk_roots() -> list[Path]:
    roots: list[Path] = []
    seen: set[Path] = set()
    for raw in SDK_CANDIDATES:
        if not raw:
            continue
        p = Path(raw).expanduser()
        if p.is_dir() and p not in seen:
            seen.add(p)
            roots.append(p)
    return roots


def find_tool(name: str, roots: list[Path] | None = None) -> str | None:
    hit = shutil.which(name)
    if hit:
        return hit
    if roots is None:
        roots = find_sdk_roots()
    extra_dirs = ["platform-tools", "cmdline-tools/latest/bin"]
    for root in roots:
        for sub in extra_dirs:
            cand = root / sub / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        bt = root / "build-tools"
        if bt.is_dir():
            for ver_dir in sorted(bt.iterdir(), reverse=True):
                cand = ver_dir / name
                if cand.is_file() and os.access(cand, os.X_OK):
                    return str(cand)
    return None


def find_android_jars(roots: list[Path] | None = None) -> list[dict[str, object]]:
    if roots is None:
        roots = find_sdk_roots()
    jars: list[dict[str, object]] = []
    seen: set[Path] = set()
    for root in roots:
        platforms = root / "platforms"
        if not platforms.is_dir():
            continue
        for entry in platforms.iterdir():
            jar = entry / "android.jar"
            resolved = jar.resolve()
            if jar.is_file() and resolved not in seen:
                seen.add(resolved)
                raw_api = entry.name.removeprefix("android-")
                try:
                    api = int(float(raw_api))
                except ValueError:
                    api = 0
                jars.append({"api": api, "name": entry.name, "path": str(jar)})
    jars.sort(key=lambda x: int(x["api"]), reverse=True)
    return jars


def inspect_toolchain() -> ToolchainInfo:
    roots = find_sdk_roots()
    return ToolchainInfo(
        sdk_roots=[str(r) for r in roots],
        adb=find_tool("adb", roots),
        javac=find_tool("javac", roots),
        d8=find_tool("d8", roots),
        aapt2=find_tool("aapt2", roots),
        apksigner=find_tool("apksigner", roots),
        zipalign=find_tool("zipalign", roots),
        android_jars=find_android_jars(roots),
        aidl=find_tool("aidl", roots),
    )
