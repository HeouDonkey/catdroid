#!/usr/bin/env python3
"""Compile the zero-dependency CatDroid Java agent into cli/src/catdroid/assets/agent-classes.dex."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENT_SRC = ROOT / "agent" / "src"
ASSETS = ROOT / "cli" / "src" / "catdroid" / "assets"
OUT_DEX = ASSETS / "agent-classes.dex"
OUT_API_JAR = ASSETS / "catdroid-api.jar"
API_CLASS_ENTRY = "dev/catdroid/agent/api/ProbeContext.class"

SDK_CANDIDATES = [
    os.environ.get("ANDROID_HOME"),
    os.environ.get("ANDROID_SDK_ROOT"),
    "/opt/android-sdk",
    "/usr/local/lib/android/sdk",
    str(Path.home() / "android-sdk"),
    str(Path.home() / "Android" / "Sdk"),
]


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


def find_android_jar(roots: list[Path]) -> Path:
    best: tuple[int, Path] | None = None
    for root in roots:
        platforms = root / "platforms"
        if not platforms.is_dir():
            continue
        for entry in platforms.iterdir():
            jar = entry / "android.jar"
            if not jar.is_file():
                continue
            name = entry.name.removeprefix("android-")
            try:
                api = int(float(name))
            except ValueError:
                api = 0
            if best is None or api > best[0]:
                best = (api, jar)
    if best is None:
        raise FileNotFoundError("Could not locate any platforms/android-*/android.jar")
    return best[1]


def find_tool(name: str, roots: list[Path]) -> str:
    hit = shutil.which(name)
    if hit:
        return hit
    for root in roots:
        bt = root / "build-tools"
        if bt.is_dir():
            for ver_dir in sorted(bt.iterdir(), reverse=True):
                cand = ver_dir / name
                if cand.is_file():
                    return str(cand)
    raise FileNotFoundError(f"Could not locate tool: {name}")


def main() -> None:
    t0 = time.monotonic()
    roots = find_sdk_roots()
    android_jar = find_android_jar(roots)
    javac = find_tool("javac", roots)
    d8 = find_tool("d8", roots)

    java_files = sorted(str(p) for p in AGENT_SRC.rglob("*.java"))
    if not java_files:
        raise RuntimeError(f"No .java files found under {AGENT_SRC}")

    OUT_DEX.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="catdroid_build_") as tmp:
        tmp_path = Path(tmp)
        classes_dir = tmp_path / "classes"
        dex_dir = tmp_path / "dex"
        classes_dir.mkdir()
        dex_dir.mkdir()

        subprocess.run(
            [
                javac,
                "--release",
                "11",
                "-encoding",
                "UTF-8",
                "-g:none",
                "-Xlint:unchecked",
                "-cp",
                str(android_jar),
                "-d",
                str(classes_dir),
                *java_files,
            ],
            check=True,
        )

        api_class = classes_dir / API_CLASS_ENTRY
        if not api_class.is_file():
            raise RuntimeError(f"javac did not produce {API_CLASS_ENTRY}")

        # Deterministic standalone API jar: fixed timestamp keeps its SHA stable across rebuilds.
        with zipfile.ZipFile(OUT_API_JAR, "w", zipfile.ZIP_DEFLATED) as jar:
            info = zipfile.ZipInfo(API_CLASS_ENTRY, date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            jar.writestr(info, api_class.read_bytes())

        class_files = sorted(str(p) for p in classes_dir.rglob("*.class"))
        subprocess.run(
            [
                d8,
                "--release",
                "--min-api",
                "29",
                "--lib",
                str(android_jar),
                "--output",
                str(dex_dir),
                *class_files,
            ],
            check=True,
        )

        built_dex = dex_dir / "classes.dex"
        if not built_dex.is_file():
            raise RuntimeError("d8 did not produce classes.dex")
        shutil.copy2(built_dex, OUT_DEX)

    data = OUT_DEX.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    jar_data = OUT_API_JAR.read_bytes()
    jar_sha = hashlib.sha256(jar_data).hexdigest()
    elapsed = time.monotonic() - t0
    print(f"Built {OUT_DEX} ({len(data)} bytes, sha256={sha[:16]}...) in {elapsed:.2f}s using {android_jar}")
    print(f"Built {OUT_API_JAR} ({len(jar_data)} bytes, sha256={jar_sha[:16]}...)")


if __name__ == "__main__":
    main()
