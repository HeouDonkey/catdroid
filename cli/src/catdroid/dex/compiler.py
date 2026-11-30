"""Host-side Java -> DEX compilation with SHA-256 content caching.

The agent executes the resulting DEX entirely in memory through ``InMemoryDexClassLoader``.
Compilation uses the same ``javac --release 11`` + ``d8 --min-api 29`` contract as the agent
build, plus ``catdroid-api.jar`` so snippet sources can import ``ProbeContext``.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from catdroid.toolchain import inspect_toolchain

CACHE_VERSION = "catdroid-dex-v1"
API_JAR_PATH = Path(__file__).resolve().parent.parent / "assets" / "catdroid-api.jar"
MAX_DIAGNOSTIC_CHARS = 16_000

_PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)
_CLASS_RE = re.compile(
    r"\b(?:public\s+)?(?:(?:final|abstract|strictfp|static)\s+)*class\s+(\w+)"
)
_PUBLIC_CLASS_RE = re.compile(
    r"\bpublic\s+(?:(?:final|abstract|strictfp|static)\s+)*class\s+(\w+)"
)


class DexCompileError(ValueError):
    """Structured compile failure preserving javac/d8 diagnostics."""

    code = "ERR_DEX_COMPILE"

    def __init__(
        self,
        message: str,
        *,
        stage: str = "",
        diagnostics: str = "",
        details: dict[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.stage = stage
        self.diagnostics = diagnostics[-MAX_DIAGNOSTIC_CHARS:]
        self.details = details or {}

    def to_dict(self) -> dict[str, object]:
        details = dict(self.details)
        if self.stage:
            details["stage"] = self.stage
        if self.diagnostics:
            details["diagnostics"] = self.diagnostics
        payload: dict[str, object] = {"code": self.code, "message": self.message}
        if details:
            payload["details"] = details
        return payload


@dataclass(frozen=True)
class DexResult:
    class_name: str
    dex_bytes: bytes
    cached: bool
    sha256: str
    source_sha256: str
    cache_path: str | None
    javac: str
    d8: str
    android_jar: str
    compile_ms: int = 0

    @property
    def size_bytes(self) -> int:
        return len(self.dex_bytes)

    def to_dict(self) -> dict[str, object]:
        return {
            "class_name": self.class_name,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "source_sha256": self.source_sha256,
            "cached": self.cached,
            "cache_path": self.cache_path,
            "javac": self.javac,
            "d8": self.d8,
            "android_jar": self.android_jar,
            "compile_ms": self.compile_ms,
        }


def detect_class_name(source: str) -> str | None:
    """Best-effort FQCN detection from a Java source snippet."""
    match = _PUBLIC_CLASS_RE.search(source) or _CLASS_RE.search(source)
    if not match:
        return None
    package_match = _PACKAGE_RE.search(source)
    simple = match.group(1)
    if package_match:
        return f"{package_match.group(1)}.{simple}"
    return simple


def cache_dir() -> Path:
    raw = os.environ.get("CATDROID_DEX_CACHE_DIR") or os.environ.get("XDG_CACHE_HOME")
    base = Path(raw).expanduser() if raw else Path.home() / ".cache"
    if os.environ.get("CATDROID_DEX_CACHE_DIR"):
        return base
    return base / "catdroid" / "dex"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _select_tools() -> tuple[str, str, Path]:
    info = inspect_toolchain()
    if not info.javac:
        raise DexCompileError("Could not locate 'javac'", stage="toolchain")
    if not info.d8:
        raise DexCompileError("Could not locate 'd8'", stage="toolchain")
    if not info.android_jars:
        raise DexCompileError("Could not locate platforms/android-*/android.jar", stage="toolchain")
    android_jar = Path(str(info.android_jars[0]["path"]))
    if not API_JAR_PATH.is_file():
        raise DexCompileError(
            f"Missing bundled API jar: {API_JAR_PATH} (run scripts/build_agent.py)",
            stage="toolchain",
        )
    return info.javac, info.d8, android_jar


def _cache_key(
    source: str,
    class_name: str,
    javac: str,
    d8: str,
    android_jar: Path,
    api_jar: Path,
) -> str:
    try:
        stat = android_jar.stat()
        android_marker = f"{android_jar}:{stat.st_size}:{stat.st_mtime_ns}"
    except OSError:
        android_marker = str(android_jar)
    material = "\x00".join(
        [
            CACHE_VERSION,
            _sha256(source.encode("utf-8")),
            class_name,
            javac,
            d8,
            android_marker,
            _sha256_file(api_jar),
        ]
    )
    return _sha256(material.encode("utf-8"))


def _run(cmd: list[str], *, stage: str, cwd: Path) -> None:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=180,
        )
    except FileNotFoundError as exc:
        raise DexCompileError(f"{stage} tool not found: {exc}", stage=stage) from exc
    except subprocess.TimeoutExpired as exc:
        raise DexCompileError(f"{stage} timed out after {exc.timeout}s", stage=stage) from exc
    if proc.returncode != 0:
        diagnostics = (proc.stdout or "") + (proc.stderr or "")
        raise DexCompileError(
            f"{stage} failed with exit code {proc.returncode}",
            stage=stage,
            diagnostics=diagnostics,
            details={"command": " ".join(cmd)},
        )


def compile_java(
    source: str,
    class_name: str | None = None,
    *,
    use_cache: bool = True,
) -> DexResult:
    """Compile Java source into DEX bytes, reusing a content-addressed cache when possible."""
    if not source or not source.strip():
        raise DexCompileError("Empty Java source", stage="input")
    resolved = (class_name or "").strip() or detect_class_name(source)
    if not resolved:
        raise DexCompileError(
            "Could not detect a class name; pass --class <fully.qualified.Name>",
            stage="input",
        )
    if not re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", resolved):
        raise DexCompileError(f"Invalid class name: {resolved!r}", stage="input")

    javac, d8, android_jar = _select_tools()
    started = time.monotonic()
    key = _cache_key(source, resolved, javac, d8, android_jar, API_JAR_PATH)
    entry = cache_dir() / f"{key}.dex"
    source_sha = _sha256(source.encode("utf-8"))

    if use_cache and entry.is_file():
        data = entry.read_bytes()
        if data.startswith(b"dex\n"):
            return DexResult(
                class_name=resolved,
                dex_bytes=data,
                cached=True,
                sha256=_sha256(data),
                source_sha256=source_sha,
                cache_path=str(entry),
                javac=javac,
                d8=d8,
                android_jar=str(android_jar),
                compile_ms=0,
            )

    simple_name = resolved.rsplit(".", 1)[-1]
    with tempfile.TemporaryDirectory(prefix="catdroid_dex_") as tmp:
        tmp_path = Path(tmp)
        source_dir = tmp_path / "src"
        classes_dir = tmp_path / "classes"
        dex_dir = tmp_path / "dex"
        source_dir.mkdir()
        classes_dir.mkdir()
        dex_dir.mkdir()
        source_file = source_dir / f"{simple_name}.java"
        source_file.write_text(source, encoding="utf-8")

        _run(
            [
                javac,
                "--release",
                "11",
                "-encoding",
                "UTF-8",
                "-g:none",
                "-Xlint:none",
                "-cp",
                f"{android_jar}{os.pathsep}{API_JAR_PATH}",
                "-d",
                str(classes_dir),
                str(source_file),
            ],
            stage="javac",
            cwd=tmp_path,
        )

        class_files = sorted(str(p) for p in classes_dir.rglob("*.class"))
        if not class_files:
            raise DexCompileError("javac produced no class files", stage="javac")
        expected = classes_dir / (resolved.replace(".", "/") + ".class")
        if not expected.is_file():
            raise DexCompileError(
                f"javac did not produce expected class {resolved}",
                stage="javac",
                details={"class_files": [str(Path(p).relative_to(classes_dir)) for p in class_files]},
            )

        _run(
            [
                d8,
                "--release",
                "--min-api",
                "29",
                "--lib",
                str(android_jar),
                "--lib",
                str(API_JAR_PATH),
                "--output",
                str(dex_dir),
                *class_files,
            ],
            stage="d8",
            cwd=tmp_path,
        )
        built = dex_dir / "classes.dex"
        if not built.is_file():
            raise DexCompileError("d8 did not produce classes.dex", stage="d8")
        data = built.read_bytes()

    if not data.startswith(b"dex\n"):
        raise DexCompileError("d8 output is not a DEX file", stage="d8")

    if use_cache:
        entry.parent.mkdir(parents=True, exist_ok=True)
        tmp_entry = entry.with_suffix(".dex.tmp")
        tmp_entry.write_bytes(data)
        os.replace(tmp_entry, entry)

    return DexResult(
        class_name=resolved,
        dex_bytes=data,
        cached=False,
        sha256=_sha256(data),
        source_sha256=source_sha,
        cache_path=str(entry) if use_cache else None,
        javac=javac,
        d8=d8,
        android_jar=str(android_jar),
        compile_ms=int((time.monotonic() - started) * 1000),
    )


def load_precompiled_dex(path: str | Path, class_name: str) -> DexResult:
    """Load a prebuilt DEX file (``dex run --dex``)."""
    dex_path = Path(path).expanduser()
    if not dex_path.is_file():
        raise DexCompileError(f"DEX file not found: {dex_path}", stage="load")
    data = dex_path.read_bytes()
    if not data.startswith(b"dex\n"):
        raise DexCompileError(f"Not a DEX file: {dex_path}", stage="load")
    if not class_name.strip():
        raise DexCompileError("Precompiled DEX requires --class", stage="input")
    return DexResult(
        class_name=class_name.strip(),
        dex_bytes=data,
        cached=False,
        sha256=_sha256(data),
        source_sha256="",
        cache_path=str(dex_path),
        javac="",
        d8="",
        android_jar="",
        compile_ms=0,
    )


# Convenience aliases used by the CLI and SDK-facing tests.
compile_java_to_dex = compile_java
compile_source_to_dex = compile_java
compile_dex = compile_java
load_dex_file = load_precompiled_dex