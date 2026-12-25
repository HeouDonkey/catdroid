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
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from catdroid.core.errors import CatDroidError
from catdroid.toolchain import inspect_toolchain

CACHE_VERSION = "catdroid-dex-v2"
API_JAR_PATH = Path(__file__).resolve().parent.parent / "assets" / "catdroid-api.jar"
MAX_DIAGNOSTIC_CHARS = 16_000

_PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)
_CLASS_RE = re.compile(
    r"\b(?:public\s+)?(?:(?:final|abstract|strictfp|static)\s+)*class\s+(\w+)"
)
_PUBLIC_CLASS_RE = re.compile(
    r"\bpublic\s+(?:(?:final|abstract|strictfp|static)\s+)*class\s+(\w+)"
)


class DexCompileError(CatDroidError, ValueError):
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
        CatDroidError.__init__(self, self.code, message, details)
        self.stage = stage
        self.diagnostics = diagnostics[-MAX_DIAGNOSTIC_CHARS:]

    def __str__(self) -> str:
        return self.message

    def to_dict(self) -> dict[str, object]:
        details = dict(self.details)
        if self.stage:
            details["stage"] = self.stage
        if self.diagnostics:
            details["diagnostics"] = self.diagnostics
        payload: dict[str, object] = {
            "code": self.code,
            "message": self.message,
            "type": type(self).__name__,
        }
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


def _sha256_path(path: Path) -> str:
    if path.is_file():
        return _sha256_file(path)
    digest = hashlib.sha256()
    for child in sorted(path.rglob("*")):
        if child.is_file():
            digest.update(child.relative_to(path).as_posix().encode("utf-8"))
            digest.update(b"\x00")
            with child.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            digest.update(b"\x00")
    return digest.hexdigest()


def _extract_aidl_include_root(aidl_path: Path) -> Path:
    try:
        text = aidl_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return aidl_path.parent
    match = _PACKAGE_RE.search(text)
    if not match:
        return aidl_path.parent
    pkg_parts = tuple(match.group(1).split("."))
    parent_parts = aidl_path.parent.parts
    if len(parent_parts) >= len(pkg_parts) and parent_parts[-len(pkg_parts):] == pkg_parts:
        return aidl_path.parents[len(pkg_parts)]
    return aidl_path.parent


def _resolve_compile_inputs(
    extra_classpath: Sequence[str | Path] | None,
    aidl_files: Sequence[str | Path] | None,
    aidl_include_dirs: Sequence[str | Path] | None,
) -> tuple[list[Path], list[Path], list[Path]]:
    cp_paths: list[Path] = []
    for raw in extra_classpath or ():
        p = Path(raw).expanduser().resolve()
        if not (p.is_file() or p.is_dir()):
            raise DexCompileError(f"Extra classpath entry not found: {p}", stage="input")
        cp_paths.append(p)

    aidl_paths: list[Path] = []
    for raw in aidl_files or ():
        p = Path(raw).expanduser().resolve()
        if not p.is_file():
            raise DexCompileError(f"AIDL file not found: {p}", stage="input")
        if p.suffix.lower() != ".aidl":
            raise DexCompileError(f"Expected a .aidl file, got: {p}", stage="input")
        aidl_paths.append(p)

    include_dirs: list[Path] = []
    for raw in aidl_include_dirs or ():
        p = Path(raw).expanduser().resolve()
        if not p.is_dir():
            raise DexCompileError(f"AIDL include directory not found: {p}", stage="input")
        include_dirs.append(p)

    return cp_paths, aidl_paths, include_dirs


def _pack_dir_jar(src_dir: Path, out_jar: Path) -> Path:
    with zipfile.ZipFile(out_jar, "w", zipfile.ZIP_DEFLATED) as jar:
        for child in sorted(src_dir.rglob("*")):
            if child.is_file():
                jar.write(child, child.relative_to(src_dir).as_posix())
    return out_jar


def _select_tools(*, need_aidl: bool = False) -> tuple[str, str, Path, str | None]:
    info = inspect_toolchain()
    if not info.javac:
        raise DexCompileError("Could not locate 'javac'", stage="toolchain")
    if not info.d8:
        raise DexCompileError("Could not locate 'd8'", stage="toolchain")
    if not info.android_jars:
        raise DexCompileError("Could not locate platforms/android-*/android.jar", stage="toolchain")
    if need_aidl and not info.aidl:
        raise DexCompileError("Could not locate 'aidl' compiler in Android build-tools", stage="toolchain")
    android_jar = Path(str(info.android_jars[0]["path"]))
    if not API_JAR_PATH.is_file():
        raise DexCompileError(
            f"Missing bundled API jar: {API_JAR_PATH} (run scripts/build_agent.py)",
            stage="toolchain",
        )
    return info.javac, info.d8, android_jar, info.aidl


def _cache_key(
    source: str,
    class_name: str,
    javac: str,
    d8: str,
    android_jar: Path,
    api_jar: Path,
    *,
    aidl_bin: str | None = None,
    cp_paths: Sequence[Path] = (),
    aidl_paths: Sequence[Path] = (),
    include_dirs: Sequence[Path] = (),
) -> str:
    try:
        stat = android_jar.stat()
        android_marker = f"{android_jar}:{stat.st_size}:{stat.st_mtime_ns}"
    except OSError:
        android_marker = str(android_jar)
    parts = [
        CACHE_VERSION,
        _sha256(source.encode("utf-8")),
        class_name,
        javac,
        d8,
        android_marker,
        _sha256_file(api_jar),
        aidl_bin or "",
        ",".join(f"{p}:{_sha256_path(p)}" for p in cp_paths),
        ",".join(f"{p}:{_sha256_file(p)}" for p in aidl_paths),
        ",".join(f"{p}:{_sha256_path(p)}" for p in include_dirs),
    ]
    return _sha256("\x00".join(parts).encode("utf-8"))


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
    extra_classpath: Sequence[str | Path] | None = None,
    aidl_files: Sequence[str | Path] | None = None,
    aidl_include_dirs: Sequence[str | Path] | None = None,
) -> DexResult:
    """Compile Java source (plus optional AIDL files & extra compile-only JARs) into DEX bytes."""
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

    cp_paths, aidl_paths, include_dirs = _resolve_compile_inputs(
        extra_classpath, aidl_files, aidl_include_dirs
    )
    javac, d8, android_jar, aidl_bin = _select_tools(need_aidl=bool(aidl_paths))
    started = time.monotonic()
    key = _cache_key(
        source,
        resolved,
        javac,
        d8,
        android_jar,
        API_JAR_PATH,
        aidl_bin=aidl_bin if aidl_paths else None,
        cp_paths=cp_paths,
        aidl_paths=aidl_paths,
        include_dirs=include_dirs,
    )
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

    pkg_parts = resolved.split(".")[:-1]
    simple_name = resolved.rsplit(".", 1)[-1]
    with tempfile.TemporaryDirectory(prefix="catdroid_dex_") as tmp:
        tmp_path = Path(tmp)
        source_dir = tmp_path / "src"
        aidl_gen = tmp_path / "aidl_gen"
        classes_dir = tmp_path / "classes"
        dex_dir = tmp_path / "dex"
        source_dir.mkdir()
        aidl_gen.mkdir()
        classes_dir.mkdir()
        dex_dir.mkdir()

        pkg_src_dir = source_dir.joinpath(*pkg_parts) if pkg_parts else source_dir
        pkg_src_dir.mkdir(parents=True, exist_ok=True)
        source_file = pkg_src_dir / f"{simple_name}.java"
        source_file.write_text(source, encoding="utf-8")

        aidl_java_files: list[str] = []
        if aidl_paths:
            assert aidl_bin is not None
            dedup_inc: list[Path] = []
            seen_inc: set[Path] = set()
            for candidate in [*include_dirs, *(_extract_aidl_include_root(p) for p in aidl_paths)]:
                if candidate not in seen_inc:
                    seen_inc.add(candidate)
                    dedup_inc.append(candidate)
            framework_aidl = android_jar.parent / "framework.aidl"
            for aidl_path in aidl_paths:
                aidl_cmd = [aidl_bin, "--transaction_names"]
                if framework_aidl.is_file():
                    aidl_cmd.extend(["-p", str(framework_aidl)])
                for inc in dedup_inc:
                    aidl_cmd.extend([f"-I{inc}"])
                aidl_cmd.extend(["-o", str(aidl_gen), str(aidl_path)])
                _run(aidl_cmd, stage="aidl", cwd=tmp_path)
            aidl_java_files = sorted(str(p) for p in aidl_gen.rglob("*.java"))
            if not aidl_java_files:
                raise DexCompileError("aidl produced no Java sources", stage="aidl")

        cp_entries = [str(android_jar), str(API_JAR_PATH), *(str(p) for p in cp_paths)]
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
                os.pathsep.join(cp_entries),
                "-d",
                str(classes_dir),
                str(source_file),
                *aidl_java_files,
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

        d8_libs: list[str] = ["--lib", str(android_jar), "--lib", str(API_JAR_PATH)]
        for idx, cp_entry in enumerate(cp_paths):
            lib_file = (
                _pack_dir_jar(cp_entry, tmp_path / f"cp_{idx}.jar")
                if cp_entry.is_dir()
                else cp_entry
            )
            d8_libs.extend(["--lib", str(lib_file)])

        _run(
            [
                d8,
                "--release",
                "--min-api",
                "29",
                *d8_libs,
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