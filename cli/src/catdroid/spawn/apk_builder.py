"""Pure-Python 4-byte-aligned APK (ZIP) builder without external zipalign."""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from importlib import resources


def load_agent_dex() -> bytes:
    """Load the precompiled static agent-classes.dex bundled in catdroid.assets."""
    ref = resources.files("catdroid.assets").joinpath("agent-classes.dex")
    return ref.read_bytes()


def _dos_time_date() -> tuple[int, int]:
    # Fixed deterministic timestamp: 2024-01-01 00:00:00
    dos_time = 0
    dos_date = ((2024 - 1980) << 9) | (1 << 5) | 1
    return dos_time, dos_date


def build_unsigned_apk(manifest_axml: bytes, dex_bytes: bytes | None = None) -> bytes:
    """Build an unsigned APK with 4-byte-aligned STORED classes.dex and DEFLATED AndroidManifest.xml.

    Emits standard 32-bit ZIP headers (no ZIP64, no data descriptors) so APK Signature Scheme v2
    and Android PackageParser / zipalign -c 4 validate cleanly.
    """
    if dex_bytes is None:
        dex_bytes = load_agent_dex()

    dos_time, dos_date = _dos_time_date()

    # Compress AndroidManifest.xml with raw deflate (wbits=-15)
    compressor = zlib.compressobj(level=9, method=zlib.DEFLATED, wbits=-15)
    manifest_comp = compressor.compress(manifest_axml) + compressor.flush()
    manifest_crc = zlib.crc32(manifest_axml) & 0xFFFFFFFF

    dex_crc = zlib.crc32(dex_bytes) & 0xFFFFFFFF

    buf = io.BytesIO()
    cd_records: list[bytes] = []

    # Entry 1: AndroidManifest.xml (DEFLATED)
    manifest_name = b"AndroidManifest.xml"
    manifest_offset = buf.tell()
    buf.write(
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,  # version needed
            0,   # flags
            zipfile.ZIP_DEFLATED,
            dos_time,
            dos_date,
            manifest_crc,
            len(manifest_comp),
            len(manifest_axml),
            len(manifest_name),
            0,   # extra len
        )
    )
    buf.write(manifest_name)
    buf.write(manifest_comp)
    cd_records.append(
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,  # version made by
            20,  # version needed
            0,   # flags
            zipfile.ZIP_DEFLATED,
            dos_time,
            dos_date,
            manifest_crc,
            len(manifest_comp),
            len(manifest_axml),
            len(manifest_name),
            0,   # extra len
            0,   # comment len
            0,   # disk number
            0,   # internal attrs
            0,   # external attrs
            manifest_offset,
        )
        + manifest_name
    )

    # Entry 2: classes.dex (STORED, 4-byte aligned payload offset)
    dex_name = b"classes.dex"
    dex_offset = buf.tell()
    unaligned_data_start = dex_offset + 30 + len(dex_name)
    pad_len = (-unaligned_data_start) % 4
    extra = b"\x00" * pad_len

    buf.write(
        struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            20,
            0,
            zipfile.ZIP_STORED,
            dos_time,
            dos_date,
            dex_crc,
            len(dex_bytes),
            len(dex_bytes),
            len(dex_name),
            len(extra),
        )
    )
    buf.write(dex_name)
    buf.write(extra)
    assert buf.tell() % 4 == 0
    buf.write(dex_bytes)
    cd_records.append(
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            zipfile.ZIP_STORED,
            dos_time,
            dos_date,
            dex_crc,
            len(dex_bytes),
            len(dex_bytes),
            len(dex_name),
            0,  # extra len in CD stays 0 (matches zipalign)
            0,
            0,
            0,
            0,
            dex_offset,
        )
        + dex_name
    )

    cd_offset = buf.tell()
    cd_bytes = b"".join(cd_records)
    buf.write(cd_bytes)

    # End of Central Directory (EOCD)
    buf.write(
        struct.pack(
            "<IHHHHIIH",
            0x06054B50,
            0,
            0,
            len(cd_records),
            len(cd_records),
            len(cd_bytes),
            cd_offset,
            0,  # comment length
        )
    )
    return buf.getvalue()
