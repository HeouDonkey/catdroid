"""Pure-Python APK Signature Scheme v2 signer and key management."""

from __future__ import annotations

import datetime
import hashlib
import os
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIGNATURE_SCHEME_V2_BLOCK_ID = 0x7109871A
SIG_RSA_PKCS1_V15_SHA256 = 0x0103
CHUNK_SIZE = 1048576  # 1 MiB
EOCD_SIGNATURE = b"\x50\x4b\x05\x06"


def config_keys_dir() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
    return base / "catdroid" / "keys"


def generate_keypair() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """Generate a 2048-bit RSA key and self-signed X.509 certificate for APK v2 signing."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "CatDroid Probe"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CatDroid"),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650 * 3))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def load_or_create_default_keypair() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """Load persistent machine-local debug key/cert or create it with 0600 permissions."""
    keys_dir = config_keys_dir()
    key_path = keys_dir / "default.pem"
    cert_path = keys_dir / "default.crt.der"
    if key_path.is_file() and cert_path.is_file():
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        cert = x509.load_der_x509_certificate(cert_path.read_bytes())
        assert isinstance(key, rsa.RSAPrivateKey)
        return key, cert

    keys_dir.mkdir(parents=True, exist_ok=True)
    key, cert = generate_keypair()
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_der = cert.public_bytes(serialization.Encoding.DER)

    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key_pem)
    finally:
        os.close(fd)
    cert_path.write_bytes(cert_der)
    return key, cert


def cert_sha256_hex(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _lp(data: bytes) -> bytes:
    """Length-prefixed uint32 LE byte string."""
    return struct.pack("<I", len(data)) + data


def _find_eocd(apk: bytes) -> int:
    min_offset = max(0, len(apk) - 65535 - 22)
    idx = apk.rfind(EOCD_SIGNATURE, min_offset)
    if idx < 0 or idx + 22 > len(apk):
        raise ValueError("Invalid ZIP: EOCD signature not found")
    comment_len = struct.unpack_from("<H", apk, idx + 20)[0]
    if idx + 22 + comment_len != len(apk):
        raise ValueError("Invalid ZIP: EOCD comment length mismatch")
    return idx


def _compute_v2_content_digest(sec1: bytes, sec3: bytes, sec4: bytes) -> bytes:
    chunk_digests: list[bytes] = []
    for section in (sec1, sec3, sec4):
        offset = 0
        total = len(section)
        if total == 0:
            continue
        while offset < total:
            chunk = section[offset : offset + CHUNK_SIZE]
            h = hashlib.sha256()
            h.update(b"\xa5")
            h.update(struct.pack("<I", len(chunk)))
            h.update(chunk)
            chunk_digests.append(h.digest())
            offset += len(chunk)

    top = hashlib.sha256()
    top.update(b"\x5a")
    top.update(struct.pack("<I", len(chunk_digests)))
    for d in chunk_digests:
        top.update(d)
    return top.digest()


def sign_apk_v2(
    unsigned_apk: bytes,
    private_key: rsa.RSAPrivateKey,
    certificate: x509.Certificate,
) -> bytes:
    """Sign an unsigned ZIP/APK using APK Signature Scheme v2 (RSA-SHA256)."""
    eocd_offset = _find_eocd(unsigned_apk)
    cd_size, cd_offset = struct.unpack_from("<II", unsigned_apk, eocd_offset + 12)
    if cd_offset + cd_size != eocd_offset:
        raise ValueError("Invalid ZIP: Central Directory does not directly precede EOCD")

    sec1 = unsigned_apk[:cd_offset]
    sec3 = unsigned_apk[cd_offset:eocd_offset]
    # Section 4: EOCD with cd_offset equal to APK Signing Block start (= pre-insertion cd_offset)
    sec4 = unsigned_apk[eocd_offset:]

    digest = _compute_v2_content_digest(sec1, sec3, sec4)

    digests_seq = _lp(struct.pack("<I", SIG_RSA_PKCS1_V15_SHA256) + _lp(digest))
    certs_seq = _lp(certificate.public_bytes(serialization.Encoding.DER))
    signed_data = _lp(digests_seq) + _lp(certs_seq) + _lp(b"")

    signature = private_key.sign(signed_data, padding.PKCS1v15(), hashes.SHA256())
    signatures_seq = _lp(struct.pack("<I", SIG_RSA_PKCS1_V15_SHA256) + _lp(signature))

    spki_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    signer = _lp(signed_data) + _lp(signatures_seq) + _lp(spki_der)
    v2_scheme_value = _lp(_lp(signer))

    pair_payload = struct.pack("<I", APK_SIGNATURE_SCHEME_V2_BLOCK_ID) + v2_scheme_value
    pair = struct.pack("<Q", len(pair_payload)) + pair_payload

    # APK Signing Block size_of_block excludes the leading 8-byte uint64 size field
    size_of_block = len(pair) + 8 + len(APK_SIG_BLOCK_MAGIC)
    signing_block = (
        struct.pack("<Q", size_of_block)
        + pair
        + struct.pack("<Q", size_of_block)
        + APK_SIG_BLOCK_MAGIC
    )

    new_cd_offset = cd_offset + len(signing_block)
    new_eocd = bytearray(sec4)
    struct.pack_into("<I", new_eocd, 16, new_cd_offset)

    return sec1 + signing_block + sec3 + bytes(new_eocd)
