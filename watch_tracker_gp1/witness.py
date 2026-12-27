"""FreeTSA RFC 3161 independent timestamp authority adapter (GP1 / P3.1).

No application settings or user-controlled trust anchors. The signed TSR, its
nonce-bearing TSQ and independently pinned public certificates travel in the
public proof so verification works offline. A timestamp proves existence,
NOT uniqueness/publication; public campaign commitment is a separate P5 gate.
"""
import base64
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from watch_tracker_gp1.gp1 import digest

PROVIDER = "freetsa-rfc3161-v1"
TSA_URL = "https://freetsa.org/tsr"
CERT_URL = "https://freetsa.org/files/tsa.crt"
CA_URL = "https://freetsa.org/files/cacert.pem"
TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 131072
# DER certificate SHA-256 fingerprints published by FreeTSA (2026 signing CA).
# This is a fixed trust decision, NOT a fingerprint fetched alongside the cert.
TSA_CERT_SHA256 = "32e841a95cc1164101ffde41298ef2fc75c1c4372ef095e88a6bbd47dfb191fc"
CA_CERT_SHA256 = "a6379e7cecc05faa3cbf076013d745e327bbbaa38c0b9af22469d4701d18aabc"
ALLOWED_ACCURACY_SECONDS = 1

def _certificate(pem: bytes, fingerprint: str) -> None:
    try:
        certificate = x509.load_pem_x509_certificate(pem)
    except ValueError as exc:
        raise ValueError("freetsa_invalid_certificate") from exc
    if certificate.fingerprint(hashes.SHA256()).hex() != fingerprint:
        raise ValueError("freetsa_certificate_pin_mismatch")

def _openssl(*args: str) -> str:
    try:
        result = subprocess.run(
            ["openssl", *args], capture_output=True, check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("openssl_unavailable") from exc
    if result.returncode:
        raise ValueError("freetsa_signature_or_imprint_invalid")
    return result.stdout.decode("utf-8", errors="replace")

def _timestamp_from_reply(text: str) -> datetime:
    match = re.search(r"^Time stamp:\s*(.+)$", text, flags=re.MULTILINE)
    if not match:
        raise ValueError("freetsa_timestamp_absent")
    value = " ".join(match.group(1).split())
    for fmt in ("%b %d %H:%M:%S.%f %Y GMT", "%b %d %H:%M:%S %Y GMT",
                "%b %d %Y %H:%M:%S.%f GMT", "%b %d %Y %H:%M:%S GMT"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    raise ValueError("freetsa_timestamp_invalid")

def _files(raw: bytes, tsq: bytes | None, tsr: bytes | None,
           ca: bytes | None, tsa: bytes | None, *, operation: str):
    with tempfile.TemporaryDirectory(prefix="giveaway-freetsa-") as directory:
        root = Path(directory)
        (root / "data.bin").write_bytes(raw)
        if tsq is None:
            _openssl("ts", "-query", "-data", str(root / "data.bin"),
                     "-sha256", "-cert", "-out", str(root / "request.tsq"))
            return (root / "request.tsq").read_bytes()
        (root / "request.tsq").write_bytes(tsq)
        if tsr is None or ca is None or tsa is None:
            raise ValueError("freetsa_missing_proof")
        (root / "response.tsr").write_bytes(tsr)
        (root / "ca.pem").write_bytes(ca)
        (root / "tsa.pem").write_bytes(tsa)
        # A pinned untrusted chain input alone does not pin the actual signer:
        # OpenSSL can select a different timestamping certificate embedded in
        # the token if it chains to the same trusted CA. Verify CMS separately,
        # export the actual signer, then compare its DER fingerprint.
        _openssl("ts", "-reply", "-in", str(root / "response.tsr"),
                 "-token_out", "-out", str(root / "token.der"))
        _openssl("cms", "-verify", "-inform", "DER", "-in", str(root / "token.der"),
                 "-certfile", str(root / "tsa.pem"), "-CAfile", str(root / "ca.pem"),
                 "-no-CApath", "-no-CAstore", "-purpose", "timestampsign",
                 "-signer", str(root / "actual-signer.pem"), "-out", str(root / "content.der"))
        actual = (root / "actual-signer.pem").read_bytes()
        if actual.count(b"-----BEGIN CERTIFICATE-----") != 1:
            raise ValueError("freetsa_unexpected_signer_count")
        _certificate(actual, TSA_CERT_SHA256)
        common = ("-in", str(root / "response.tsr"), "-CAfile", str(root / "ca.pem"),
                  "-untrusted", str(root / "tsa.pem"))
        # -queryfile verifies the random nonce; -data independently binds
        # the supplied canonical bytes to the signed SHA-256 imprint.
        _openssl("ts", "-verify", *common, "-queryfile", str(root / "request.tsq"))
        _openssl("ts", "-verify", *common, "-data", str(root / "data.bin"))
        return _timestamp_from_reply(_openssl("ts", "-reply", "-in",
                                              str(root / "response.tsr"), "-text"))

def _decode(value: object, max_bytes: int) -> bytes:
    if not isinstance(value, str) or len(value) > max_bytes * 2:
        raise ValueError("freetsa_invalid_encoding")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("freetsa_invalid_encoding") from exc
    if len(raw) > max_bytes:
        raise ValueError("freetsa_oversized_proof")
    return raw

def verify_receipt(receipt: dict, raw: bytes, slug: str, stage: str, *,
                   earliest: datetime, latest: datetime, now: datetime) -> datetime:
    expected = {"provider", "campaign", "stage", "digest", "request_b64",
                "response_b64", "ca_pem_b64", "tsa_pem_b64", "gen_time"}
    if not isinstance(receipt, dict) or set(receipt) != expected:
        raise ValueError("freetsa_invalid_receipt")
    if (receipt["provider"] != PROVIDER or receipt["campaign"] != slug or
        receipt["stage"] != stage or receipt["digest"] != digest(raw)):
        raise ValueError("freetsa_receipt_mismatch")
    ca = _decode(receipt["ca_pem_b64"], 16384)
    tsa = _decode(receipt["tsa_pem_b64"], 16384)
    _certificate(ca, CA_CERT_SHA256)
    _certificate(tsa, TSA_CERT_SHA256)
    tsq = _decode(receipt["request_b64"], 8192)
    tsr = _decode(receipt["response_b64"], MAX_RESPONSE_BYTES)
    stamped = _files(raw, tsq, tsr, ca, tsa, operation="verify")
    if receipt["gen_time"] != stamped.isoformat():
        raise ValueError("freetsa_timestamp_mismatch")
    if any(v.tzinfo is None for v in (earliest, latest, now)):
        raise ValueError("freetsa_naive_time")
    # FreeTSA documents an accuracy of ±500 ms; use conservative 1 s bounds.
    slack = timedelta(seconds=ALLOWED_ACCURACY_SECONDS)
    if not earliest - slack <= stamped or not stamped + slack < latest or stamped > now + slack:
        raise ValueError("freetsa_timestamp_out_of_bounds")
    return stamped

