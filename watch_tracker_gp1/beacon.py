"""Pinned drand quicknet chain, cryptographic verification (RFC9380 G1 signatures)."""
from datetime import datetime, timezone
from hashlib import sha256
import math
from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.bls.point_compression import decompress_G1, decompress_G2
from py_ecc.optimized_bls12_381 import G2, curve_order, is_inf, multiply, pairing

from watch_tracker_gp1.gp1 import hex_bytes

CHAIN = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
KEY = "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
GENESIS = 1692803367
PERIOD = 3
SCHEME = "bls-unchained-g1-rfc9380"
DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"


def round_time(round_no):
    if type(round_no) is not int or not 1 <= round_no < 2**64:
        raise ValueError("invalid round")
    return datetime.fromtimestamp(GENESIS+(round_no-1)*PERIOD, timezone.utc)


def round_at_or_after(when):
    if when.tzinfo is None:
        raise ValueError("timezone required")
    return max(1,math.ceil((when.timestamp()-GENESIS)/PERIOD)+1)


def verify_beacon(payload, round_no):
    if type(payload.get("round")) is not int or payload["round"] != round_no:
        raise ValueError("beacon round mismatch")
    round_time(round_no)
    sig = hex_bytes(payload.get("signature"),48)
    random = hex_bytes(payload.get("randomness"),32)
    if sha256(sig).digest()!=random:
        raise ValueError("beacon randomness mismatch")
    try:
        key = bytes.fromhex(KEY)
        pk=decompress_G2((int.from_bytes(key[:48],"big"),int.from_bytes(key[48:],"big")))
        point=decompress_G1(int.from_bytes(sig,"big"))
        if is_inf(pk) or is_inf(point) or not is_inf(multiply(pk,curve_order)) or not is_inf(multiply(point,curve_order)):
            raise ValueError("invalid subgroup")
        hashed=hash_to_G1(sha256(round_no.to_bytes(8,"big")).digest(),DST,sha256)
        if pairing(pk,hashed) != pairing(G2,point):
            raise ValueError("beacon signature mismatch")
    except (ValueError,TypeError,AssertionError) as exc:
        raise ValueError("invalid beacon signature") from exc
    return random

