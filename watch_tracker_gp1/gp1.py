"""GP1 canonical input and deterministic weighted selection, independent of DB."""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import struct

# GP1 integer range, copied verbatim from the source config.py.
MAX_TICKETS = 2**53 - 1


@dataclass(frozen=True)
class Range:
    number: int
    start: int
    end: int

    @property
    def weight(self):
        return self.end - self.start + 1


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(raw):
    return sha256(raw).hexdigest()


def hex_bytes(value, length):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{%d}" % (length*2), value):
        raise ValueError("invalid hex")
    return bytes.fromhex(value)


def decimal(value, *, allow_zero=False):
    if not re.fullmatch(r"0|[1-9][0-9]*", value) or (value == "0" and not allow_zero):
        raise ValueError("invalid decimal")
    number = int(value)
    if number > MAX_TICKETS:
        raise ValueError("number overflow")
    return number


def parse_snapshot(raw, slug, rules_hash):
    hex_bytes(rules_hash, 32)
    if not re.fullmatch(r"[a-z0-9-]{1,80}", slug) or not raw.endswith(b"\n"):
        raise ValueError("invalid snapshot")
    lines = raw.decode("ascii").split("\n")[:-1]
    if len(lines) < 4 or lines[:3] != ["GP1-SNAPSHOT", f"campaign={slug}", f"rules={rules_hash}"] or not lines[3].startswith("rows="):
        raise ValueError("invalid snapshot header")
    if decimal(lines[3][5:], allow_zero=True) != len(lines)-4:
        raise ValueError("invalid rows")
    result = []
    end = number = 0
    for line in lines[4:]:
        n, a, b = map(decimal, line.split(","))
        if n <= number or a != end+1 or b < a:
            raise ValueError("invalid range")
        result.append(Range(n, a, b))
        end, number = b, n
    return result


def pool_bytes(slug, snapshot_hash, sequence, slot, rows):
    hex_bytes(snapshot_hash, 32)
    if not re.fullmatch(r"[a-z0-9-]{1,80}", slug) or sequence < 1 or slot < 1:
        raise ValueError("invalid pool header")
    previous = end = 0
    for r in rows:
        if not (previous < r.number <= MAX_TICKETS and end < r.start <= r.end <= MAX_TICKETS):
            raise ValueError("invalid pool range")
        previous, end = r.number, r.end
    return ("\n".join(["GP1-POOL", f"campaign={slug}", f"snapshot={snapshot_hash}",
                      f"draw={sequence}", f"slot={slot}", f"rows={len(rows)}",
                      *[f"{r.number},{r.start},{r.end}" for r in rows]])+"\n").encode("ascii")


def choose(seed, beacon, snapshot_hash, pool_hash, sequence, slot, round_no, rows):
    n = sum(r.weight for r in rows)
    if not 0 < n <= MAX_TICKETS or len(seed) != 32 or len(beacon) != 32:
        raise ValueError("invalid draw input")
    prefix = b"WT-GP1-DRAW\0"+seed+beacon+hex_bytes(snapshot_hash,32)+hex_bytes(pool_hash,32)
    limit = (1<<256)-((1<<256)%n)
    for counter in range(2**64):
        raw = sha256(prefix+struct.pack(">QQQQ",sequence,slot,round_no,counter)).digest()
        x = int.from_bytes(raw,"big")
        if x >= limit:
            continue
        offset = x%n
        left = offset
        for row in rows:
            if left < row.weight:
                return {"participant_no":row.number,"ticket":row.start+left,"counter":counter,
                        "offset":offset,"digest":raw.hex()}
            left -= row.weight
    raise ValueError("counter overflow")
