"""Public historical drand beacon and synthetic local-only GP1 fixtures."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from watch_tracker_gp1 import beacon, witness
from watch_tracker_gp1.gp1 import canonical_json, digest, parse_snapshot, pool_bytes, choose, MAX_TICKETS
from watch_tracker_gp1.verify import verify
from watch_tracker_gp1.rules import check_rules, RULES_HASH

# Public quicknet historical vector from the GP1 project regression test.
BEACON = {
    "round": 33483413,
    "randomness": "25f052b695b68b7bf2ffddf6d62db9a5339f13904a4d30a82412c0f2fb9d5422",
    "signature": "99cbe974900e5bcf83273f87af5e90e158d3b8a8088c4c724d6ab94df8aeb44e7780f79db404b5f18ac767b3eeb76d60",
}
ROOT = Path(__file__).parents[1]
RULES = ROOT / "rules/2027-new-year-1.0.json"


def snapshot_bytes(slug, rules_hash):
    return f"GP1-SNAPSHOT\ncampaign={slug}\nrules={rules_hash}\nrows=3\n1,1,10\n2,11,15\n4,16,18\n".encode("ascii")


def test_golden_vectors():
    raw = snapshot_bytes("test-gp1", "0"*64)
    rows = parse_snapshot(raw, "test-gp1", "0"*64)
    seed, random = bytes(range(32)), bytes(range(32,64))
    for seq,ticket in [(1,3),(2,18)]:
        q = digest(pool_bytes("test-gp1",digest(raw),seq,seq,rows))
        result = choose(seed,random,digest(raw),q,seq,seq,12345,rows)
        assert result["ticket"] == ticket
        rows = [r for r in rows if r.number != result["participant_no"]]
    with pytest.raises(ValueError):
        parse_snapshot(raw.replace(b"2,11,15",b"2,12,15"),"test-gp1","0"*64)
    with pytest.raises(ValueError):
        parse_snapshot(raw.replace(b"4,16,18",f"4,16,{MAX_TICKETS+1}".encode()),"test-gp1","0"*64)


def test_pinned_beacon():
    assert beacon.verify_beacon(BEACON, BEACON["round"]).hex() == BEACON["randomness"]
    with pytest.raises(ValueError):
        beacon.verify_beacon(BEACON, BEACON["round"] + 1)
    with pytest.raises(ValueError):
        beacon.verify_beacon(dict(BEACON, signature="00"*48, randomness=digest(bytes(48))), BEACON["round"])


@pytest.fixture
def synthetic_bundle(monkeypatch):
    # The test witness signs synthetic data locally. Its monkeypatched
    # adapter is test-only; the real CLI never accepts this fixture.
    key = Ed25519PrivateKey.generate()
    slug = "synthetic-gp1-verification"
    draw_time = beacon.round_time(BEACON["round"])
    start = draw_time - timedelta(hours=2)
    end = draw_time - timedelta(hours=1)
    seed = bytes(range(32))
    manifest = {
        "protocol": "GP1", "campaign": slug, "rules_hash": RULES_HASH,
        "config_hash": "0"*64, "commitment": digest(seed), "network": beacon.CHAIN,
        "public_key": beacon.KEY, "main_round": BEACON["round"],
        "starts_at": int(start.timestamp()), "ends_at": int(end.timestamp()),
        "winner_count": 2, "reserve_min": 5, "reserve_delay": 600,
        "allow_unawarded": True, "witness_provider": witness.PROVIDER,
        "witness_url": witness.TSA_URL, "witness_tsa_sha256": witness.TSA_CERT_SHA256,
        "witness_ca_sha256": witness.CA_CERT_SHA256,
    }
    raw = snapshot_bytes(slug, RULES_HASH)
    h = digest(raw)
    snap = {"campaign":slug,"manifest_hash":digest(canonical_json(manifest)),
            "snapshot_hash":h,"seed":seed.hex(),"snapshot":raw.decode()}
    def receipt(body, stage, timestamp):
        value={"campaign":slug,"stage":stage,"digest":digest(canonical_json(body)),
               "timestamp":int(timestamp.timestamp())}
        return dict(value, signature=key.sign(canonical_json(value)).hex())
    def replay_receipt(value, raw, expected_slug, expected_stage, *, earliest, latest, now):
        data={k:value[k] for k in ("campaign","stage","digest","timestamp")}
        key.public_key().verify(bytes.fromhex(value["signature"]),canonical_json(data))
        assert data["campaign"]==expected_slug and data["stage"]==expected_stage
        assert data["digest"]==digest(raw)
        stamped=datetime.fromtimestamp(data["timestamp"],timezone.utc)
        assert earliest-timedelta(seconds=1)<=stamped<latest and stamped<=now+timedelta(seconds=1)
        return stamped
    monkeypatch.setattr(witness,"verify_receipt",replay_receipt)
    rows=parse_snapshot(raw,slug,RULES_HASH)
    initial_rows=rows[:]
    steps=[];events=[];winners=[]
    random=bytes.fromhex(BEACON["randomness"])
    for seq in (1,2):
        pool=pool_bytes(slug,h,seq,seq,rows)
        result=choose(seed,random,h,digest(pool),seq,seq,BEACON["round"],rows)
        steps.append({"kind":"MAIN","sequence":seq,"slot":seq,"round":BEACON["round"],
                      "pool":pool.decode(),"pool_hash":digest(pool),"beacon":BEACON.copy(),
                      "result":result})
        n=result["participant_no"]
        winners.append({"slot":seq,"participant_no":n,"ticket":result["ticket"],
                        "tickets":next(x.weight for x in initial_rows if x.number==n),
                        "prize":"MOVIE_TICKETS"})
        rows=[r for r in rows if r.number!=n]
        for offset,status in enumerate(("SELECTED","SUBMITTED","VERIFIED","FULFILLED")):
            events.append({"sequence":seq,"at":(draw_time+timedelta(seconds=offset)).isoformat(),
                           "status":status})
    return {"protocol":"GP1","publications":{
        "manifest":{"body":manifest,"receipt":receipt(manifest,"manifest",start-timedelta(seconds=60))},
        "snapshot":{"body":snap,"receipt":receipt(snap,"snapshot",end+timedelta(seconds=60))}},
        "steps":steps,"events":events,"public_uniqueness_verified":False,
        "final":{"winner_count":2,"unawarded_slots":[],"reserve_history":[],"participants":3,
                 "tickets":18,"new_users_count":1,"new_users_remaining":1,"winners":winners}}


def test_full_synthetic_bundle_with_real_drand(synthetic_bundle):
    assert verify(synthetic_bundle)=={
        "mathematics_verified":True,"external_signatures_verified":True,
        "public_uniqueness_verified":False,"final":True}
    bad=deepcopy(synthetic_bundle)
    bad["steps"][0]["result"]["ticket"]+=1
    with pytest.raises(ValueError,match="GP1 proof mismatch"):
        verify(bad)
    bad=deepcopy(synthetic_bundle)
    bad["steps"][0]["pool_hash"]="f"*64
    with pytest.raises(ValueError,match="GP1 proof mismatch"):
        verify(bad)
    bad=deepcopy(synthetic_bundle)
    bad["final"]["participants"]+=1
    with pytest.raises(ValueError,match="GP1 proof mismatch"):
        verify(bad)


def test_rules_bytes_and_manifest_check():
    raw=RULES.read_bytes()
    assert digest(raw)==RULES_HASH
    assert check_rules(raw)["manifest_rules_hash_matches"] is None
    fixture={"publications":{"manifest":{"body":{"protocol":"GP1","rules_hash":RULES_HASH}}}}
    assert check_rules(raw,fixture)["manifest_rules_hash_matches"] is True
    with pytest.raises(ValueError):
        check_rules(raw+b"\n")
    fixture["publications"]["manifest"]["body"]["rules_hash"]="0"*64
    with pytest.raises(ValueError):
        check_rules(raw,fixture)


def test_cli_rejects_malformed_and_accepts_rules(tmp_path):
    bad=tmp_path/"proof.json"
    bad.write_text("{}")
    result=subprocess.run([sys.executable,"-m","watch_tracker_gp1.verify",str(bad)],
                          capture_output=True,text=True,cwd=ROOT)
    assert result.returncode==1 and "Verification failed" in result.stderr
    result=subprocess.run([sys.executable,"-m","watch_tracker_gp1.rules",str(RULES)],
                          capture_output=True,text=True,cwd=ROOT)
    assert result.returncode==0
    assert json.loads(result.stdout)["rules_artifact_verified"] is True
