"""Offline GP1 + FreeTSA verifier: python -m watch_tracker_gp1.verify proof.json"""
import argparse
import json
from datetime import datetime, timezone, timedelta
from watch_tracker_gp1 import beacon, witness
from watch_tracker_gp1.gp1 import canonical_json, digest, parse_snapshot, pool_bytes, choose, hex_bytes


def verify(bundle):
    def require(condition):
        if not condition:
            raise ValueError("GP1 proof mismatch")
    now=datetime.now(timezone.utc)
    pubs=bundle["publications"]
    manifest=pubs["manifest"]["body"]
    slug=manifest["campaign"]
    def receipt(stage, earliest, latest):
        entry=pubs[stage]
        return witness.verify_receipt(entry["receipt"],canonical_json(entry["body"]),slug,stage,
                                      earliest=earliest,latest=latest,now=now)
    def ts(n):
        return datetime.fromtimestamp(n,timezone.utc)
    require(bundle["protocol"]==manifest["protocol"]=="GP1")
    require(manifest["network"]==beacon.CHAIN and manifest["public_key"]==beacon.KEY)
    require(manifest["witness_provider"]==witness.PROVIDER and manifest["witness_url"]==witness.TSA_URL and
            manifest["witness_tsa_sha256"]==witness.TSA_CERT_SHA256 and
            manifest["witness_ca_sha256"]==witness.CA_CERT_SHA256)
    require(manifest["winner_count"] in (1,2) and manifest["reserve_delay"]==600 and manifest["reserve_min"]>0)
    require(manifest["starts_at"]<manifest["ends_at"]<beacon.round_time(manifest["main_round"]).timestamp())
    receipt("manifest",ts(0),ts(manifest["starts_at"]))
    snap=pubs["snapshot"]["body"]
    receipt("snapshot",ts(manifest["ends_at"]),beacon.round_time(manifest["main_round"]))
    raw=snap["snapshot"].encode("ascii")
    h=digest(raw); seed=hex_bytes(snap["seed"],32)
    require(snap["campaign"]==slug and snap["manifest_hash"]==digest(canonical_json(manifest)) and
            snap["snapshot_hash"]==h and digest(seed)==manifest["commitment"])
    rows=parse_snapshot(raw,slug,manifest["rules_hash"])
    used=set(); last={}; steps=bundle["steps"]; events=bundle["events"]
    candidates={}
    for seq,step in enumerate(steps,1):
        slot=step["slot"]
        require(step["sequence"]==seq and 1<=slot<=manifest["winner_count"])
        if seq<=manifest["winner_count"]:
            require(step["kind"]=="MAIN" and slot==seq and step["round"]==manifest["main_round"])
            pool=[r for r in rows if r.number not in used]
        else:
            require(step["kind"]=="RESERVE" and slot in last and last[slot]["result"] is not None)
            plan=pubs[f"reserve-{seq}"]["body"]
            anchored=receipt(f"reserve-{seq}",beacon.round_time(last[slot]["round"]),
                    beacon.round_time(step["round"])-timedelta(seconds=manifest["reserve_delay"]))
            require(plan["sequence"]==seq and plan["slot"]==slot and plan["round"]==step["round"] and
                    plan["snapshot_hash"]==h and plan["campaign"]==slug and plan["replacement_for"]==last[slot]["sequence"])
            prior_events=[e for e in events if e["sequence"]==plan["replacement_for"] and datetime.fromisoformat(e["at"])<=anchored+timedelta(seconds=1)]
            require(bool(prior_events) and prior_events[-1]["status"]==plan["replacement_status"] and plan["replacement_status"] in {"DECLINED","EXPIRED","INELIGIBLE"})
            excluded=plan["excluded"]
            require(set(excluded)<=set(str(r.number) for r in rows))
            for r in rows:
                reason=excluded.get(str(r.number))
                if r.number in used:
                    require(reason=="PREVIOUS_CANDIDATE")
                elif r.weight<manifest["reserve_min"]:
                    require(reason=="BELOW_MINIMUM")
                else:
                    require(reason in (None,"ACCOUNT_UNAVAILABLE"))
            pool=[r for r in rows if str(r.number) not in excluded]
            require(plan["pool"]==step["pool"] and plan["pool_hash"]==step["pool_hash"])
        b=pool_bytes(slug,h,seq,slot,pool)
        require(b.decode("ascii")==step["pool"] and digest(b)==step["pool_hash"])
        random=beacon.verify_beacon(step["beacon"],step["round"])
        expected=choose(seed,random,h,digest(b),seq,slot,step["round"],pool) if pool else None
        require(expected==step["result"] and (expected is not None or manifest["allow_unawarded"]))
        if expected:
            require(expected["participant_no"] not in used)
            used.add(expected["participant_no"]); candidates[seq]=expected
        last[slot]=step
    states={}
    transitions={None:{"SELECTED","INELIGIBLE"},"SELECTED":{"SUBMITTED","EXPIRED","DECLINED","INELIGIBLE"},
                 "SUBMITTED":{"VERIFIED","DECLINED","INELIGIBLE"},"VERIFIED":{"FULFILLED","DECLINED","INELIGIBLE"}}
    event_times={}
    for e in events:
        seq=e["sequence"]; at=datetime.fromisoformat(e["at"])
        require(seq in candidates and e["status"] in transitions.get(states.get(seq),set()))
        require(at>=beacon.round_time(steps[seq-1]["round"]) and at>=event_times.get(seq,ts(0)))
        states[seq]=e["status"]; event_times[seq]=at
    require(set(states)==set(candidates))
    if bundle["final"] is not None:
        final=bundle["final"]
        expected=[]
        require(len(last)==manifest["winner_count"])
        # Legacy proofs retain their historical replay semantics. New summaries
        # explicitly mark completed prizes and include non-cryptographic attestations.
        new_summary="new_users_count" in final
        unawarded=[]
        for slot, step in sorted(last.items()):
            r=step["result"]
            if r:
                require(states[step["sequence"]] in ({"FULFILLED"} if new_summary else {"VERIFIED","FULFILLED"}))
                expected.append({"slot":slot,"participant_no":r["participant_no"],"ticket":r["ticket"],
                                 "tickets":next(x.weight for x in rows if x.number==r["participant_no"])})
            else:
                require(manifest["allow_unawarded"])
                unawarded.append(slot)
        if new_summary:
            require(final["winner_count"]==len(expected) and final["unawarded_slots"]==unawarded)
            require(final["reserve_history"]==[x for x in steps if x["kind"]=="RESERVE"])
            require(type(final["new_users_count"]) is int and 0<=final["new_users_count"]<=len(rows))
            require(final["new_users_remaining"]==final["new_users_count"])
            require(all(w.get("prize") in {"MOVIE_TICKETS","TELEGRAM_PREMIUM"} for w in final["winners"]))
            actual=[{k:v for k,v in w.items() if k!="prize"} for w in final["winners"]]
        else:
            actual=final["winners"]
        require(actual==expected and final["participants"]==len(rows) and final["tickets"]==(rows[-1].end if rows else 0))
    return {"mathematics_verified":True,"external_signatures_verified":True,
            "public_uniqueness_verified":False, "final":bundle["final"] is not None}


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("proof")
    args=parser.parse_args()
    try:
        with open(args.proof,encoding="utf-8") as f:
            print(json.dumps(verify(json.load(f))))
    except (ValueError,KeyError,TypeError,OverflowError,OSError) as exc:
        parser.exit(1,f"Verification failed: {exc}\n")
