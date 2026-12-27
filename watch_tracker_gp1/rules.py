"""Separate exact-byte verification of the approved public 2027 New Year rules.

Does not substitute for GP1 verification. This is intentionally a separate
command so the existing GP1 replay/output semantics are unchanged.
"""
import argparse
import json
from pathlib import Path

from watch_tracker_gp1.gp1 import digest

RULES_HASH = "dd53c968d571c46e68d25e8042ad6b763444a735272a6e406fa7ea8de6277a5b"
RULES_VERSION = "1.0"
RULES_CAMPAIGN = "2027-new-year"


def check_rules(raw: bytes, bundle: dict | None = None) -> dict:
    if digest(raw) != RULES_HASH:
        raise ValueError("published rules bytes do not match approved SHA-256")
    doc = json.loads(raw)
    if (doc.get("campaign") != RULES_CAMPAIGN or doc.get("version") != RULES_VERSION
            or doc.get("format") != "watch-tracker-rules-v1"):
        raise ValueError("unexpected rules identity")
    result = {"rules_artifact_verified": True,
              "rules_version": RULES_VERSION, "rules_hash": RULES_HASH,
              "manifest_rules_hash_matches": None}
    if bundle is not None:
        manifest = bundle["publications"]["manifest"]["body"]
        if manifest["protocol"] != "GP1" or manifest["rules_hash"] != RULES_HASH:
            raise ValueError("manifest's rules hash differs from the approved rules")
        # A rehearsal uses its own campaign slug while committing to the
        # exact same rules bytes; do not compare bundle slug with doc campaign.
        result["manifest_rules_hash_matches"] = True
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path, help="exact downloaded versioned rules JSON")
    parser.add_argument("--proof", type=Path, help="optional GP1 proof to compare with the hash")
    args = parser.parse_args()
    try:
        bundle = json.loads(args.proof.read_text(encoding="utf-8")) if args.proof else None
        print(json.dumps(check_rules(args.rules.read_bytes(), bundle)))
    except (ValueError, KeyError, TypeError, OSError, AttributeError) as exc:
        parser.exit(1, f"Rules verification failed: {exc}\n")
