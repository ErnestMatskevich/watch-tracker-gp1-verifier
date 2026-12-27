# Source provenance
Verifier version 1.0.0 extracts GP1 replay and signature validation from Watch Tracker source revision `dadad9118c42ca02d79df6ac6b21926c8efb3b68`. These are public-verification-only files; no service, database, Telegram integration or private account data is included.

Original Git blobs:

| Source file | Git blob SHA | Adaptation |
|---|---|---|
| verify.py | 2d8cc35c5833aead5a9b4885976000b4e56c7331 | Namespaced package import and CLI docstring only. |
| beacon.py | 96951de4378911ad4d0dcd1fb238da479ce3a7b0 | Namespaced import; remove HTTP fetch helper and import. |
| witness.py | 390a1331a6f166d83e82a74bf2867bcf30cff86b | Namespaced import, offline-only docstring; remove HTTP issuance helpers and network imports. |
| gp1.py | 3bf57c5f7f261d2b5a93811d63b1f82ff9b6c80e | Replace configuration dependency with the identical copied integer bound. |
| config.py | a3547b41eb4c66e5a2a23ce42589d30079113a7d | Only `MAX_TICKETS = 2**53 - 1` copied. |

The GP1 wire bytes, integer bound, deterministic rejection-sampling selection, pinned external public key/certificate fingerprints, timestamp slack and replay assertions are unchanged. The separate `rules.py` command checks the exact public rules artifact; it does not change GP1 verification or assert public uniqueness.

The distribution tests use ephemeral signing keys only in local test fixtures; production verifier pins are never configurable from input or command-line parameters. Historical public randomness is used for one known-good drand signature vector.
