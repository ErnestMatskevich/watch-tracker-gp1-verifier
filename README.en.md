# Watch Tracker GP1 Verifier · 1.0.0

[Документация на русском](README.md)

Standalone offline evidence verifier for the Watch Tracker **GP1** giveaway protocol. No Telegram account, private application repository, Watch Tracker API access or database is required. The source distribution contains only verification code, pinned public cryptographic parameters, tests and public rules edition 1.0. Verifier version 1.0.0 is not a new GP1 or rules version.

## Verify the evidence

1. Obtain the evidence JSON using **Get JSON in bot chat** in the Mini App (or download it from the public evidence page in a normal browser). Save it as, for example, `watch-tracker-proof-2.json`.
2. Download and unpack the versioned 1.0.0 verifier source release. Open a terminal in that folder. Install Python 3.12+ and OpenSSL 3.x, available on PATH (`openssl version`).
3. Install dependencies once (normally internet access is required for installation, or use pre-downloaded wheels).

Linux/macOS:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
openssl version
python -m watch_tracker_gp1.verify /path/to/watch-tracker-proof-2.json
```

Windows (PowerShell):

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
openssl version
.\.venv\Scripts\python.exe -m watch_tracker_gp1.verify C:\path\to\watch-tracker-proof-2.json
```

After installation, verification works **offline**. A valid completed bundle returns exit code 0 and output like:

```json
{"mathematics_verified": true, "external_signatures_verified": true, "public_uniqueness_verified": false, "final": true}
```

- `mathematics_verified`: replayed ticket allocation, pool hash, unbiased weighted choice and event/result consistency checks.
- `external_signatures_verified`: verified pinned drand quicknet and RFC 3161 FreeTSA signatures, SHA-256, time bounds and nonce.
- `public_uniqueness_verified: false`: global commitment uniqueness is **not established**. This is an expected trust-model limitation, not itself a draw failure.
- `final: false`: no final result in the bundle. Until the snapshot and required evidence exist, the verifier may reject incomplete data. Never present partial evidence as confirmation of a completed giveaway.

A mismatch returns a nonzero exit code (normally 1). The utility never sends evidence, issues signatures, or fetches newer rounds.

## Compare the approved rules edition 1.0

The public file `rules/2027-new-year-1.0.json` is the canonical bilingual edition; its exact SHA-256 is:

`dd53c968d571c46e68d25e8042ad6b763444a735272a6e406fa7ea8de6277a5b`

Save the official versioned JSON linked from the published commitment (not the rendered HTML) and independently compare the exact bytes with the pinned edition and the hash in the manifest:

```sh
python -m watch_tracker_gp1.rules /path/to/1.0.json --proof /path/to/watch-tracker-proof-2.json
```

Alternatively use the included rules file to check the manifest against this reference. This step **does not replace** `verify`: it does not establish the manifest's authenticity, signatures or result. Do not reserialize the JSON; the hash covers original bytes.

## Verification limits

- The organizer supplies the evidence. FreeTSA establishes that particular bytes existed by a time, and drand supplies verifiable randomness. Neither establishes that the organizer produced no other commitments.
- The verifier does not contact Telegram and does not independently establish post existence, posting timestamp, permanence or completeness. Compare original public manifest, snapshot, reserve and result posts against the proof's `public_observations`, including links, exact content and times. Required commitments must precede their rounds; the manifest must precede entry opening, and reserve commitments must precede their own round by at least 10 minutes.
- The verifier checks replayability in the disclosed pool, mathematical/time consistency and external signatures, not the truth of participant identity/eligibility, operator authorization, grounds for exclusion, actual prize delivery or campaign legality. Reported final statistics/prizes and event states are organizer attestations, not independent proof of real delivery.
- Keep your own pre-draw copies of posted hashes and the corresponding rules edition. An accessible application, metadata or successful UI operation is not independent proof.
- This release uses pinned GP1 parameters and FreeTSA CA/leaf for this campaign era. Changes to trusted parameters require a separately versioned release; never substitute arbitrary keys or roots from the input JSON.

## Developer tests

```sh
python -m pip install '.[test]'
python -m pytest -q
```

Synthetic evidence with a public historical drand vector and local ephemeral RFC 3161 test TSA exercises mathematics and signatures without participant data, production, Telegram or network access. See [SOURCE.md](SOURCE.md).

## License

MIT applies only to the standalone verifier, its software files, tests and verifier documentation. The `rules/2027-new-year-1.0.json` artifact is published for integrity verification and is not relicensed under MIT. This license does not apply to the private Watch Tracker application code. See [LICENSE](LICENSE).
