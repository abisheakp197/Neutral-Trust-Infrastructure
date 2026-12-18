# NTI reciprocal vectors

Three revisions of the WIMSE projection, pinned receipts, and a runner. Every
case has an expected verdict and exit code; the runner compares against the
tables that ship with the vectors rather than restating them.

Verifier: `nti-conformance` **0.5.0** (`pip install nti-conformance==0.5.0`).

```console
pip install nti-conformance==0.5.0
./run_all.py "$(command -v nti-conformance)"
```

`run_all.py` writes `results.json` with the verdict per layer for every case and
exits 1 if any case disagrees with its table.

## What is here

| Path | What it is |
| --- | --- |
| `vectors/wimse-v1/` | Three pinned receipts from the WIMSE delegation interop profile: execution observed (PASS), zero arrivals with the window open (INCONCLUSIVE), zero arrivals over a sealed submission (FAIL). A and B share one log, one attempt and `decision: "Allow"`, and differ only in the observation. |
| `vectors/wimse-v2/` | Six cases for `nti.wimse.interop/2`, which adds `source_version` and `signing_key_id`. Four differ only in what the issuer put in the observation; two are tampered after signing. |
| `vectors/wimse-v3/` | Fourteen cases for `nti.wimse.interop/3`, which adds a sixth Merkle slot for a neutral anchor and two verdict layers: `anchor_verdict` and `clearing_verdict`. |
| `vectors/receipts/` | Eight receipts written for the six vectors in the WIMSE thread (see below). |
| `vectors/public-test-vectors.json` | Runtime halt and resume vectors: PASS / DENY / INCONCLUSIVE, with the reason set and `resume_basis` boundaries. |
| `vectors/canonicalization-vectors.json` | The shared strict-canonicalization set, with the cases where a lenient JSON writer and a strict one produce different bytes. |
| `vectors/build_receipts.py` | How the eight thread receipts were generated, so they can be regenerated rather than trusted. |

## The six thread vectors as NTI receipts

`vectors/receipts/` holds one receipt per scenario, signed with the key in
`vectors/keys/NJAL-EX-01.pub`. These are NTI-side artifacts written against the
scenarios, not output from the JustTP implementation. Two of them are
deliberately receipts that a correct gate would never mint:

| Receipt | What it represents | NTI verdict | Exit |
| --- | --- | --- | --- |
| `njal-f-valid` | valid chain, `payload_hash` equals the authorized effect digest | PASS | 0 |
| `njal-a-replay-second` | the receipt a replay would produce: byte-identical to f, because replay never reaches the receipt layer | PASS | 0 |
| `njal-b-stolen-bearer` | a receipt minted despite a wrong session key: the schema has no presenter-proof field, so the difference cannot be carried | PASS | 0 |
| `njal-c1-mutated-after-signing` | amount changed 10 -> 10000 after signing, signature left alone | FAIL | 1 |
| `njal-c2-signed-over-mutation` | the gate signed the mutated effect: valid signature over the wrong effect | PASS | 0 |
| `njal-c3-authorized-retry` | authorized retry, new `attempt_id`, same capability token | PASS | 0 |
| `njal-d-sealed-zero-arrivals` | sealed submission, zero arrivals | FAIL | 1 |
| `njal-e-no-observation` | no `receiver_observation` member | INCONCLUSIVE | 2 |

The three PASS rows that are not `f` are the boundary, not agreement: replay,
presenter proof-of-possession, and equality with the permit's effect digest are
enforced at the exchange or gate layer, before a receipt exists. A receipt
verifier that is handed a receipt produced by a broken gate has nothing to
disagree with. Revision 3 moves one of the three inside the verifier: a second
redemption of one `jti`, or the same `jti` anchored in two logs, is
`clearing_verdict: FAIL` given the observed state (`v3/duplicate-redemption`,
`v3/cross-silo-duplicate`).

## Verdict vocabulary

PASS, FAIL and INCONCLUSIVE are not three shades of "no". FAIL means the
evidence contradicts the claim, and the reason is stated. INCONCLUSIVE means the
evidence does not establish the claim; it is fail-closed, and a verifier that
returns INCONCLUSIVE must not let the action proceed. Exit codes are 0 PASS,
1 FAIL, 2 INCONCLUSIVE, 64 usage. Usage never shares a code with INCONCLUSIVE.

## Licensing

The specification text and vectors are under the Community Specification License
1.0; the verifier is Apache-2.0.
