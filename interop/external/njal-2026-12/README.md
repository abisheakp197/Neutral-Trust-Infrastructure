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

## Receiver public key

`receiver-nti-open-agent-audit.pub` is the public half of the Ed25519 key used for the NTI receiver
in this exchange. Public values only: no private key, no seed, and no copy of either is in this
repository.

```text
receiver_id : receiver:nti-open-agent-audit
key_id      : receipt-nti-20261219
public_key  : 7RzVE8MzIcuRowrTDoZfizag_sujSRu_6lGrmjHP7Js
thumbprint  : KMLnR7uaO4S2w98y5AB0idYtUkas0pmTT4xoKvnUefE
```

The file holds the key alone: 43 characters, base64url without padding, the raw 32-byte public key,
newline terminated (44 bytes). File SHA-256
`822ce3c4c41ea968e8ff3dace89789a5d36da1d21895d599d52888eb79699a74`; the 43-character string alone
hashes to `9947b5a57ee110389b08fb05cd642b3a242feae9b6b11648af4fb0419744fb3c`. The thumbprint is the
RFC 7638 JWK thumbprint of `{"crv":"Ed25519","kty":"OKP","x":"<public_key>"}`: required members in
lexicographic order, no whitespace, SHA-256, base64url unpadded.

The key was derived from the local seed by three independent implementations — OpenSSL 3.5.10
(PKCS#8 DER per RFC 8410), libsodium through PyNaCl 1.6.2, and a pure RFC 8032 scalar multiplication
using only `hashlib` — and all three matched the value above. The library that generated the key,
`wag_justtp`, was not installed on the verifying machine and was not re-run.
`verification-record-20261221T122210Z.json` holds the result, including three repeats in fresh
processes.

Observer fallback mode is in effect, which is weaker than a live receiver: NTI hosts no receiver, and
receipts the counterparty signs are verified against this identity rather than served by us. The
confirmation to the counterparty is pending a new window; the first one, 2026-12-21 09:00-11:00 UTC,
was missed and no late confirmation was sent.

This is a key pin. It is not an endorsement by JustTP or anyone else, not a certification, and not a
statement of conformance.
