# Post-quantum evidence and a migration path

Audit records outlive keys. A retention rule of seven years for an AI system's
logs means the evidence must still verify in 2033, against keys that were chosen
in 2026 and an attacker who may then hold a quantum computer. This note states
what NTI does about that today, what it does not, and how a key gets replaced
without breaking the records already written.

## What is in place

Receipts are signed with ML-DSA-87 (FIPS 204) when `NTI_PQ_KEY` is set, and the
algorithm travels in the record as `alg`, alongside the public key in `pk` and the
signature in `sig`. A verifier needs nothing but the log and, in this repository,
`ube-foundation` or the TypeScript implementation's `@noble/post-quantum`.

Two consequences worth stating plainly:

- The signature is post-quantum, but the *hash chain* is SHA-256. That is fine:
  SHA-256 is not broken by Shor's algorithm, only weakened by Grover's, and the
  256-bit output still gives roughly 128-bit collision resistance. A chain with
  ML-DSA-87 signatures is not an obvious weak point.
- The public key is inside each record, so an old record stays verifiable without
  a key server. That is what makes ten-year evidence possible at all.

## What is not in place

- **No hybrid signature.** A record is signed by one algorithm, not by a classical
  and a post-quantum signature together. A deployment that needs to satisfy an
  auditor who does not yet accept ML-DSA can run the HMAC path beside the PQ path
  and keep both logs, but that is two logs, not one record with two signatures.
- **No timestamp authority.** A signature says "this body, by this key" and says
  nothing about when. Anchoring is the receipt Merkle tree's job, not the
  signature's.
- **The neutral suite verifies ML-DSA receipts only through the two NTI
  implementations.** Its own arithmetic covers Ed25519 alone, and it reports an
  algorithm it cannot check as `undecidable`, never as accepted.

## Rotating a key

The old key signs the new key; the new key signs back. One signature is not
enough, because whoever steals the old key can also write a one-sided letter of
introduction.

```bash
python -m nti_neutral --transition transition.json
# accept: both sides endorse the new key
```

```json
{
  "v": 1,
  "schema": "nti.key-transition/1",
  "old": {"alg": "ed25519", "public_key": "<hex>"},
  "new": {"alg": "ml-dsa-87", "public_key": "<hex>"},
  "effective_at": "2027-05-18T00:00:00Z",
  "old_signature": "<hex>",
  "new_signature": "<hex>"
}
```

The two sides may name different algorithms, which is the whole point: a
classical Ed25519 key can hand over to an ML-DSA-87 key in one object. Records
written before `effective_at` keep verifying against the old key, records written
after against the new one, and the statement is the only thing a verifier has to
be told about the change.

The statement is not a proof of time. A holder of both keys can backdate it, so it
must be anchored the same way receipts are: in the log, or in a tree whose root an
independent party saw. Storing it in a repository is a reasonable place to publish
it and a poor place to prove it.

## Recommended sequence for a deployment that intends to keep records

1. Sign with ML-DSA-87 from the first record. Migrating later costs more than
   starting correctly.
2. Publish the key's fingerprint in a place that does not depend on the key: a
   release note, a DNS record, a signed contract appendix.
3. Rotate on a schedule, not on an incident, and publish a cross-signed
   transition each time.
4. Keep the old public keys forever. They are 2592 bytes; the records they verify
   are the evidence.
5. Anchor checkpoints, not just signatures. A signature with no anchor answers
   "who" and never "when".
