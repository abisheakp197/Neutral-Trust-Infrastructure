# Response to IDevSec / Creduent — draft, not sent

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-24. Not posted. No adoption or
endorsement is claimed, and no Creduent SDK was run for this note.*

Kanishka,

Your specification signs with Ed25519 over RFC 8785 bytes. NTI signs with ML-DSA-87 over
sorted-keys JSON. The two formats are compatible in shape and, it turns out, not always in bytes.
I have put the measurement in `reports/participant-evaluations/creduent/` in the NTI repository so
it can be checked without taking my word for it.

**The finding.** With a real RFC 8785 implementation on the other side, a `creduent.json`-shaped
document — `agent_id`, `public_key`, `capabilities`, timestamps — canonicalises identically on
both sides. Add one field, `"protocol_version": 2.0`, and it does not: RFC 8785 writes `2`,
NTI's canonicaliser writes `2.0`, and the Ed25519 signature then verifies under one form and not
the other.

NTI's own neutral verifier matrix catches it, which is how I would rather report this than by
argument:

```
creduent-integral    expect accept   python-stdlib accept   round-trip accept
creduent-one-float   expect accept   python-stdlib reject   round-trip reject
mismatch: demo-jcs-ed25519/creduent-one-float (signature does not verify over the canonical payload)
```

Both of NTI's independent Ed25519 verifiers reject a document signed the way your specification
requires. So on this point the fault is on my side, not yours: the adapter is named
`demo-jcs-ed25519` and does not implement the ECMAScript number rule, which it half-admits in a
comment ("floats are refused rather than guessed at"). Either it gets the number rule or it stops
being called JCS.

**The question I cannot answer from outside**, and the only one that matters before any fix: does
`creduent.json`'s schema admit non-integer numbers? If it does, this is a defect in NTI's
canonicaliser and I will fix it. If the schema admits only integers and strings, the two stacks
are compatible today and the constraint is load-bearing and should be written down in both
documents, because nobody reading either would guess it.

**Reciprocal test, two files, no integration needed.** `vectors/creduent-integral.json` and
`vectors/creduent-one-float.json` are signed the way your specification says, in the vector format
NTI's neutral matrix consumes. Run them through your verifier and tell me accept or reject per
file. If your verifier accepts the float document, we have the divergence from both sides. If it
rejects both, your schema forbids floats and this becomes a documentation item.

**What I would not propose.** A receipt that carries DNS state or registry attestation levels and
claims to have checked them. NTI's verifier is offline and its status handling is 300-second
freshness plus a status read it does not compare with the decision — I have measured that
embarrassment in `../emilia/` and it is described there. The useful pairing is narrower: your
identity documents answer who an agent is, receipts answer what it did and whether the record
survived. Binding a `creduent.json` digest into a receipt's authority object is defensible;
reproducing your verification inside a receipt is not.

If it helps, the two vectors can go into `interop/neutral-vectors/` as they stand, with the second
expected to fail until the number rule is settled. A vector that documents a real incompatibility
is worth more than one that hides it.

Abisheak P
