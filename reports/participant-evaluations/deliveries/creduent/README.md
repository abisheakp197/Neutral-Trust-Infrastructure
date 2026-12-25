# Creduent — the canonicalisation boundary, measured

Prepared 2026-12-24 for Kashish Kanojia. Nothing here has been sent.

Creduent signs `creduent.json` with Ed25519 over **RFC 8785 (JCS)** bytes and binds the document to
a domain by a DNS TXT record at `_creduent.{domain}`. NTI's receipt profile signs with ML-DSA-87
over sorted-keys JSON (`canonical_bytes`); 0.6.0 adds a separate RFC 8785 module for profiles that
declare JCS, and does not change the receipt profile. The interesting question is not the
algorithm — that is a profile choice — but whether the two canonicalisers produce the same bytes.
For integers and strings they do. For a document containing a non-integer number they do not, and
the signature then covers different bytes on each side.

## Read in this order

1. `COVER-NOTE.md` — a draft note to Kashish, if this package leaves the machine.
2. `REQUEST.md` — his email asks, including the parts this package does not answer.
3. `FIRST-BUNDLE.md` — what is ready now, what to send back, and how it will be run.
4. `RUN.md` — four commands.
5. `EXPECTED_RESULTS.md` — the comparison table, both matrices, and what changed in 0.6.0.
6. `MAPPING.md` — Creduent→NTI fields, the DNS-binding boundary, and the RFC 9421 boundary.
7. `LIMITATIONS.md` — the remaining gap, stated as a gap.

## The state of the finding, honestly

The finding was real: NTI's canonicaliser was sorted-keys, not RFC 8785, and NTI's own neutral
matrix rejected a document signed over JCS bytes. As of 0.6.0, `nti_conformance.jcs` implements
RFC 8785, is checked against the `jcs` package, and is cross-checked against Trail of Bits'
`rfc8785` on all 15 shared cases; a new format `demo-rfc8785-ed25519` declares it;
the old `demo-jcs-ed25519` — which was never JCS — was renamed `demo-sorted-json-ed25519`. Your two
vectors now pass.

What is **not** fixed, and cannot be by us: the RFC 8785 profile has one verifier. Agreement between
two independent implementations is what would catch a shared misreading of the ECMAScript number
rule, and we have one implementation plus two oracles. That is reported as a gap by the matrix
itself:

```
gap: demo-rfc8785-ed25519: one verifier and no second opinion
```
