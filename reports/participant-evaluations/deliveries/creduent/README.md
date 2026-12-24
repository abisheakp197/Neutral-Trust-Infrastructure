# Creduent — the canonicalisation boundary, measured

Prepared 2026-12-15 for Kashish Kanojia. Nothing here has been sent.

Creduent signs `creduent.json` with Ed25519 over **RFC 8785 (JCS)** bytes and binds the document to
a domain by a DNS TXT record at `_creduent.{domain}`. NTI signs with ML-DSA-87 over sorted-keys
JSON. The interesting question is not the algorithm — that is a profile choice — but whether the
two canonicalisers produce the same bytes. For integers and strings they do. For a document
containing a non-integer number they do not, and the signature then covers different bytes on each
side.

## Read in this order

1. `REQUEST.md` — what was asked, including the parts this package does not answer.
2. `RUN.md` — two commands.
3. `EXPECTED_RESULTS.md` — the comparison table, both matrices, and what changed in 0.6.0.
4. `MAPPING.md` — Creduent→NTI fields, the DNS-binding boundary, and the RFC 9421 boundary.
5. `LIMITATIONS.md` — the remaining gap, stated as a gap.

## The state of the finding, honestly

The finding was real: NTI's canonicaliser was sorted-keys, not RFC 8785, and NTI's own neutral
matrix rejected a document signed over JCS bytes. As of 0.6.0, `nti_conformance.jcs` implements
RFC 8785 and is checked against the `jcs` package; a new format `demo-rfc8785-ed25519` declares it;
the old `demo-jcs-ed25519` — which was never JCS — was renamed `demo-sorted-json-ed25519`. Your two
vectors now pass.

What is **not** fixed, and cannot be by us: the RFC 8785 profile has one verifier. Agreement between
two independent implementations is what would catch a shared misreading of the ECMAScript number
rule, and we have one implementation plus an oracle. That is reported as a gap by the matrix itself:

```
gap: demo-rfc8785-ed25519: one verifier and no second opinion
```
