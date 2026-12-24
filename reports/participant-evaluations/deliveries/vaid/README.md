# VAID ↔ NTI — what carries, what does not, and what is missing

Prepared 2026-12-15 for Allan Smeyatsky. Nothing here has been sent.

VAID signs Ed25519 over a canonical document inside a delegation chain. NTI signs ML-DSA-87 over a
receipt. Allan asked for bidirectional interoperability tests covering identity and delegation
exchange, valid and modified evidence, signature verification, delegation boundaries, replay,
authorization boundaries, the algorithm mismatch, and a documented hybrid approach.

This package gives the parts that were measured, names the parts that were not, and refuses to
describe the second as the first.

## Read in this order

1. `REQUEST.md` — the eight things asked for, each marked answered / partly / not answered.
2. `MAPPING.md` — VAID→NTI and NTI→VAID field mappings, and the identity / authorization / receipt
   boundary drawn explicitly.
3. `RUN.md` — four commands, all runnable here.
4. `EXPECTED_RESULTS.md` — exact output and exit codes, and what each one means.
5. `LIMITATIONS.md` — replay, delegation chain tests, and the hybrid scheme: not built, with the
   reason.

## The one-paragraph answer

A VAID badge can travel inside an NTI receipt today, by digest, in an authority object whose
subject names the VAID identity. What cannot travel is a VAID signature *as* the receipt
signature under the post-quantum rule set — `nti.receipt.pq/4` admits ML-DSA-87/65/44 and refuses
Ed25519 with `FAIL`, not `INCONCLUSIVE`, because a classical signature over a document that names a
post-quantum rule set is a different claim. Under `nti.receipt.ed25519/1` the same bytes verify.
Both statements are measured below.
