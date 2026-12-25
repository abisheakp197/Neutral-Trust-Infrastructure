# VAID ↔ NTI — what carries, what does not, and what is missing

Prepared 2026-12-24 for Allan Smeyatsky. Nothing here has been sent.

VAID signs Ed25519 over a canonical document inside a delegation chain. NTI signs ML-DSA-87 over a
receipt. Allan asked for bidirectional interoperability tests covering identity and delegation
exchange, valid and modified evidence, signature verification, delegation boundaries, replay,
authorization boundaries, the algorithm mismatch, and a documented hybrid approach on VAID's side.

This package gives the parts that were measured, names the parts that were not, and refuses to
describe the second as the first.

## Read in this order

1. `COVER-NOTE.md` — a draft note to Allan, if this package leaves the machine.
2. `REQUEST.md` — his email asks, each marked answered / partly / not answered.
3. `FIRST-BUNDLE.md` — what is ready now, what to send back, and how it will be run.
4. `MAPPING.md` — VAID→NTI and NTI→VAID field mappings, and the identity / authorization / receipt
   boundary drawn explicitly.
5. `RUN.md` — six steps, all runnable here: Python and TypeScript signature checks, then the v7 delegation matrix.
6. `EXPECTED_RESULTS.md` — exact output and exit codes, and what each one means.
7. `LIMITATIONS.md` — replay, delegation chain tests, and NTI's side of the hybrid: not built;
   VAID's documented hybrid was not run.

## The one-paragraph answer

A VAID badge can travel inside an NTI receipt today, by digest, in an authority object whose
subject names the VAID identity. What cannot travel is a VAID signature *as* the receipt
signature under the post-quantum rule set — `nti.receipt.pq/4` admits ML-DSA-87/65/44 and refuses
Ed25519 with `FAIL`, not `INCONCLUSIVE`, because a classical signature over a document that names a
post-quantum rule set is a different claim. Under `nti.receipt.ed25519/1` the same bytes verify.
Both statements are measured below. VAID's documented Ed25519 + ML-DSA hybrid was not supplied
or run, so nothing here evaluates it.
