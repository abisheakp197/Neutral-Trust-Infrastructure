# Request

Xinghua Zhao independently evaluated the NTI VATE recovery receipt and reported:

- inclusion-proof ambiguity: byte-different proofs can produce the same root;
- an OpenSSL 3.5+ dependency in the VATE wrapper for ML-DSA-87 verification,
  even though Python `cryptography` can verify the signature;
- a request for the NTI harness layer that accepts correct and incorrect
  artefacts identically, and for a first investigation target;
- an offer to reciprocally test his `uibc-core` package.

This package is the NTI side of that exchange. It answers the proof-order part
with one pinned receipt and seven proof variants. It does not run `uibc-core`
and does not claim any result from it.

The prior SynomosAI delivery directory contains the broader written evaluation
and the reciprocal-gate record. This directory is the compact test package that
can be handed over independently.

## What this package contains

- One pinned NTI recovery receipt: `fixtures/nti_receipt.json`.
- The verifier used: `fixtures/verify_receipt.py`.
- Seven proof variants, including three byte-distinct proofs that fold to the
  same root and the reversed order.
- Expected and actual verdicts for each variant.
- SHA-256 checksums for every file.
- A comparison table that states where NTI's verifier and Xinghua's skip-anywhere
  verifier disagree.

## What this package does not contain

- The `uibc-core` bundle.
- A run of Xinghua's verifier.
- A claim that the disagreement is resolved.
- A change to the VATE schema, the proof format, or the verifier.

## The first target

For this exact fixture, the function is `fold_proof(leaf, siblings)` in
`fixtures/verify_receipt.py`. The reversed variant fails there because the
verifier requires a `promoted` sibling to equal the accumulator at the point it
is read. A verifier that skips a promoted entry wherever it appears does not
enforce that requirement and accepts the reversal.
