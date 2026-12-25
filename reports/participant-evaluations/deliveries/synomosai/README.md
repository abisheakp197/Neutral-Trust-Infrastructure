# SynomosAI — inclusion-proof orientation, and a reciprocal test offer

Prepared 2026-12-24 for Xinghua Zhao. Nothing here has been sent.

Xinghua evaluated the VATE recovery receipt itself, not the summary of it, and offered a reciprocal
test of his `uibc-core` package. This directory now covers that receipt as well as the WIMSE
inclusion-path matrix. Nothing here is fixed just because it is written down.

**Start with** `COVER-NOTE.md` (the draft reply), `VATE-RECOVERY.md` (his exact fixture and what
reproduces), then `RUN.md` and `EXPECTED_RESULTS.md`. `LIMITATIONS.md` lists what remains open.

## The short version

1. **His VATE finding reproduces, with one correction.** The receipt at
   `conformance/vate-recovery/nti_receipt.json` (22,164 bytes, `e0e385b8…`) folds to its declared
   root. The shipped `verify_receipt.py` accepts the published proof, the standard RFC 6962 proof
   with the `promoted` entry removed, and a proof with the `promoted` entry repeated. One root, more
   than one accepted byte form. The proof layer therefore cannot serve as an evidence fingerprint.
   The correction: this verifier **rejects** the reversed proof (`promoted` after `left`) because it
   checks that a promoted sibling equals the accumulator; Xinghua's skip-anywhere verifier accepts
   the reverse. The disagreement is still real, but it is between two verifiers, not inside ours.
2. **First investigation target for his exact fixture: `fold_proof` in
   `conformance/vate-recovery/verify_receipt.py`.** For the WIMSE `inclusion_path` shape, the target
   is `verify_inclusion` in `packages/nti-conformance/src/nti_conformance/canonical.py` and
   `verifyInclusion` in `packages/nti-verify-ts/src/merkle.ts`.
3. **The OpenSSL finding is correct for the VATE wrapper, not for `nti-conformance`.** The VATE
   `verify_receipt.py` shells out to `openssl pkeyutl`; with no openssl it raises
   `FileNotFoundError` before a verdict. `packages/nti-conformance` uses `dilithium-py` for ML-DSA
   and only needs `cryptography` for Ed25519. `verify_vate_signature_cryptography.py` checks the
   same 4,627-byte signature through `cryptography`, but the VATE wrapper still has no fallback.
4. **The reciprocal `uibc-core` gate has a matching weakness.** The shipped-command gate passes on
   the 0.5.12 sdist while its own manifest lists `python -m check_lab_bundle.py <dir> <zip>`, an
   invocation that cannot resolve. The gate checks that a path and a token exist, not that the
   command is runnable.

## What is in the directory

| File | Purpose |
| :--- | :--- |
| `REQUEST.md` | his three questions and the reciprocal-test offer |
| `VATE-RECOVERY.md` | the exact fixture, proof variants, OpenSSL result, and first target |
| `FIXTURES.md` | both anchor receipts, the variants, hashes and scripts |
| `RUN.md` | prerequisites, commands, expected exit codes |
| `EXPECTED_RESULTS.md` | the WIMSE matrix, the VATE matrix, the lenient column, the first target |
| `LIMITATIONS.md` | what is not answered, and what would count as evidence it is fixed |
| `RECIPROCAL-uibc-core.md` | the `uibc-core` gate attempt and how to reproduce it |
| `COVER-NOTE.md` | draft reply to Xinghua |
| `MANIFEST.sha256` | hashes of the files this package reads from outside itself |
