# SynomosAI — inclusion-proof orientation, and a reciprocal test offer

Prepared 2026-12-15 for Xinghua Zhao. Nothing here has been sent.

Xinghua raised two questions and offered a reciprocal test of his `uibc-core` package. This
directory answers the first two from the code that exists, and describes exactly how to run the
third.

**Start with** `REQUEST.md` (what was asked), then `RUN.md` (three commands), then
`EXPECTED_RESULTS.md` (what each prints and what it means). `LIMITATIONS.md` lists what this
package does not answer.

## The short version

1. **No shipped NTI verifier accepts a correct and an incorrect proof identically.** The two that
   exist (Python, TypeScript) reject the four broken variants and accept the honest one. The
   ambiguity is in the *format*: `inclusion_path` carries no orientation, so a verifier that tries
   both orders at each level would accept six variants instead of one. That reading is written out
   as `lenient` in the matrix so the cost is visible, and it is not an implementation of ours.
2. **First investigation target: `verify_inclusion` in `nti_conformance/canonical.py`** (Python)
   and its mirror `verifyInclusion` in `packages/nti-verify-ts/src/merkle.ts`. Both derive the
   orientation from `leaf_index` and `tree_size`; that derivation is the thing to test, not the
   hashing.
3. **ML-DSA-87 verification here does not use OpenSSL.** `packages/nti-conformance/pyproject.toml`
   depends on `dilithium-py>=1.5.0` for ML-DSA and `cryptography>=42` only for Ed25519. The
   `cryptography` ML-DSA/OpenSSL 3.5 requirement applies to `cryptography`, not to this verifier.
   `RUN.md` includes the one-line check that prints the dependency list from the installed package.

## What is in the directory

| File | Purpose |
| :--- | :--- |
| `REQUEST.md` | the two questions and the reciprocal-test offer |
| `FIXTURES.md` | the anchor receipt and every derived variant, with hashes |
| `RUN.md` | prerequisites, commands, expected exit codes |
| `EXPECTED_RESULTS.md` | the matrix, the lenient column explained, the first target named |
| `LIMITATIONS.md` | what is not answered, and what would count as evidence it is fixed |
| `RECIPROCAL-uibc-core.md` | how to point the same matrix at his package |
| `MANIFEST.sha256` | hashes of the files this package reads from outside itself |
