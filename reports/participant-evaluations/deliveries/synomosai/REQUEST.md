# What was requested

Restated 2026-12-24 from Xinghua Zhao's emails and attached report of that date. If his words differ
from this, his words govern.

## What he evaluated

The VATE recovery receipt at `conformance/vate-recovery/nti_receipt.json`, pinned at commit
`1ebd19874431f5e5ceb9f5b3a0306659645aa6e1`, 22,164 bytes,
`sha256:e0e385b84e5cace66ec63c55377e18b989e79cddc850ab168cc017072a2b5aef`. He wrote an independent
verifier from the receipt's declared encodings and verified the signature through two unrelated
implementations.

## What reproduced, in his report

- `action_payload_sha256` recomputes to `ed93f617…`.
- The leaf hash for index 2 recomputes to `6de6bd8b…`.
- The chain root recomputes to `b8eaad91…`.
- The inclusion proof folds to that root.
- The 4,627-byte ML-DSA-87 signature verifies.

## Two findings he reported

1. **Inclusion-proof ambiguity.** For the three-leaf tree at index 2, the receipt carries two
   siblings: `position: "promoted"` whose hash equals the leaf itself, and `position: "left"`.
   Reading `promoted` as non-participating folds to the declared root; treating it as an ordinary
   sibling folds to `a266304a…`; reversing the sibling order still produced exit 0 in his verifier
   and the same root. One root, more than one byte form, and no normative sentence says which
   reading a verifier must implement.
2. **ML-DSA-87 needs OpenSSL 3.5+ in the VATE verifier**, despite Python `cryptography` 51.0.1
   verifying the same signature. On a host without openssl, the verifier produced no verdict.

## Three things he asked for

1. Which layer of our harness would pass a correct and an incorrect artefact identically?
2. Which test target should he investigate first?
3. Whether we will take up his offer of reciprocal testing of his `uibc-core` package, and whether
   we want the full exchange in both directions.

## What this package does with each

| Ask | Where answered | Answered? |
| :--- | :--- | :--- |
| Which layer accepts both | `EXPECTED_RESULTS.md` §2, `VATE-RECOVERY.md` §D1 | **Yes, qualified** — the VATE proof layer accepts the published proof, the same proof with `promoted` removed, and the same proof with `promoted` repeated. It rejects the reversed order, unlike his verifier |
| First test target | `EXPECTED_RESULTS.md` §3, `VATE-RECOVERY.md` §D1 | **Yes** — `fold_proof` for the VATE fixture; `verify_inclusion` / `verifyInclusion` for the WIMSE shape |
| OpenSSL 3.5 claim | `VATE-RECOVERY.md` §D2, `RUN.md` step 3 | **Yes, for the VATE wrapper** — no openssl means `FileNotFoundError`; `nti-conformance` has a separate ML-DSA path |
| Reciprocal test of `uibc-core` | `RECIPROCAL-uibc-core.md` | **Gate finding reproduced** — the gate passes while its own manifest command cannot resolve. No `uibc-core` verifier was run |
| Full exchange in both directions | `COVER-NOTE.md` | **Accepted in principle; not run** |
