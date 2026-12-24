# What was requested

Recorded from the participant-evaluations notes of 2026-12-24 and restated by the maintaining
project on 2026-12-15. If Xinghua's words differ from this, his words govern.

## Two findings he reported

1. **Inclusion-proof ambiguity.** Byte-different inclusion proofs can produce the same Merkle root,
   because the proof is a bare list of sibling digests with no orientation and the format does not
   say the orientation is to be derived from `leaf_index` and `tree_size`.
2. **ML-DSA-87 needs OpenSSL 3.5+**, despite Python's `cryptography` package supporting
   verification.

## Three things he asked for

1. Which NTI harness layer accepts correct and incorrect artefacts identically?
2. Which test target should he investigate first?
3. Whether we will take up his offer of reciprocal testing of his `uibc-core` package.

## What this package does with each

| Ask | Where answered | Answered? |
| :--- | :--- | :--- |
| Which layer accepts both | `EXPECTED_RESULTS.md` §2 | **Yes** — no shipped layer does; the modelled lenient reading does, and it is ours only as a measuring instrument |
| First test target | `EXPECTED_RESULTS.md` §3 | **Yes** — one function in each implementation, named |
| OpenSSL 3.5 claim | `RUN.md` step 3, `EXPECTED_RESULTS.md` §4 | **Yes** — measured against the installed dependency list |
| Reciprocal test of `uibc-core` | `RECIPROCAL-uibc-core.md` | **Handoff prepared, not run.** His package is not in this repository and was not installed |
