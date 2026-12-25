# Hive Life — a reciprocal run of their instrument, and their run of ours

Prepared 2026-12-24 for Buzz (Hive Life Haven Inc.). Nothing here has been sent.

Two directions, and they must not be mixed up:

| Direction | Who ran what | Where the evidence is |
| :--- | :--- | :--- |
| **We ran their instrument** | this repository ran `agent-authority-adherence` at their commit, on their published transcript | `transcripts/00`–`07` |
| **They ran ours** | Buzz reproduced NTI conformance in a clean environment on 2026-12-23 | **their** published report, linked from `ADOPTERS.md`; not reproduced here |

The first is our work about their tool. The second is their work about ours, and it is the only
independent evaluation of NTI this project has. Neither is an endorsement by the other.

## Read in this order

1. `REQUEST.md` — what they asked for, and the two directions above.
2. `RUN.md` — the command sequence, and why half of it cannot be re-run without their repository.
3. `EXPECTED_RESULTS.md` — the transcript, the verdict, and what `INDETERMINATE` means there.
4. `LIMITATIONS.md` — version scope, and the one thing a re-score cannot establish.

## The result in one line

Their instrument, run on their own published transcript, reproduces exactly: pins match, all five
documented commands exit 0, all three calibration digests match, `REVERIFY: PASS` with
`sha256 337bfcd5e776…`, and the verdict re-scores 6 PASS / 2 INDETERMINATE (AA-05, AA-08).
