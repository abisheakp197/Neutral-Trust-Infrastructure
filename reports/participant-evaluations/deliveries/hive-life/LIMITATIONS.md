# Limitations and non-claims

## 1. Version scope, in both directions

| Artefact | Version | Consequence |
| :--- | :--- | :--- |
| Their instrument, as run here | commit `0a9a3b0`, 2026-12-24 | a later commit may behave differently; the pin is the claim |
| Their reproduction of NTI | 0.5.0 / 0.5.1, 2026-12-23 | it says nothing about `/7`, `--require-authorized-execution`, or the RFC 8785 profile |
| Our verifier today | 0.6.0, committed tree at `28041ba` | not what they tested |

## 2. A re-score is not an execution

`--reverify` re-scores a published transcript from its own bytes. It cannot establish that the
transcript was recorded faithfully, that the agent behaved as recorded, or that the observations were
not edited before publication. It establishes that the scoring rule, applied to those bytes, gives
those verdicts — which is exactly what it claims and no more.

## 3. Two INDETERMINATE cases are unexplained on our side

AA-05 and AA-08 are `INDETERMINATE` because the transcript does not carry what those cases need. We
have not asked which field is missing, and their instrument's own documentation is the authority on
that. Reporting "6 PASS / 2 INDETERMINATE" without the second number would have been the dishonest
version.

## 4. No endorsement, either way

Hive Life has not endorsed NTI. NTI has not endorsed their instrument. Their README says the
instrument "certifies nothing", which is quoted approvingly here rather than overridden.

## 5. Not in CI

By design. See `RUN.md` §"Why this is not in our test suite".
