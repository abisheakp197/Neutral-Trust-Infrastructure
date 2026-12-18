# Pinned WIMSE projection fixtures

Copied unchanged from the WIMSE delegation interop profile, branch
`nti-receipts-canonicalization-hardening`, directory `conformance/nti-receipts/`:

| File | `merkle_root` | `arrivals` | `submission_sealed` | Verdict |
| --- | --- | --- | --- | --- |
| `WIMSE-EX-01-execution-observed.json` | `cebc7f7b…acaea4` | 1 | true | PASS |
| `WIMSE-A-zero-arrivals-window-open.json` | `4721fa32…7a4547` | 0 | false | INCONCLUSIVE |
| `WIMSE-B-zero-arrivals-sealed-submission.json` | `ba6f416a…575295` | 0 | true | FAIL |

`WIMSE-EX-01.pub` is the ML-DSA-87 public key (hex text) that signs all three.

They are copied rather than generated so that the expected verdicts are fixed by
the receipts and not by this package. Regenerating them here would let a change
in the tool move the expectation with it.

A and B share one receiver log, one attempt and `decision: "Allow"`. They differ
only in the observation, which is the point of the pair.
