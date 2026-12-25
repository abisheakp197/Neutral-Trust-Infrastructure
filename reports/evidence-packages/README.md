# NTI evidence packages

Two separate packages, prepared 2026-12-24:

| Directory | Audience | What it is |
| :--- | :--- | :--- |
| `wimse-receiver-evaluation/` | Larry, Steven, WIMSE chairs | WIMSE v3 receiver baseline plus the four authorization scenarios Steven supplied, with the receiver's trust inputs, expected/actual table and the A2/A7 freshness correction. |
| `synomosai-reciprocal/` | Xinghua Zhao | The NTI half of the reciprocal VATE proof-order exchange. One pinned receipt, seven proof variants, hashes and the known disagreement. |

They are kept separate on purpose. The WIMSE package invokes `nti-conformance`
and `nti-verify-ts` on WIMSE v3 and `nti.receipt.pq/7` evidence. The SynomosAI
package invokes the VATE recovery verifier on one VATE receipt. Neither package
is an adoption, certification, endorsement, standards approval, or company
integration claim.

Read `DELIVERY_REPORT.md` for the test record, exact pins, checksums and
readiness assessment. The A2/A7 mismatch is closed and the receiver can fetch
authority state with `--authority-state-url`; the residual single-fetch limit is
stated in `wimse-receiver-evaluation/LIMITATIONS.md`.

No email has been sent and nothing has been published or tagged. The A2/A7 fix
is on `main` in `b186f60f1e77e57d39c926bc16c52e151f4d9cff`; the live-lookup
change is the follow-up commit on `main`.
