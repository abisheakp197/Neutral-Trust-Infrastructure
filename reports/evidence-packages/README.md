# NTI evidence packages

Three separate packages:

| Directory | Audience | What it is |
| :--- | :--- | :--- |
| `wimse-receiver-evaluation/` | Larry, Steven, WIMSE chairs | WIMSE v3 receiver baseline plus the four authorization scenarios Steven supplied, with the receiver's trust inputs, expected/actual table and the A2/A7 freshness correction. |
| `synomosai-reciprocal/` | Xinghua Zhao | The NTI half of the reciprocal VATE proof-order exchange. One pinned receipt, seven proof variants, hashes and the known disagreement. |
| `ravindra-evaluation/` | An external evaluator asked to check authorization, delegation, replay and revocation ordering | 63 sealed cases in eight areas, run through both verifiers by one command, with the three-valued expectations pinned per case and an area-by-area expected-results table. |

They are kept separate on purpose. The WIMSE package invokes `nti-conformance`
and `nti-verify-ts` on WIMSE v3 and `nti.receipt.pq/7` evidence. The SynomosAI
package invokes the VATE recovery verifier on one VATE receipt. The Ravindra
package adds no fixtures at all: it selects cases that already exist under
`interop/` and compares both implementations against each case's own expectation.
None of the three is an adoption, certification, endorsement, standards approval,
or company integration claim.

Read `DELIVERY_REPORT.md` for the test record, exact pins, checksums and
readiness assessment. The A2/A7 mismatch is closed and the receiver can fetch
authority state with `--authority-state-url`; the residual single-fetch limit is
stated in `wimse-receiver-evaluation/LIMITATIONS.md`.

No email has been sent and nothing has been published or tagged. The A2/A7 fix
is on `main` in `b186f60f1e77e57d39c926bc16c52e151f4d9cff`; the live-lookup
change is `3d3d6e3`.
