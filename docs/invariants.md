# Invariants

Properties that must hold after any change, each with the test that fails when it
does not. If you are changing a layer, a vocabulary, a published vector or a
report field, this is the checklist. Every entry names a test that exists in this
repository; nothing here is aspirational.

Run everything:

```bash
.venv/bin/python -m pytest packages/nti-conformance/tests packages/nti-three-domain/tests tests/three-domain-interop -q
.venv/bin/python tools/evaluator/run.py --full
```

## 1. Evidence and verdicts

| Invariant | Test |
| :--- | :--- |
| A definite contradiction is a failure, and the strict flag is not what makes it one | `test_authorization_vectors.py::test_a_contradiction_is_a_failure_even_without_the_strict_flag` |
| Requiring a status response never softens a contradiction into a hold | `test_review_semantics.py::test_requiring_a_status_response_does_not_soften_a_contradiction` |
| A layer that was reached and never answered reports `NOT EVALUATED`, never `PASS` | `test_layer_applicability.py::test_a_reached_layer_that_did_not_answer_reports_not_evaluated` |
| A layer a receipt does not engage reports `NOT APPLICABLE`, and a posed question is never reported as `NOT APPLICABLE` | `test_layer_applicability.py::test_a_receipt_that_asks_nothing_reports_not_applicable`, `::test_a_posed_question_is_never_reported_as_not_applicable` |
| `NOT APPLICABLE` does not raise the overall verdict, and every layer answer is one of the five words | `test_layer_applicability.py::test_not_applicable_does_not_raise_the_overall_verdict`, `::test_every_layer_answer_is_one_of_the_five_words` |
| `NOT EVALUATED` ranks above `PASS` and below `INCONCLUSIVE` when layers combine | `packages/nti-conformance/src/nti_conformance/cli.py` (`LAYER_SEVERITY`), asserted by the pinned cases in `test_verdict_layers.py` |
| An `INCONCLUSIVE` carries a reason code that names its repair (`NOT_EVALUABLE` supply it, `STALE` ask again) | `interop/review-2026-12/verify_cases.py` (rows `allow-stale-status`, `allow-response-stale`, `allow-response-unbound`), `test_verdict_layers.py::test_a_stale_status_read_does_not_pass` |
| The effective revocation time decides, not the reason label | review rows `revoked-allow-executed`, `revoked-allow-no-label`, `revoked-at-equals-issued`, `revoked-after-issue`; `test_authorization_adversarial.py::test_withdrawal_at_the_instant_is_a_contradiction` |
| A `Deny` with zero arrivals in a sealed window passes; an arrival after a `Deny` fails | `interop/uibc-eight/` (`deny-sealed-zero-arrivals`, `deny-with-arrival`) |
| Freshness is compared against the instant the policy selected, never the wall clock | `test_receiver_governance.py::test_the_gate_uses_a_policy_defined_instant`; the verifier's own window is explicit (`test_verdict_layers.py::test_the_freshness_window_can_be_widened_explicitly`) |
| Exit codes stay 0/1/2 for verdicts, 64 for usage, 65 for malformed input | `test_authorization_vectors.py::test_a_malformed_evaluate_at_is_a_usage_error_not_a_verdict`, `::test_authority_at_instant_without_an_instant_is_a_usage_error`, `test_cli.py::test_an_unknown_schema_is_inconclusive` |

## 2. Provenance

| Invariant | Test |
| :--- | :--- |
| A `PASS` over the issuer's own status block reports `authority_evidence: issuer_account` | `test_receiver_governance.py::test_a_clean_receipt_reports_the_issuers_own_account` |
| A verified, bound status response reports `status_source` | `test_a_verified_status_response_reports_the_source` |
| A tampered response never reports `status_source` | `test_a_tampered_status_response_is_not_reported_as_the_source` |
| A required but absent response reports `absent` and leaves the layer `INCONCLUSIVE` | `test_a_required_but_absent_response_reports_absent` |
| A layer not applicable or not reached reports `None`, not a default | `test_a_layer_that_was_not_reached_names_no_provenance`, `test_a_layer_that_was_not_asked_names_no_provenance` |
| A receiver that requires the source signature holds an `issuer_account` acceptance but never refuses a `FAIL` | `test_a_receiver_that_requires_the_source_signature_holds_the_issuers_account`, `test_a_failing_receipt_is_still_refused_by_a_requiring_receiver` |
| The receiver-policy member is closed: unknown members and non-boolean values are refused | `test_the_status_evidence_policy_member_is_closed` |

## 3. Two implementations

| Invariant | Test |
| :--- | :--- |
| Python and TypeScript report the same integrity verdict, authority verdict, reason codes and every authorization dimension over the published vectors | `test_authorization_parity.py` |
| They agree over generated receipts, not only the ones we thought of | `test_authorization_parity.py::test_random_receipts_agree_with_the_other_implementation`, `interop/differential-fuzz` |
| A disagreement would be reported, so the comparison is not vacuous | `test_authorization_parity.py::test_a_receipt_the_two_disagree_about_would_be_reported` |
| The layer vocabulary and ranking match in both | `packages/nti-verify-ts/src/verify.ts` (`NOT_APPLICABLE`, `LAYER_SEVERITY`), `test_layer_applicability.py` |

## 4. Published artifacts

| Invariant | Test |
| :--- | :--- |
| Every file under an `interop/**` manifest still hashes to its pinned value | `tools/evaluator/run.py` (`manifest:*` checks) |
| Every sealed vector returns its pinned verdict, reason and exit code | `interop/uibc-eight/verify_cases.py` |
| Every review vector returns its pinned verdict and reason | `interop/review-2026-12/verify_cases.py` |
| The parity snapshots in `interop/uibc-eight/parity/` match what both implementations produce | `interop/uibc-eight/generate.py`, evaluator |
| A published vector is never regenerated to match new behaviour without the manifest moving with it | `git status` + evaluator; a stale manifest fails loudly |

When behaviour changes on purpose: regenerate the affected matrix, regenerate its
manifest (`generate.py --manifest-only`), and say in the CHANGELOG which published
case changed and why. The `NOT APPLICABLE` correction moved exactly one case
(`self-declared-pass`).

## 5. Receiver decisions

| Invariant | Test |
| :--- | :--- |
| A `HOLD` names an owner, a condition and a deadline; an unbounded or unowned hold is refused, not parked | `test_receiver_governance.py::test_a_bounded_hold_names_owner_condition_and_deadline`, `::test_a_hold_missing_owner_condition_or_deadline_is_not_evaluable` |
| Nothing ages into `ACCEPT_EVIDENCE_ONLY`: a passed deadline becomes `REFUSE` | `test_receiver_governance.py::test_an_expired_hold_never_becomes_acceptance`, `::test_the_same_hold_reproduces_and_a_later_clock_expires_it` |
| A decision record is complete only when the instant its policy selected is recorded; otherwise `NOT_EVALUABLE` | `test_receiver_governance.py::test_a_missing_acceptance_instant_is_not_replaced_by_wall_clock` |
| A later decision points back at the digest of the one it replaces and never edits it | `test_receiver_governance.py::test_a_later_decision_can_supersede_an_earlier_one_without_editing_it` |
| A tampered decision record fails attestation verification | evaluator (`receiver:attestation`) |
| A key the receiver refuses, or an issuer outside its scope, refuses even a clean `PASS` | `test_receiver_governance.py::test_an_unauthorized_issuer_refuses_clean_evidence` |

## 6. Claims

| Invariant | Where checked |
| :--- | :--- |
| No document claims a deployment, certification, endorsement or production use | review of `README.md`, `ADOPTERS.md`, `docs/implementation-status-revision-1.md` |
| An independent evaluation is listed as an evaluation, never as adoption | `ADOPTERS.md` |
| A demonstration is described as synthetic and local | `docs/three-domain-architecture.md`, each `examples/*/README.md` |
| Limitations are stated next to the capability, not only in a footer | `README.md` §13, `docs/implementation-status-revision-1.md` §3 |
