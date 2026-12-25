# Expected results

Produced 2026-12-24 on this repository's working tree. Times below are the fixture's, which are
2027 dates — the scenario is synthetic and the timestamps are as recorded in `order.json`.

## 1. Case A — authority evaluated at signing (10:00)

```
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-signing.json
  ...
  policy                 PASS
  receipt-signing.json   conformance PASS (exit 0)
  receipt-acceptance.json conformance FAIL (exit 1)

FINAL: PASS
```

The acceptance receipt's own conformance failure is **reported, not folded in**: this rule governs
the signing instant, and the acceptance receipt is not the governed artefact. Folding it in would
let one rule borrow another's evidence.

## 2. Case B — authority evaluated at acceptance (10:30)

```
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-acceptance.json
FINAL: FAIL
```

Machine-readable, `--json` (excerpt: `bundle`, `order_digest`, `conformance`, `findings`,
`final_verdict` and `exit_code` are also present):

```json
{
 "policy_id": "policy:emilia:authority-at-acceptance/1",
 "evaluate_authority_at": "gates.acceptance.issued_at",
 "instant": "2027-02-10T10:30:00Z",
 "layers": {
  "conformance": "FAIL",
  "instant": "2027-02-10T10:30:00Z",
  "authority_signature": "PASS",
  "authorization_id": "PASS",
  "authorised_effect": "PASS",
  "revocation_signature": "PASS",
  "policy": "FAIL"
 }
}
```

Read the layers, not the verdict: the authority statement verifies, the order is covered by it, the
withdrawal is signed by the right key — and the policy still fails, because the withdrawal at 10:15
precedes the acceptance at 10:30. That is the case the exercise was built for.

The conformance layer is `FAIL` for a second, independent reason: the acceptance receipt says
`decision: Allow` and its own status says `revoked at 2027-02-10T10:15:00Z`, no later than its own
`issued_at` of 10:30. A receipt may not contradict itself and pass. This was found while building
this exercise and fixed in the verifier; it is recorded in `LIMITATIONS.md` rather than quietly
absorbed.

## 3. Case C — acceptance rule, withdrawal time missing

```json
{
 "policy_id": "policy:emilia:authority-at-acceptance/1",
 "instant": "2027-02-10T10:30:00Z",
 "layers": {
  "conformance": "INCONCLUSIVE",
  "instant": "2027-02-10T10:30:00Z",
  "authority_signature": "PASS",
  "authorization_id": "PASS",
  "authorised_effect": "PASS",
  "revocation_signature": "PASS",
  "policy": "INCONCLUSIVE"
 }
}
```

`INCONCLUSIVE` is not a soft `FAIL`. The evidence says authority was withdrawn and does not say
when; a receiver that answers `FAIL` is asserting something it was not told, and a receiver that
answers `PASS` is ignoring the withdrawal. Exit code 2.

## 4. Exit codes

| Case | Verdict | Exit |
| :--- | :--- | :--- |
| A | PASS | 0 |
| B | FAIL | 1 |
| C | INCONCLUSIVE | 2 |
| no `--policy` | refusal | 64 |

## 5. What each verdict licenses

| Verdict | The receiver may say | The receiver may not say |
| :--- | :--- | :--- |
| PASS (A) | "under our rule, authority at signing is established on this evidence" | "the order was authorised when it arrived" |
| FAIL (B) | "under our rule, authority at acceptance is contradicted by the evidence" | "the employee was not authorised at signing" |
| INCONCLUSIVE (C) | "we cannot tell; we need the effective time" | "denied" |
