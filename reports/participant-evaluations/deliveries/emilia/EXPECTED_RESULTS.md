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

## 4. Control D — supplier acceptance time changes, everything else stays fixed

This is the new NTI test added after Iman's feedback. It uses `bundles-control/`: one signing
receipt, one withdrawal record, and two supplier-signed acceptance records. `RUN.md` step 5 runs
all three rows. The signing receipt and withdrawal bytes are identical across D1 and D2; only
`--acceptance` changes.

The later record models the queue Iman described: the supplier received the order at 10:10 but
accepted it at 10:30. The withdrawal is at 10:15, so receipt and acceptance fall on opposite sides.
The policy uses the supplier record's `accepted_at`; `received_at` is checked only for ordering.

| Row | Acceptance record | Instant | Verdict | Exit |
| :--- | :--- | :--- | :--- | :--- |
| D1 | `acceptance-1000.json` | 2027-02-10T10:00:00Z | **PASS** | 0 |
| D2 | `acceptance-1030.json` | 2027-02-10T10:30:00Z | **FAIL** | 1 |
| D3 | `acceptance-1030.json`, withdrawal time absent | 2027-02-10T10:30:00Z | **INCONCLUSIVE** | 2 |

Abridged JSON for D1:

```json
{
 "policy_id": "policy:emilia:authority-at-supplier-acceptance/1",
 "instant": "2027-02-10T10:00:00Z",
 "layers": {
  "acceptance_signature": "PASS",
  "acceptance_order": "PASS",
  "acceptance_timing": "PASS",
  "conformance": "PASS",
  "authority_signature": "PASS",
  "authorization_id": "PASS",
  "authorised_effect": "PASS",
  "revocation_signature": "PASS",
  "policy": "PASS"
 },
 "final_verdict": "PASS",
 "exit_code": 0
}
```

D2 has the same layers except `instant` is 10:30 and `policy`/`final_verdict` are `FAIL`/1. Its
acceptance record has `received_at: 10:10` and `accepted_at: 10:30`; `acceptance_timing` remains
PASS because the recorded arrival precedes the recorded acceptance. The policy answer is still FAIL
because the withdrawal at 10:15 precedes the selected acceptance instant. D3 has
`policy`/`final_verdict` `INCONCLUSIVE`/2 because the withdrawal statement does not say when it took
effect. This is a **new NTI test**, not a replacement for Iman's Case A/B/C bytes.

### Where the acceptance time comes from

`acceptance-1000.json` and `acceptance-1030.json` are `nti.emilia.supplier-acceptance/1` records.
Each carries the order id, the order digest, the supplier id, `received_at`, `accepted_at`, and the
signing receipt id, signed by `bundles-control/keys/supplier.pub` with ML-DSA-87. `evaluate.py`
checks that signature, that the record names this order, and that `received_at <= accepted_at`
before it uses `accepted_at`.

That signature establishes only that the holder of the supplier key recorded that statement. It
does not establish that the order was physically delivered, that the supplier's clock is correct,
or that the key belongs to the organisation called `org:supplier-a`; the last is an out-of-band
receiver decision. A timestamp supplied by the supplier is evidence of the supplier's recorded
acceptance time, not proof of the event.

## 5. Exit codes

| Case | Verdict | Exit |
| :--- | :--- | :--- |
| A | PASS | 0 |
| B | FAIL | 1 |
| C | INCONCLUSIVE | 2 |
| no `--policy` | refusal | 64 |

## 6. What each verdict licenses

| Verdict | The receiver may say | The receiver may not say |
| :--- | :--- | :--- |
| PASS (A) | "under our rule, authority at signing is established on this evidence" | "the order was authorised when it arrived" |
| FAIL (B) | "under our rule, authority at acceptance is contradicted by the evidence" | "the employee was not authorised at signing" |
| INCONCLUSIVE (C) | "we cannot tell; we need the effective time" | "denied" |
| PASS (D1) | "under our rule, the supplier recorded acceptance before the withdrawal" | "the supplier trustworthily accepted at 10:00" |
| FAIL (D2) | "under our rule, the supplier-recorded acceptance is after the withdrawal" | "the employee was unauthorised when signing" |
