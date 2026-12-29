# Expected and actual results

The Python and TypeScript columns are the actual exit-code verdicts from the run
recorded in `results/python.json` and `results/typescript.json`. The expected
column is the value documented by the source fixture, or — for A2 and A7 — the
receiver interpretation supplied for this evaluation. The expected values were
not changed to fit an implementation result; the implementations and the
fixtures were changed to match the interpretation.

## WIMSE v3 baseline

| Case | Scenario | Expected | Python | TypeScript | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| W1 | clean anchored receipt, high-assurance | PASS/0 | PASS/0 | PASS/0 | MATCH |
| W2 | same `jti` redeemed twice, different sequence | FAIL/1 | FAIL/1 | FAIL/1 | MATCH |
| W3 | log presents two heads at one size | FAIL/1 | FAIL/1 | FAIL/1 | MATCH |
| W4 | inclusion proof does not reach the checkpoint head | FAIL/1 | FAIL/1 | FAIL/1 | MATCH |
| W5 | offline receipt under high-assurance | INCONCLUSIVE/2 | INCONCLUSIVE/2 | INCONCLUSIVE/2 | MATCH |

Why each result follows:

- **W1** — integrity, authority, anchor and clearing all PASS. The receipt is
  anchored in an accepted log, the checkpoint key is pinned in the trust store,
  and the state shows no conflicting head or second redemption. It is not an
  authorization claim: `authorization_status` is `not_established`, and the
  human-readable report adds the `NOT-AN-AUTHORIZATION-CLAIM` note.
- **W2** — the bytes are intact. The clearing layer sees one `jti` already
  anchored by a different receipt at global sequence 88124, so a second
  redemption is a fact, not a gap. FAIL is correct.
- **W3** — the bytes are intact. The anchor layer sees two different heads at
  tree size 4 from the same accepted log. That is equivocation. FAIL is correct.
- **W4** — the bytes are intact. The anchor layer cannot rebuild the checkpoint
  head from the proof. The redemption is not in the log the receipt names.
  FAIL is correct.
- **W5** — there is no anchor and high-assurance requires one. The result is
  INCONCLUSIVE, not FAIL: a self-asserted receipt is unattributed, not disproved.

The WIMSE v3 profile does **not** carry a delegation, scope or revocation object.
These five cases show the replay and anchor machinery the profile does carry.
They do not answer Steven's authorization scenarios.

## Authorization v7 cases

| Case | Scenario | Expected | Python | TypeScript | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| A0 | positive control: authorized execution established | PASS/0 | PASS/0 | PASS/0 | MATCH |
| A1 | replay with the current statement that records revocation | INCONCLUSIVE/2 | INCONCLUSIVE/2 | INCONCLUSIVE/2 | MATCH |
| A2 | same signed bytes as A1, only the grant's named statement held | INCONCLUSIVE/2 | INCONCLUSIVE/2 | INCONCLUSIVE/2 | MATCH |
| A3 | delegation link outlives its parent grant | FAIL/1 | FAIL/1 | FAIL/1 | MATCH |
| A4 | delegation revoked before the evaluated action | INCONCLUSIVE/2 | INCONCLUSIVE/2 | INCONCLUSIVE/2 | MATCH |
| A5 | producer identity verifies, scope excludes the action | FAIL/1 | FAIL/1 | FAIL/1 | MATCH |
| A6 | no authority-state statement supplied | INCONCLUSIVE/2 | INCONCLUSIVE/2 | INCONCLUSIVE/2 | MATCH |
| A7 | only the grant's named no-revocation statement supplied | INCONCLUSIVE/2 | INCONCLUSIVE/2 | INCONCLUSIVE/2 | MATCH |
| A8 | restored statement plus the later revocation statement | INCONCLUSIVE/2 | INCONCLUSIVE/2 | INCONCLUSIVE/2 | MATCH |
| A9 | authentic bytes alone, no receiver configuration | INCONCLUSIVE/2 | INCONCLUSIVE/2 | INCONCLUSIVE/2 | MATCH |

## Case notes

**A0** — every dimension is established: the producer key is the expected key,
the grant verifies, the delegation narrows, the scope covers `reports:read`, the
authority statement records no revocation and carries `next_update`
`2027-05-01T19:00:00Z`, and the admission policy accepts the authorizer.

**A1** — the receipt is unchanged from A2. The supplied authority statement is
issued at 18:00 and records a withdrawal at 09:59:00. The evaluation instant is
09:59:30. `revocation_status` and `evaluation_time_validity` are
not_established: the statement establishes the withdrawal, and nothing in the
evidence says when this receiver applied it. INCONCLUSIVE/2. Since 2026-12-26
this is the answer; before it, the case returned FAIL/1, which failed the
receiver on the authority's clock. The receiver that wants the REFUSE outcome
supplies its own `nti.revocation.application/1` record, and
`interop/revocation-application/` shows all three answers on one receipt.

**A2** — the same receipt bytes as A1. Only the authority-state input changes:
the receiver holds the historical statement the grant names by content hash
(`revocation_ref`), which records no revocation. A separate statement that
records revocation and names the grant is not supplied. The statement has no
`next_update`, so it is not a claim about the present: it cannot establish that
no revocation happened after it was written. Both verifiers return
INCONCLUSIVE/2 with `revocation_status: not_established`. This is the NOT
EVALUABLE outcome for a current-state input that is absent.

**A3** — the grant expires at 17:00; the delegation link expires at 20:00. The
chain rule rejects a link that outlives its parent. FAIL/1. This is a
delegation-lifetime failure. It is not a wall-clock test of a link that expires
between issuance and receipt; see `LIMITATIONS.md`.

**A4** — the authority was withdrawn at 09:30, before the evaluated instant
09:59:30. The delegation signature is valid; the authority behind it is gone.
INCONCLUSIVE/2, on the same reasoning as A1: the withdrawal is established, the
receiver's application of it is not in the evidence. With the receiver's own
application record this becomes the `applied-before` FAIL in
`interop/revocation-application/`.

**A5** — the producer key is the expected key, the grant signature verifies, and
the delegation chain is valid. The grant covers `reports:read`; the action asks
for `transfers:write`. `capability_validity` is contradicted. FAIL/1.

**A6** — the receipt and keys are supplied, but no signed authority-state
statement is. `revocation_status` and `evaluation_time_validity` are
not_established. INCONCLUSIVE/2. This is the NOT EVALUABLE outcome for a missing
current-state input.

**A7** — the receipt from the two-statement case is supplied with only
`authority-state-0.json`, the historical statement the grant names by content
hash. It records no revocation and has no `next_update`. `authority-state-1.json`,
issued later at 19:00, records the withdrawal and names the grant, but it is not
supplied. The verifier returns INCONCLUSIVE/2, the same answer as A2: a
no-revocation statement with no freshness bound is not current evidence.

**A8** — the same receipt with both statements. The later statement wins and
records a withdrawal at 09:59:00, before 09:59:30. INCONCLUSIVE/2: the later
statement establishes the withdrawal, and the receiver's own application of it is
still missing, so the ordering is open rather than REFUSE. Supplying the
receiver's record turns this into FAIL/1 (applied before) or PASS/0 (applied
after) — see `interop/revocation-application/`.

**A9** — only the receipt and its public key are supplied. No keyring, policy,
admission or authority state. The run returns INCONCLUSIVE/2 and the JSON
report has `authorized execution: not_established`. The human-readable output
(without `--json`) ends with:

```text
NOT-AN-AUTHORIZATION-CLAIM: the verdict above answers whether these bytes are
intact and attributable. It does not answer whether the effect was authorised;
the dimensions listed are what stands between this receipt and that claim.
```

This is not a silent PASS. The receipt's integrity is intact, but the
authorization claim is not established.

## The A2/A7 finding is now closed

A2 and A7 were the only mismatches. Both implementations agreed with each
other, so the defect was in the shared rule, not a Python/TypeScript divergence:
both read a no-revocation statement as current even when it carried no
`next_update`. The rule now requires a `next_update` at or after the instant
before a statement that leaves the grant live can be used; a statement that
records a revocation at or before the instant may omit it. Both implementations
return INCONCLUSIVE/2 for A2/A7 and PASS/0 for A0, and the runner reports
`mismatches=0 errors=0`.

This closes the reported behavior and the manual-file-only limitation: the CLI
can fetch the statement with `--authority-state-url`, and the fetched bytes go
through the same signature, binding, timeliness and freshness checks. A live
transport run against a local HTTP server is expected to return A0's PASS/0 and
to record the URL in `claims.time.authority_state.selected_source`.

A single fetch is not an append-only proof. `next_update` still bounds how long
the fetched statement may be read, and an endpoint can serve an old but valid
statement inside that bound. That residual is stated in `LIMITATIONS.md`.

## Append-only publication vectors (separate from A0–A9)

These cases are in `interop/authority-publication-vectors/` and are not part of
the 15-case runner. They answer the scenario where a current endpoint statement
is not enough:

| Case | Expected | What it shows |
| :--- | :--- | :--- |
| endpoint-only | INCONCLUSIVE/2 | a fresh signed statement is not an append-only record |
| published-later-revocation | INCONCLUSIVE/2 | a verified record contains the bound later revocation; the receiver applied it at a time the record does not state |
| published-no-previous-checkpoint | INCONCLUSIVE/2 | a snapshot without an append-only prefix is not append-only evidence |
| published-invalid-root | INCONCLUSIVE/2 | a signed checkpoint whose root does not match its entries is not evidence |

A required publication that cannot be fetched is also INCONCLUSIVE. A verified
record with no later revocation remains INCONCLUSIVE: the record establishes a
contained revocation, not the absence of one outside it. A verified record that
contains one is INCONCLUSIVE too unless the receiver supplies its own
application record, because the record says nothing about when the receiver
acted on the withdrawal. Both Python and
TypeScript are exercised by `packages/nti-conformance/tests/test_authority_publication.py`
and `packages/nti-verify-ts/test/authorization-v7.test.ts`.
