# Revocation-ordering vectors

One receipt, eleven receiver-side situations, one question: **was the grant live at the instant the
receiver answered for?**

The authority's `revoked_at` is a claim about the grant. It is not a statement about what any
receiver had done when it answered, and comparing it with a decision's `issued_at` orders two other
parties' clocks. The missing fact is the receiver's own record of when it applied the withdrawal.
This package carries that fact as a signed `nti.revocation.application/1` document and pins what a
verifier may conclude from it.

Two answers follow from it, and they are different answers:

- the receiver applied the withdrawal **at or before** the instant — the decision was taken on a
  state the receiver already knew was withdrawn: `contradicted`, `FAIL`;
- the receiver applied it **after** the instant — the answer given for that instant stands: the
  dimension is `established`, `PASS`;
- **nothing orders them** — no record, an unreadable record, another verifier's record, a record
  about a different withdrawal, two records that disagree, or an uncertainty window that covers the
  instant: `not_established`, `INCONCLUSIVE`.

An unknown order is reported as unknown. It is never rounded up to a pass, and it is never turned
into a failure on someone else's clock.

## Run it

From the repository root, after the setup in
[docs/first-integration-kit.md](../../docs/first-integration-kit.md) §A:

```bash
.venv/bin/python interop/revocation-application/verify_cases.py                  # Python verifier
.venv/bin/python interop/revocation-application/verify_cases.py --verifier both  # Python and TypeScript
```

`--verifier both` runs both implementations against every case and fails the run if either one
disagrees with the pinned answer **or if the two disagree with each other**. The TypeScript verifier
has to be built first (`npm ci && npm run build` in `packages/nti-verify-ts`); the runner uses
`packages/nti-verify-ts/dist/cli.js`.

Expected, and current:

```
  ok   applied-after              PASS          exit 0
  ok   applied-at-instant         FAIL          exit 1
  ok   applied-before             FAIL          exit 1
  ok   applied-before-required    FAIL          exit 1
  ok   conflicting                INCONCLUSIVE  exit 2
  ok   no-record                  INCONCLUSIVE  exit 2
  ok   other-revocation           INCONCLUSIVE  exit 2
  ok   tampered                   INCONCLUSIVE  exit 2
  ok   uncertainty-spans          INCONCLUSIVE  exit 2
  ok   unsigned                   INCONCLUSIVE  exit 2
  ok   wrong-verifier             INCONCLUSIVE  exit 2
11/11 as expected
```

`--json` prints the same rows with the problems attached, for a CI job that wants to name the case
that regressed.

## The cases

`base/` holds the receipt, its key, the keyring, the receiver's policy, the admission requirements
and the authority's status statement. Every other file is one record that changes the ordering
question, or the same evidence under a different receiver requirement.

| Case | What it supplies | Verdict | Why |
| :--- | :--- | :--- | :--- |
| `applied-after` | record applied at 10:30, instant 09:59:30 | `PASS` | a later withdrawal does not retract the answer given for the instant |
| `applied-at-instant` | record applied at the instant itself | `FAIL` | the boundary belongs to the withdrawal, not to the decision |
| `applied-before` | record applied at 09:45 | `FAIL` | the decision was taken on a state the receiver knew was withdrawn |
| `applied-before-required` | the same record, `--require-authorized-execution` | `FAIL` | the contradiction stands and the exit code says so |
| `conflicting` | two authentic records, two times | `INCONCLUSIVE` | the verifier does not pick one |
| `no-record` | nothing | `INCONCLUSIVE` | open is neither a pass nor a failure |
| `other-revocation` | a record for a different withdrawal | `INCONCLUSIVE` | applying one withdrawal says nothing about another |
| `tampered` | a record edited after signing | `INCONCLUSIVE` | the signature does not verify, so it orders nothing |
| `unsigned` | a record with no signature | `INCONCLUSIVE` | an unsigned timestamp is not evidence |
| `wrong-verifier` | another receiver's record | `INCONCLUSIVE` | its clock is not this receiver's state |
| `uncertainty-spans` | applied 09:59:20 ± 30s | `INCONCLUSIVE` | the window covers the instant, so the order is not guessed |

## What this package establishes, and what it does not

It establishes that both implementations read one signed record the same way, including the cases
where the honest answer is "I cannot tell", and that the difference between `FAIL` and
`INCONCLUSIVE` survives a change of implementation.

It does not establish that any receiver in the world keeps such a record, that the record's clock is
right (an `hsm-counter` or a `timestamp-authority` source is a claim like any other), or that the
authority's `revoked_at` is true. It is a format and a rule, exercised on fixtures.

## Regenerate

```bash
.venv/bin/python interop/revocation-application/generate.py
.venv/bin/python interop/revocation-application/verify_cases.py --verifier both
```

`generate.py` mints fresh keys, rewrites every document, re-pins `cases.json` and rewrites
`MANIFEST.sha256` (one line per file, in the same shape as the other `interop/` packages, so
`tools/evaluator` verifies it like the rest). Because the keys are fresh, the pinned hashes change on
every run — the verdicts must not. If a verdict moves after a regeneration, the rule changed, not the
fixtures.
