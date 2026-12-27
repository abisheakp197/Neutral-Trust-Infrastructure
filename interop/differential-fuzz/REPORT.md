# Differential fuzzing, 200 cases against two verifiers

Two implementations that agree on the vectors we wrote agree on the cases we
thought of. This report is about the cases nobody wrote by hand: 200 receipts
built by a seeded generator, each signed with ML-DSA-87, each run through the
Python verifier and the TypeScript verifier, and each answer compared.

## The run

| | |
|---|---|
| Command | `python tools/fuzz/differential_authorization.py --cases 200 --seed 20261215` |
| Seed | `20261215` |
| Cases | 200 |
| Verifiers | `nti_conformance.cli` (Python) and `dist/cli.js` (TypeScript, Node 22) |
| Compared | final verdict, exit code, `authorized_execution`, and the state of all thirteen dimensions |
| Disagreements | **0** |
| Verdicts | 43 PASS, 108 FAIL, 39 INCONCLUSIVE, 10 usage errors (both refused the command line, which is agreement) |

Every case is on disk under `interop/differential-fuzz/run-20261215/` with its
`summary.json`, so the run can be replayed byte for byte. The seed reproduces the
whole sequence.

Re-run after the verdict split (2026-12-26): 120 cases, seed `20261226`, 0
disagreements (29 PASS, 63 FAIL, 21 INCONCLUSIVE, 7 cases where both verifiers
refused the command line). The comparison now also requires the two `reasons`
arrays to match, so a difference in *why* an INCONCLUSIVE came out is recorded
as a disagreement, not only a difference in the final word:

```console
$ python tools/fuzz/differential_authorization.py --cases 120 --seed 20261226
```

The 200-case run above predates the comparison and the run directory for it is
kept unchanged.

## How the cases are made

Three quarters of them start from one receipt that passes: a grant of
`reports:read` up to 5000, one link narrowing it to 1000, a signed statement
issued after the instant recording no revocation, a policy evaluated at
execution. That baseline passes both verifiers. Then exactly one thing is broken,
the affected documents are re-addressed and re-signed, and the receipt is rebuilt
so its Merkle root covers the result.

The re-signing matters. Editing a signed statement without re-signing it stops it
verifying, so every case would test the tamper path and none of them would test
the rule the edit was aimed at. A case named `revoked-before-instant` has to put
a *valid* statement recording a revocation before the instant in front of the
verifiers, or it is measuring something else.

The remaining quarter are fully random: random scope spellings, random bound
types (integer, float, string, boolean), chains of zero to three links, zero to
two statements, random keyrings with missing and mislabelled keys, random
policies. Those mostly produce refusals, which is also worth comparing.

## What each mutation produced

Both verifiers answered these identically. The expected answer is in the middle
column, so a future run that changes one of them is visible.

| Mutation | Expected | Answers |
|---|---|---|
| `none` (control) | PASS | 12 PASS |
| `add-capability-spelling` (same set, other member name) | PASS | 6 PASS |
| `statement-names-grant-unsigned` (binds by grant name) | PASS | 7 PASS |
| `policy-at-signing` | PASS | 4 PASS |
| `revoked-after-instant` | PASS | 7 PASS |
| `max-depth-arg 0` on a one-link chain | PASS (the argument is not the policy) | 4 PASS |
| `widen-link-capability` (link names a capability the grant does not) | FAIL | 3 FAIL |
| `widen-link-amount` (link raises the bound) | FAIL | 3 FAIL |
| `action-outside-scope` | FAIL | 2 FAIL |
| `grant-authorizer-key-unknown` | FAIL | 3 FAIL |
| `keyring-identity-wrong` (key labelled another principal) | FAIL | 3 FAIL |
| `revoked-before-instant` | FAIL | 4 FAIL |
| `statement-later-revocation` (latest signed word revokes) | FAIL | 4 FAIL |
| `statement-conflict` (two statements, same issue time, different answers) | FAIL | 3 FAIL |
| `policy-unknown-refuse` (scope carries a constraint with no rule) | FAIL | 10 FAIL |
| `policy-depth-zero` (policy allows no links, receipt carries one) | FAIL | 2 FAIL |
| `parameter-not-a-number` | FAIL | 5 FAIL |
| `script-unicode` (capability in Devanagari-adjacent script, matched) | FAIL | 5 FAIL |
| `chain-two-links` / `chain-zero-links` (under a policy requiring a chain) | FAIL | 3 / 6 FAIL |
| `actor-different` | FAIL | 3 FAIL |
| `actor-null` | INCONCLUSIVE | 5 INCONCLUSIVE |
| `grant-subject-absent` (no anchor) | INCONCLUSIVE | 3 INCONCLUSIVE |
| `keyring-key-dropped` (no key to check the chain against) | INCONCLUSIVE | 7 INCONCLUSIVE |
| `statement-stale` (`next_update` before the instant) | INCONCLUSIVE | 4 INCONCLUSIVE |
| `statement-issued-before-instant` | INCONCLUSIVE | 4 INCONCLUSIVE |
| `statement-dropped` (grant names a statement nobody sent) | INCONCLUSIVE | 2 INCONCLUSIVE |
| `policy-no-document` | INCONCLUSIVE | 5 INCONCLUSIVE |
| `policy-at-acceptance` (no acceptance record) | INCONCLUSIVE | 8 INCONCLUSIVE |
| `keyring-requires-identity` (keyring binds no name) | INCONCLUSIVE | 1 INCONCLUSIVE |
| `script-unicode` where the grant and the action differ | FAIL | (in the 5 above) |
| `evaluate-at-explicit`, including `nonsense` | FAIL / PASS / usage | 2 / 3 / 1 |
| fully random | any | 47 FAIL, 9 usage |

## What it found

The first sweep, same seed, 40 cases, disagreed five times. Each divergence was a
defect in one implementation, found because the other answered differently:

1. **A receiver's delegation-depth limit was ignored by the TypeScript verifier.**
   The parsed JSON number is a `JsonNumber` object, not a JavaScript `number`, so
   `typeof limit === "number"` was false and the policy's `max_delegation_depth`
   was silently treated as absent. A receiver that set a limit had no limit.
   Python reported the violation; TypeScript reported the policy satisfied.
2. **`unknown_scope_constraint: refuse` was decided from the action, not the
   scope.** Both implementations asked "did this action leave a constraint
   unevaluated", so a scope carrying a rule the verifier has no semantics for was
   refused only when the action happened to omit the parameter. The draft says a
   receiver may refuse a *grant* that carries a constraint it cannot evaluate.
   Both now read the constraint keys from the effective scope.
3. **A mistyped `--evaluate-at` was silently ignored by the TypeScript CLI.** It
   became "no instant", which turned a typo into `INCONCLUSIVE` — the answer for
   "the evidence does not say", when the truth was "the command line was wrong".
   Python refused it as a usage error; TypeScript now does the same in the same
   words.

The other two first-sweep reports were defects in this harness, not in the
verifiers: it compared a compact report against a pretty-printed one and read
nothing from the second, and it counted "both refused the command line" as a
disagreement. Both are fixed; the code is the record.

## What this does not show

* **Independence.** Both verifiers were written by the same person. A shared
  misreading of the draft is invisible to this method, and this is the largest
  hole in the evidence.
* **Coverage.** 200 generated receipts explore the space this generator can reach.
  It cannot reach a case whose shape nobody wrote a builder for: a chain that
  cycles, a statement signed by the wrong authority, a policy digest that names a
  different document. Those live in the hand-written vectors (32 cases) and in the
  adversarial pytest suite.
* **Hostile inputs.** The fuzzer mutates well-formed documents. It does not
  generate malformed JSON, duplicate keys, or non-canonical number spellings;
  those are covered by unit tests on the parsers.
* **What a pass means.** Agreement between two verifiers is not correctness. It
  is the absence of the specific failure "two careful readers of the same
  paragraph reached different answers", which is the failure a second
  implementation is for.

## Reproducing

    python -m venv .venv && .venv/bin/pip install -e packages/nti-conformance
    (cd packages/nti-verify-ts && npm ci && npm run build)
    .venv/bin/python tools/fuzz/differential_authorization.py --cases 200 --seed 20261215

Six cases from the same code run in the Python test suite through
`test_authorization_parity.py::test_random_receipts_agree_with_the_other_implementation`,
so a regression in the plumbing shows up without a manual command.
