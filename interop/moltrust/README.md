# MolTrust × NTI: a proposed interoperability test, NTI side

This directory is NTI's half of a narrow interoperability test proposed with Lars Kroehl of
MolTrust. It contains everything needed for the MolTrust side to run NTI's material, and a
precise mapping between the two structures. It contains **no MolTrust result**: nothing here
has been run by MolTrust, and the comparison report stays empty until they run it and send
output back.

The proposal, in one sentence: take one shared handover story — a grant, a withdrawal, a
lookup, and a decision — express it in NTI's evidence, and compare the question each side can
answer about it.

## What the test is, and what it is not

**It is** a comparison of two published structures at the level of the questions they answer.
MolTrust's fixture class
[`revocation-report-without-lookup-v1`](https://github.com/MoltyCel/aae-conformance-vectors/tree/main/fixtures/revocation-report-without-lookup-v1)
asks, seven times, whether a relying party may proceed when its step-8 revocation lookup is
recorded, missing, unrecorded or failed. NTI's verifier-ordering package asks whether a
verifier had already applied a withdrawal when it committed an answer. Both are about a grant
and a withdrawal. They are not the same proposition, and §1 of [`MAPPING.md`](MAPPING.md) says
why in detail.

**It is not** an adapter, a bridge, or a conformance claim for either side. No AAE envelope is
parsed by NTI, no NTI record is claimed to be an AAE, and nothing in either repository changes
as a result of this package.

## What was executed, and by whom

| Check | Who ran it | Result |
|---|---|---|
| NTI scenario cases and the three upstream ordering cases, both implementations | NTI | `7/7 cases as expected`, see below |
| MolTrust fixture manifest re-hashed at the pinned commit | NTI | 9/9 files match the hashes the upstream manifest records |
| MolTrust reference checker on MolTrust's own fixtures | NTI | `7/7 revocation-report fixtures give the expected result`, exit 0 |
| MolTrust verifier on NTI material | **not run** | pending; the form is [`REPORT-TEMPLATE.md`](REPORT-TEMPLATE.md) |
| NTI verifier on MolTrust's AAE fixtures | **not run** | NTI does not parse AAE; see `MAPPING.md` §8 |

The third row is NTI running MolTrust's code on MolTrust's data, to confirm that the expected
results transcribed in [`crosswalk.json`](crosswalk.json) reproduce at the pinned commit. It
is a provenance check on the input to this comparison. **It is not an independent verification
of anything NTI produced and must not be reported as one.**

## The shared scenario

One logical verifier, one history, four questions. The history is the point: a verifier that
both applies withdrawals and answers authorization questions has one log, and every question
below is answered from the same four positions.

| Position | Kind | Record | Time |
|---|---|---|---|
| 1 | `revocation.applied` | `scenario/applied-before.json` | applied 09:45 |
| 2 | `authorization.decision` | `scenario/receipt.json` | instant 09:59:30 |
| 3 | `revocation.applied` | `scenario/applied-after.json` | applied 10:30 |
| 4 | `revocation.applied` | `scenario/applied-unbound.json` | applied 10:45, names a different statement |

The grant is a signed `nti.receipt.pq/7` for `reports:read` by `agent:reports-reader@org:example`,
authorized by `org:example:authority` from 09:00 to 17:00. The withdrawal is a signed
`nti.authority-state/1` recording `revoked_at` 09:30. The instant the decision answers for is
`observed_status.recorded_at` 09:59:30, selected by the policy's `evaluate_authority_at:
authority-at-execution`. The receipt and the authority statement are the base fixtures of
`interop/revocation-application/`, copied unchanged; only the verifier's own records are new.

### The four questions

| Case | Evidence shown to the receiver | Answer | Exit |
|---|---|---|---|
| `scenario-a-revocation-applied-before-the-decision` | application at position 1, decision at 2 | `FAIL`, `revocation_status: contradicted` | 1 |
| `scenario-b-revocation-applied-after-the-decision` | decision at 2, application at 3 | `PASS`, `revocation_status: established` | 0 |
| `scenario-c-no-verifier-record` | decision at 2, no application record | `INCONCLUSIVE`, `not_established` | 2 |
| `scenario-d-record-not-bound-to-the-statement-in-hand` | application at 4 naming a statement we do not hold | `INCONCLUSIVE`, `not_established` | 2 |

Case D is the closest NTI analogue of MolTrust's "report without a lookup": the record is
authentic and committed, but `revocation.status_record_digest` names a statement that is not
the one the receiver holds, so nothing ties it to the withdrawal in question. The receiver's
answer is the basis text, quoted verbatim by the CLI:

```
revocation.status_record_digest is 'sha256:ac971625…', but the status statement in hand
hashes to 'sha256:f29099a2…'
```

Case C here exercises the **position** path (a decision commit is supplied and no application
record is), while the upstream `no-verifier-evidence` case exercises the **clock** fallback
path. Both answer `not_established`; the basis text differs, and that is the intended
difference between the two cases rather than a discrepancy.

In this scenario the record's own clock and its committed position agree, deliberately, because
the story is coherent. That means these four cases do **not** by themselves show that the
position outranks the clock. The upstream case `equal-timestamp-committed-after` and
`test_time_and_position_disagreeing_is_reported_not_resolved` in
`packages/nti-conformance/tests/test_revocation_ordering.py` cover that, and the README of
`interop/verifier-ordering/` states the rule.

## Run it

From the repository root, after the setup in
[`docs/first-integration-kit.md`](../../docs/first-integration-kit.md) §A:

```bash
.venv/bin/python interop/moltrust/verify_cases.py                     # Python verifier
.venv/bin/python interop/moltrust/verify_cases.py --verifier both     # Python and TypeScript
```

Expected, and current:

```
[scenario]
  ok   scenario-a-revocation-applied-before-the-decision    FAIL          exit 1
  ok   scenario-b-revocation-applied-after-the-decision     PASS          exit 0
  ok   scenario-c-no-verifier-record                        INCONCLUSIVE  exit 2
  ok   scenario-d-record-not-bound-to-the-statement-in-hand INCONCLUSIVE  exit 2
[upstream]
  ok   revocation-before-decision                           FAIL          exit 1
  ok   decision-before-revocation                           PASS          exit 0
  ok   no-verifier-evidence                                 INCONCLUSIVE  exit 2
[crosswalk] every case in the fixture class is mapped
7/7 cases as expected
```

`--observe` prints what each implementation answers without comparing it, which is how a new
case is pinned. `--verifier both` fails if either implementation disagrees with the pinned
answer or if the two disagree with each other. The TypeScript verifier has to be built first
(`npm ci && npm run build` in `packages/nti-verify-ts`); the runner uses
`packages/nti-verify-ts/dist/cli.js`.

One question, by hand, is one command:

```bash
.venv/bin/python -m nti_conformance.cli \
  --receipt interop/moltrust/scenario/receipt.json \
  --public-key interop/moltrust/scenario/receipt.pub \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf \
  --keyring interop/moltrust/scenario/keyring.json \
  --policy-file interop/moltrust/scenario/policy.json \
  --admission interop/moltrust/scenario/admission.json \
  --authority-state interop/moltrust/scenario/authority-state.json \
  --revocation-application-key interop/moltrust/scenario/keys/VERIFIER.pub \
  --revocation-verifier-id org:example:receiver \
  --revocation-application interop/moltrust/scenario/applied-before.json \
  --revocation-commit interop/moltrust/scenario/commit-applied-before.json \
  --decision-commit interop/moltrust/scenario/commit-decision.json \
  --verifier-membership interop/moltrust/scenario/membership.json
```

Swap `applied-before`/`commit-applied-before` for `applied-after`/`commit-applied-after` to see
the other answer. Drop `--revocation-application` and `--revocation-commit` for case C.

## The three upstream cases

These are not copied into this package; the runner reads them from
`interop/verifier-ordering/cases.json` and runs them against that package's fixtures, so the
two cannot drift apart.

| Case | Where it lives | Answer |
|---|---|---|
| `revocation-before-decision` | `interop/verifier-ordering/cases.json`, fixtures in `interop/verifier-ordering/` | `FAIL`, exit 1 |
| `decision-before-revocation` | same | `PASS`, exit 0 |
| `no-verifier-evidence` | same | `INCONCLUSIVE`, exit 2 |

They are the three scenarios asked for by the receiver-side reviewers, and they are also the
A, B and C of `packages/nti-conformance/tests/test_revocation_ordering.py`:

```python
def test_case_a_revocation_before_the_decision_is_contradicted(world)
def test_case_b_a_later_revocation_does_not_retract_the_decision(world)
def test_case_c_without_a_commit_the_answer_is_not_evaluable(world)
```

## Files

| Path | What it is |
|---|---|
| `MAPPING.md` | the field-by-field and question-by-question mapping, and the mismatches |
| `crosswalk.json` | machine-readable crosswalk, one row per MolTrust case id, with the pinned upstream commit and digests |
| `cases.json` | the four NTI questions, their arguments and their pinned answers |
| `scenario/` | the generated fixtures: base receipt and authority statement, the verifier's records and commits, the replica keyring, the membership document and a checkpoint |
| `scenario/scenario.json` | the story in one machine-readable document: grant, withdrawal, the four positions, and the unbound statement |
| `generate.py` | rebuilds `scenario/` and `MANIFEST.sha256` |
| `verify_cases.py` | the runner (`--observe`, `--verifier`, `--json`, `--skip-crosswalk`) |
| `REPORT-TEMPLATE.md` | the form the comparison report takes when MolTrust runs the material |
| `PENDING.md` | the two adapted cases that do not exist yet |
| `MANIFEST.sha256` | SHA-256 of every file above |

## Regenerate

```bash
.venv/bin/python interop/moltrust/generate.py
```

Replica state and the verifier's private key are minted per run under a temporary directory and
are never written into the package; only public material and signed records are kept. Because
the keys are minted per run, regenerating changes every digest and every signature, so
`MANIFEST.sha256` is rewritten. `cases.json` and `crosswalk.json` are not generated: the
answers are pinned by hand from the rule, and the crosswalk is a reading of published material.

The consequence, stated rather than hidden: **a regeneration does not reproduce the committed
bytes, only the committed answers.** A reviewer who wants to confirm they are running exactly
what is published should check `MANIFEST.sha256` rather than regenerate. This is the same
trade-off `interop/verifier-ordering/` and `interop/revocation-application/` make.

## What this package does not establish

- It does not establish that MolTrust agrees with any of it. No MolTrust run exists yet.
- It does not establish that a verifier is honest, that its replicas are independent, or that
  a quorum of them could not have committed a lie.
- It does not establish that the decision was correct, permitted or executed.
- It does not establish that the authority's statement is true, only that it was signed.
- It does not establish that AAE and NTI can be bridged. `MAPPING.md` §8 lists what a
  wire-level adapter would have to settle, and proposes none of it.
- It is a synthetic demonstration. Nothing here is production evidence, and no organisation
  is an adopter because of it.

## Next step

If you are on the MolTrust side: run the material, then fill in
[`REPORT-TEMPLATE.md`](REPORT-TEMPLATE.md) and send it back, disagreements included. A
mismatch is a result, and the most useful one.

If you are evaluating NTI for your own system, start with
[`docs/technical-evaluation-guide.md`](../../docs/technical-evaluation-guide.md) and
[`docs/integration-and-evaluation.md`](../../docs/integration-and-evaluation.md).
