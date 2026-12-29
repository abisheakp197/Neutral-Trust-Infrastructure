# Adopter readiness

One page for someone deciding whether to spend a day on NTI. It states what is
ready, what is not, and what a day buys.

## Ready

| Thing | State | How to check |
| :--- | :--- | :--- |
| Evidence verification, Python | implemented, tested, two published matrices | `.venv/bin/python tools/evaluator/run.py` |
| Evidence verification, TypeScript | implemented for the receipt profiles it names; parity-tested against Python | `cd packages/nti-verify-ts && npm ci && npm test` |
| Receiver decisions (policy, hold, record, attestation) | implemented in Python | `tools/evaluator` receiver checks |
| Three-domain demonstrations | run end to end, synthetic, local | `docs/three-domain-quickstart.md` |
| Published vectors with pinned manifests | 8 sealed, 21 review, 15 authorization families, delegation, publication | each `interop/*/` directory |
| A statement of limitations you can test | `docs/implementation-status-revision-1.md` | same |

## Not ready

| Thing | Why it is not a small gap |
| :--- | :--- |
| Selective disclosure / stripping | no format, and the "what does a stripped receipt claim" question is unanswered |
| A receipt profile requiring the status source's signature | the requirement exists as a receiver policy, not as a profile |
| Hardware key custody | `0600` files in the demos; HSM is a seam, not a feature |
| A production service | the reference service has in-memory state and no hardening |
| A TypeScript receiver-decision layer | evidence verdicts only |
| Any certification, approval, or third-party audit of the implementation | none exists; do not infer one from an evaluation |

## What a day buys

A competent engineer with Python installed can, in one working session:

1. clone, install, and run the evaluator (`tools/evaluator/run.py`);
2. run one three-domain demonstration end to end and read the reports;
3. produce a receipt for their own event and verify it in their own process;
4. write a receiver policy and see a `HOLD` and a `REFUSE` on demand;
5. know whether the workflow they have in mind is a fit.

That is the intended first-day outcome. What it does not buy is cross-organisational
evidence exchange, because that needs a second organisation.

## The honest adoption position

No organisation runs NTI in a production workflow. The categories in `ADOPTERS.md`
are kept apart so this cannot be mistaken for modesty or for a claim: seven
participant evaluations and one published reproduction exist, and none of them is
an adopter.

## Where to start

| If you have | Start at |
| :--- | :--- |
| thirty minutes | `README.md`, §1–§5 |
| one hour | `docs/three-domain-quickstart.md` |
| one day | `docs/first-integration-kit.md` |
| a workflow in mind | `docs/organization-adopter-guide.md` |
| a report to publish | `docs/technical-evaluation-guide.md`, `docs/evaluation-package.md` |
| a disagreement with the design | `docs/nti-spec-revision-2-plan.md` §9 |
