# Promptness vectors

Twenty-five receiver-side situations, one question: **how long did the verifier hold a revocation it
had accepted before it applied it, against the bound the receiver set?**

Two different questions live in this repository and are not merged:

- **order** — was the revocation applied before the decision? Committed positions answer it
  (`interop/revocation-application/`).
- **promptness** — how many seconds passed between accepting it and applying it? Only two readings
  from one named clock domain answer it, and only when the log committed them in order.

A position says which event came first, never how many seconds lay between them. Two machines'
wall clocks are not one duration unless both readings name the same clock, and this package never
assumes they do.

## What is in the directory

| File | What it is |
| --- | --- |
| `cases.json` | 25 cases: the records to read, and the answer the rule requires |
| `generate.py` | rebuilds every fixture from scratch, with a key generated per run |
| `verify_cases.py` | runs each case through one or both implementations and compares |
| `received-*.json` | `nti.revocation.receipt/1` records |
| `applied-*.json` | `nti.revocation.application/3` (and one `/2`) records |
| `commit-*.json` | `nti.verifier.commit/1` proofs for the above |
| `base/` | the keyring, membership, policy and statement the ordinary cases share |
| `authority-state-other.json` | a second withdrawal of the same grant, for substitution cases |
| `keys/VERIFIER.pub` | the verifier key the cases verify under (the secret is never written) |
| `membership.json` | the three-replica set, two of three required |
| `profile-*.json` | a 30-second bound, a 1-second bound, and no bound at all |
| `MANIFEST.sha256` | every file's digest, so a reader can see nothing moved |

## Run it

From the repository root, after the setup in [docs/first-integration-kit.md](../../docs/first-integration-kit.md) §A:

```bash
.venv/bin/python interop/promptness/verify_cases.py                  # Python
.venv/bin/python interop/promptness/verify_cases.py --verifier both  # Python and TypeScript
```

`--verifier both` needs the TypeScript package built (`npm ci && npm run build` in
`packages/nti-verify-ts`); the runner uses `packages/nti-verify-ts/dist/promptness-cli.js`. It fails
if either implementation disagrees with the pinned answer **or if the two disagree with each other**.

Expected, and current:

```text
25 cases as expected (python)
50 cases as expected (both)
```

`--observe` prints what the implementations answer without comparing it to `cases.json`. That is how
a new case is pinned: work out the answer from the rule, add it to `cases.json`, then observe.

## The cases

| Case | What it shows |
| --- | --- |
| `within` | 5 s against a 30 s bound, with order, binding and one clock domain |
| `exactly-at-bound-with-a-clean-clock` | `upper == bound` is inside, on a clock with no resolution or uncertainty |
| `uncertainty-straddles-bound` | ±0.5 s around the bound is `not_established`, never a pass |
| `exceeded` | 45 s against a 30 s bound, on a second withdrawal |
| `same-evidence-under-a-tighter-profile` | the same bytes meet 30 s and miss 1 s: the bound is the receiver's |
| `no-receipt`, `no-application` | one side missing is `not_established`, with the reason named |
| `receipt-signature-tampered`, `application-signature-tampered` | an edit after signing is not a reading |
| `receipt-from-another-verifier` | another verifier's receipt measures that verifier's delay |
| `receipt-for-another-withdrawal` | a receipt about a different withdrawal is refused, not re-measured |
| `authority-timestamp-substituted` | moving the authority's `revoked_at` breaks the binding, it does not move the interval |
| `crossed-withdrawals` | a receipt and an application about two different withdrawals |
| `application-cites-another-receipt` | the citation is the binding |
| `duplicate-receipts` | two authentic receipts that disagree about the time leave no time to read |
| `committed-out-of-order` | applied committed before received: contradicted |
| `cross-epoch` | positions in two epochs are not comparable |
| `receipt-from-another-log` | two logs, no duration between them |
| `failover-between-replicas` | two replicas are two clocks |
| `restart-between-the-two-readings` | a reboot ends the domain |
| `application-never-committed` | a claimed position with no proof is not a position |
| `commit-below-quorum` | one ack is not a quorum |
| `commit-for-the-other-event` | a commit for another record is not this record's |
| `no-bound-in-profile` | `null` is a bound of none, not of zero: `bound_unset` |
| `legacy-application-without-a-receipt` | `/2` cannot name a receipt or a clock, so no duration |

## Rebuilding the fixtures

```bash
.venv/bin/python interop/promptness/generate.py
```

Every record is signed with a key generated per run and never committed. The public key, the signed
records and the commit proofs are written; the secret is deleted with the temporary directory. A
regenerated set has different bytes and the same answers, so `cases.json` is stable across runs while
`MANIFEST.sha256` is not. Commit the regenerated fixtures together with the manifest, or commit
neither.

`generate.py` also writes the manifest, so it must run after any file in this directory is added or
edited — including this README.

## Reading one case by hand

```bash
.venv/bin/python -m nti_conformance.promptness_cli \
  --receipt          interop/promptness/received-within.json \
  --application      interop/promptness/applied-within.json \
  --received-commit  interop/promptness/commit-received-within.json \
  --applied-commit   interop/promptness/commit-applied-within.json \
  --profile          interop/promptness/profile-30s.json \
  --authority-state  interop/promptness/base/authority-state.json \
  --verifier-key     interop/promptness/keys/VERIFIER.pub \
  --keyring          interop/promptness/keyring.json \
  --membership       interop/promptness/membership.json
```

Exit codes: `0` within, `1` exceeded, `2` not_evaluable, `3` bound_unset, `64` usage, `65` unreadable
input. `2` and `3` are answers, not failures of the tool.

Full description: [docs/revocation-promptness.md](../../docs/revocation-promptness.md).
