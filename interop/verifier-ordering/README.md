# Verifier-signed ordering vectors

Seventeen receiver-side situations, one question: **which came first in this verifier's own log — the
withdrawal it applied, or the decision it answered?**

`interop/revocation-application` pins what a verifier may conclude from its own signed clock. This
package pins the stronger case: a verifier that runs replicas keeps a log, and the log — not a clock —
says which of two events came first. The record is `nti.revocation.application/2` with a claimed
`position`, and the claim becomes evidence when an `nti.verifier.commit/1` proves it with a quorum of
replica signatures from a membership the *receiver* supplies.

Three answers follow, and they are different answers:

- the withdrawal sits at an **earlier committed position** than the decision — the answer was given
  for a state the verifier had already withdrawn: `contradicted`, `FAIL`, exit 1;
- the withdrawal sits at a **later committed position**, including the same wall-clock instant — the
  answer stands: `established`, `PASS`, exit 0;
- **nothing orders them** — a claimed position with no commit, a commit for another record, another
  verifier, another position or another history, a short quorum, an unknown replica, a tampered
  anchor, a cross-epoch pair, or no record at all: `not_established`, `INCONCLUSIVE`, exit 2.

An unknown order is reported as unknown. It is never rounded up to a pass, and it is never turned into
a failure on someone else's clock.

## Run it

From the repository root, after the setup in [docs/first-integration-kit.md](../../docs/first-integration-kit.md) §A:

```bash
.venv/bin/python interop/verifier-ordering/verify_cases.py                  # Python verifier
.venv/bin/python interop/verifier-ordering/verify_cases.py --verifier both  # Python and TypeScript
```

`--verifier both` runs both implementations against every case and fails the run if either disagrees
with the pinned answer **or if the two disagree with each other**. The TypeScript verifier has to be
built first (`npm ci && npm run build` in `packages/nti-verify-ts`); the runner uses
`packages/nti-verify-ts/dist/cli.js`.

`--observe` prints what each implementation answers without comparing it to `cases.json`, which is how
a new case is pinned once its answer has been worked out from the rule.

Expected, and current:

```
17/17 as expected
```

## The cases

`cases.json` names, for each case, which evidence the receiver is shown and what it must answer. The
`why` field states the reason in one line.

| Case | Evidence | Answer |
| :--- | :--- | :--- |
| `revocation-before-decision` | withdrawal at position 1, decision at 2 | `FAIL`, 1 |
| `decision-before-revocation` | decision at 1, withdrawal applied at 10:30 at 2 | `PASS`, 0 |
| `equal-timestamp-committed-after` | withdrawal applied at the instant, committed after the decision | `PASS`, 0 |
| `application-without-commit` | record claims position 1, no commit supplied | `INCONCLUSIVE`, 2 |
| `decision-without-commit` | withdrawal committed, decision not | `INCONCLUSIVE`, 2 |
| `position-required-but-absent` | `/1` record, `--require-verifier-ordering` | `INCONCLUSIVE`, 2 |
| `position-mismatch` | record claims position 1, commit proves position 3 | `INCONCLUSIVE`, 2 |
| `commit-for-another-record` | commit whose record digest names a different record | `INCONCLUSIVE`, 2 |
| `quorum-short` | one acknowledgement where two are required | `INCONCLUSIVE`, 2 |
| `unknown-replica` | acknowledgement from a replica not in the membership | `INCONCLUSIVE`, 2 |
| `commit-from-another-verifier` | commit names a different logical verifier | `INCONCLUSIVE`, 2 |
| `anchor-tampered` | inclusion path that does not rebuild the checkpoint root | `INCONCLUSIVE`, 2 |
| `anchored-history` | the contradiction, reached through an anchored position | `FAIL`, 1 |
| `forked-history` | decision at 2 of a history the shown position 1 does not chain to | `INCONCLUSIVE`, 2 |
| `cross-epoch` | withdrawal in epoch 2, decision in epoch 1 | `INCONCLUSIVE`, 2 |
| `no-verifier-evidence` | the authority says revoked before the instant; no record of this verifier's | `INCONCLUSIVE`, 2 |
| `legacy-clock-path` | `/1` record, no position, none required | `PASS`, 0 |

The last case is the compatibility pin: a record that predates positions has no position to offer, so
its own signed clock is the ordering evidence — and only when the receiver did not ask for a position.

## Files

| Path | What it is |
| :--- | :--- |
| `base/` | the receipt under test, its public key, the keyring, policy, admission and authority-state statement |
| `keyring.json` | the signers the receiver accepts: issuer, authority, replicas and the verifier |
| `keys/VERIFIER.pub` | the public half of the key that signed every application record here |
| `applied-*.json` | `nti.revocation.application/1` and `/2` records, one per situation |
| `commit-*.json` | `nti.verifier.commit/1` proofs, including tampered, forked and cross-verifier ones |
| `membership.json`, `membership-b.json` | two replica sets: the main log and the second log |
| `checkpoint-3.json` | a published checkpoint the anchored cases are checked against |
| `cases.json` | the pinned answer for every case |
| `verify_cases.py` | the runner (`--observe`, `--verifier`, `--json`) |
| `generate.py` | regenerates every fixture and `MANIFEST.sha256` |
| `MANIFEST.sha256` | SHA-256 of every file above, so an edited fixture is visible |

## Regenerate

```bash
.venv/bin/python interop/verifier-ordering/generate.py
```

Replica state and the verifier's private key are minted per run under a temporary directory and are
never written into the package; only public material and the signed records are kept. Because the key
is minted per run, regenerating changes every digest and every signature, so `MANIFEST.sha256` is
rewritten too. `cases.json` is not regenerated: the answers are pinned by hand, from the rule.

## What this package does not establish

- It does not show that a replica set is honest. A quorum can commit a lie; what the vectors pin is
  that the receiver checks the quorum it was given rather than the one it was told about.
- It does not show that the logical verifier is who it claims to be. `--verifier-membership` is the
  receiver's own statement about that, and it is a claim like any other.
- It does not show that the decision was correct, permitted, or executed. That is the receipt's
  business, and the authorization layers answer it separately.
- It is a local, synthetic demonstration: fixtures, not a deployment.

## Related

`interop/moltrust/` runs the three cases `revocation-before-decision`, `decision-before-revocation` and
`no-verifier-evidence` from this package alongside four questions of its own, as NTI's half of a
proposed interoperability test with MolTrust's Agent Authorization Envelope fixture class. It reads
`cases.json` here rather than copying the fixtures, so the two packages cannot drift apart.
