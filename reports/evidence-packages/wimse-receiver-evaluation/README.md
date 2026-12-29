# WIMSE independent receiver evaluation package

Prepared 2026-12-24 for Larry, Steven and the WIMSE chairs. This is a pinned
evaluation package, not an adoption proposal, a certification, a standards
approval, or a claim that any company has integrated NTI.

The package has two parts, deliberately kept apart:

1. **WIMSE v3 receiver baseline** — W1–W5. These exercise the shipped
   `nti.wimse.interop/3` verifier: integrity, authority, anchor and clearing.
2. **Authorization v7 receiver cases** — A0–A9. The WIMSE v3 projection does
   not carry a delegation, scope or revocation object. Steven's four scenarios
   cannot be answered by the WIMSE v3 projection alone, so they are run against
   `nti.receipt.pq/7`, the rule set that carries that evidence. This is a
   boundary of the format, not a claim that WIMSE v3 implements authorization.

The two sections are in one package because they answer one receiver question:
what can a receiver establish from these bytes, and what must it supply itself?

## Quick start

From this directory:

```bash
PYTHON=$(git rev-parse --show-toplevel)/.venv/bin/python
$PYTHON run_cases.py
sha256sum -c MANIFEST.sha256
```

`run_cases.py` invokes the pinned Python verifier and the pinned TypeScript
verifier on every case. It writes `results/python.json`,
`results/typescript.json` and `results/all.json`, and prints one row per case.
It exits `1` when an actual verdict differs from the expected verdict. After the
freshness clarification in §Revocation of the draft, every case matches and the
runner exits `0`.

Expected output:

```text
case python         typescript     expected       status
W1   PASS           PASS           PASS           MATCH
W2   FAIL           FAIL           FAIL           MATCH
W3   FAIL           FAIL           FAIL           MATCH
W4   FAIL           FAIL           FAIL           MATCH
W5   INCONCLUSIVE   INCONCLUSIVE   INCONCLUSIVE   MATCH
A0   PASS           PASS           PASS           MATCH
A1   INCONCLUSIVE   INCONCLUSIVE   INCONCLUSIVE   MATCH
A2   INCONCLUSIVE   INCONCLUSIVE   INCONCLUSIVE   MATCH
A3   FAIL           FAIL           FAIL           MATCH
A4   INCONCLUSIVE   INCONCLUSIVE   INCONCLUSIVE   MATCH
A5   FAIL           FAIL           FAIL           MATCH
A6   INCONCLUSIVE   INCONCLUSIVE   INCONCLUSIVE   MATCH
A7   INCONCLUSIVE   INCONCLUSIVE   INCONCLUSIVE   MATCH
A8   INCONCLUSIVE   INCONCLUSIVE   INCONCLUSIVE   MATCH
A9   INCONCLUSIVE   INCONCLUSIVE   INCONCLUSIVE   MATCH

mismatches=0 errors=0
```

The 15-case runner reads authority-state files. `RUN.md` also has a separate
live-lookup check that fetches A0's statement over HTTP; it is a transport
check, not an additional case, and it returned PASS/0 in both verifiers.

## The four requested scenarios

| Requested scenario | Cases | What the receiver actually does |
| :--- | :--- | :--- |
| Replay a genuine bundle after authorization state changes | A1, A2 | A1 uses the statement that records revocation. A2 uses the same signed receipt with only the historical statement the grant names, which has no `next_update`. Both return INCONCLUSIVE/2, for different reasons: A2 because the statement leaves the grant live with no freshness bound, A1 because the withdrawal is the authority's claim and nothing in the evidence says when this receiver applied it. The difference is the receiver's current-state input, not the receipt bytes. |
| Delegation validly signed but expired or revoked at receipt time | A3, A4 | A3 fails because the link expires after the grant it was cut from. A4 is withdrawn before the evaluated instant and returns INCONCLUSIVE/2: the grant is gone, and the receiver's application of the withdrawal is not in the evidence. |
| Evidence restored from before a revocation | A7, A8 | A7 supplies only the old statement with no `next_update`: INCONCLUSIVE/2. A8 supplies the old and the later revocation: INCONCLUSIVE/2, because the later statement establishes the withdrawal but not when this receiver applied it. |
| Producer identity verifies, scope does not cover the action | A5 | The producer key is the expected key and the grant verifies. The grant covers `reports:read`; the action asks for `transfers:write`. FAIL/1. |

The WIMSE v3 cases add the receiver-side replay machinery that is in the
published profile: W2 is a second redemption of one `jti`, W3 is two heads at
one tree size, W4 is a broken inclusion proof, W5 is an offline receipt under
high-assurance.

## Receiver interpretation

Steven's interpretations are preserved in `cases.json` and
`EXPECTED_RESULTS.md`:

- Outside revocation evidence: **REFUSE** is no longer reachable from the
  authority's statement alone. A1, A4 and A8 return INCONCLUSIVE/2: the
  statement establishes the withdrawal, and the receiver's own application of it
  (`nti.revocation.application/1`) is what would order the two. Steven's
  REFUSE posture is preserved as a receiver policy that needs that record;
  `interop/revocation-application/` pins the FAIL, PASS and INCONCLUSIVE
  answers on the same receipt once it exists.
- No current-state evidence or holder unreachable: **NOT EVALUABLE**. A6 and A9
  return INCONCLUSIVE/2.
- Authentic bytes alone must never produce a silent PASS. A9 supplies only the
  receipt, its public key and no receiver configuration. It returns
  INCONCLUSIVE/2 with `authorized execution: not_established` in the JSON report, and the
  human-readable output ends with the `NOT-AN-AUTHORIZATION-CLAIM` note. It
  does not return PASS.

A no-revocation statement now has to say how long it describes the present. If
it leaves the grant live at the evaluation instant, it must carry a
`next_update` at or after that instant. A statement with no `next_update` can
still report a revocation that already happened, but it cannot establish that no
revocation has happened since it was written. That is why A2 and A7 are
INCONCLUSIVE/2: the receiver holds only a historical no-revocation statement,
and the separate later revocation statement is absent. The rule is stated in
§Revocation of `docs/ietf/draft-abisheak-nti-receipts-01.md` and exercised by
both implementations.

## Pin

| Item | Value |
| :--- | :--- |
| Repository | `https://github.com/abisheakp197/Neutral-Trust-Infrastructure` |
| Base commit | `6ef2155d59ed1d96e917b869b897fb171b67c89e` |
| A2/A7 fix | `b186f60f1e77e57d39c926bc16c52e151f4d9cff` on `main` |
| Live lookup | `3d3d6e3` on `main`; it adds `--authority-state-url` to both verifiers |
| Re-run | 2026-12-26, `nti-conformance` 0.6.1 from this tree. A1, A4 and A8 moved from `FAIL`/1 to `INCONCLUSIVE`/2 in this re-run: the authority's `revoked_at` is a claim about the grant, and ordering it against a receiver's instant needs the receiver's own `nti.revocation.application/1` record. The reasoning and the moved expectations are listed in `reports/STATUS.md` |
| Python verifier | `nti-conformance` 0.6.1, `python -m nti_conformance.cli` |
| TypeScript verifier | `nti-verify` 0.1.0, `node packages/nti-verify-ts/src/cli.ts` |
| Python used here | CPython 3.13.15 |
| Node used here | v24.22.3 |

## What this package does not establish

- It does not establish that NTI is correct, secure, complete, certified, or
  approved by W3C, IETF, WIMSE, or any company.
- It does not establish that the producer's decision was right. It establishes
  what the receiver can check from the supplied evidence.
- It does not establish independent third-party validation. All runs in this
  package were performed on this repository tree by the NTI maintainer. The
  Python and TypeScript implementations were written by the same author; they
  share no code, but that is implementation diversity, not an external review.
- It does not establish that a third party validated the verifier, the endpoint
  or the authority. The live lookup path is exercised against a local HTTP
  server; that is a transport test, not an external review. `next_update` still
  bounds how long a fetched statement may be read, and `LIMITATIONS.md` says what
  remains outside the package.

## Files

| File | Purpose |
| :--- | :--- |
| `REQUEST.md` | The request this package answers, including the four scenarios. |
| `FIXTURES.md` | Where every input came from and its SHA-256. |
| `TRUST.md` | Receiver configuration and required external inputs. |
| `RUN.md` | Prerequisites, exact commands, and the Python/TypeScript split. |
| `EXPECTED_RESULTS.md` | Expected and actual verdict for every case, with explanations. |
| `LIMITATIONS.md` | Residual limits and nonclaims. |
| `cases.json` | Machine-readable case definitions. |
| `run_cases.py` | Executes both verifiers and records actual results. |
| `results/` | Generated reports from the run on this tree. |
| `MANIFEST.sha256` | Checksums for every package file. |

## Append-only publication (separate vector set)

The optional `--require-append-only-revocation` mode is documented in `RUN.md`
and `LIMITATIONS.md` §8. Its vectors are in
`interop/authority-publication-vectors/`, not in the `cases.json` used by the
15-case runner. The short version: an endpoint statement alone is INCONCLUSIVE;
a verified record with a bound later revocation is INCONCLUSIVE as well, because
the record establishes the withdrawal and not when this receiver applied it; a
record without a verifiable previous checkpoint, or with a root that does not
match its entries, is INCONCLUSIVE. The mode is a refusal to pass on a current
statement, not a proof that the grant is live, and not a proof that the receiver
had acted on the withdrawal.
