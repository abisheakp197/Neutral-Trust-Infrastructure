# Participant findings and what happened to them

Six participant evaluations were written against 0.5.1. This file records, in one
place, what each found, what was done about it, and what is still open. Every row
points at the artefact that carries the evidence, so a reader does not have to
take this summary's word for it.

## The findings

| # | Participant | Finding | Status |
|---|---|---|---|
| 1 | Creduent (IDevSec) | NTI's canonical JSON was called JCS and was not RFC 8785: `2.0` is written `2.0` where JCS writes `2` | **Fixed.** `nti_conformance.jcs` implements RFC 8785; both forms are named; the neutral format was renamed and a real RFC 8785 format added |
| 2 | EMILIA | A receipt whose `observed_status` says revoked at 10:15, with `decision: Allow` at 10:30, returned `PASS` | **Fixed.** That receipt is now `FAIL`, naming both timestamps; the test that asserted the old behaviour now asserts the new one |
| 3 | VAID (Solara) | The library could mint an Ed25519 receipt and the verifier could not check one, so "NTI supports Ed25519" was true of one component and false of the other | **Fixed.** Ed25519 is registered in the verifier, and `nti.receipt.ed25519/1` is the profile a classical producer names |
| 4 | REHT | A `PASS` did not say that it is not an authorization answer | **Fixed.** Every verdict prints `NOT-AN-AUTHORIZATION-CLAIM` and the eight authorization dimensions |
| 5 | SynomosAI | The lenient inclusion-path reading accepts a path for a different leaf index | **Fixed in both implementations.** Index and tree size are checked; the rule is normative in the draft |
| 6 | Firecrawl, and the nti-spec review | The PyPI wheel for 0.5.1 does not match tag `v0.5.1`, so a pin named a version without naming a build | **Process fixed from 0.6.0.** The build commit (`be891a5`) and the artefact digests are recorded in `releases/0.6.0.json`. The 0.5.1 artefacts are not rewritten |
| 7 | Independent baseline evaluation against a pinned commit (no package published in this repository) | An authority layer that posed no question reported `PASS` with `authority_applicable: false`, which reads as a favourable answer | **Fixed.** The layer reports `NOT APPLICABLE`, ranks with `PASS`, and no overall verdict or exit code changes. One published case moves (`self-declared-pass`) and its matrix, parity snapshot and manifest move with it |
| 8 | Same evaluation | A `PASS` on the authority layer could rest on the issuer's own account of a status read without a receiver being able to tell | **Fixed by making it visible, not by changing the default.** `authority_evidence` names the provenance; a receiver that needs the status source's own signature sets `status_evidence.require_source_signature` and gets a bounded `HOLD`. Reasoning and the rejected alternative: `docs/nti-spec-revision-2-plan.md` §3 |
| 9 | Same evaluation | Whether evidence can be refreshed or replaced after signing, and what that means for parity with what was signed | **Design, not implemented.** Records supersede; receipts do not change. Refreshing a status answer inside a signed receipt is refused rather than approximated |
| 10 | Same evaluation | Selective disclosure and the four variant families were listed as expected coverage | **Partly answered.** Applied order, revocation variants, stale status and the variant matrices are covered by named vector directories (table in `docs/nti-spec-revision-2-plan.md` §3). Selective disclosure is **not implemented** and is stated as such in `README.md` §12 and `docs/implementation-status-revision-1.md` |

## What the corrections cost

Two verdicts changed on artefacts that were already published:

- `reports/participant-evaluations/emilia/bundles/receipt-acceptance.json` went from `PASS` to
  `FAIL`. The receipt contradicts itself and always did; the verifier did not look.
- An Ed25519 receipt under a `.pq` schema went from `INCONCLUSIVE` to `FAIL`. A classical
  signature over a document that names a post-quantum rule set is not an unknown; it is a
  document that does not conform to the profile it names.

Both are visible in the participant reports rather than silently absorbed: EMILIA's report says
which test changed and why, and the VAID report says the same for its three rows.

## Revocation ordering, after the 0.6.0 candidate was built (ships in 0.6.1)

The 0.6.0 candidate (`be891a5`) answered one question with another one's evidence.
`evaluation_time_validity` was marked `contradicted` whenever the authority's
`revoked_at` fell at or before the verifier's instant, and a `contradicted`
dimension fails the report. The dimension therefore reported *this decision was
revoked* on the strength of a claim about *when the authority says the grant
ended*. The receiver had attested nothing, and a verifier that had never seen the
withdrawal was failed on somebody else's clock.

The rule now separates the two records:

| Evidence present | `evaluation_time_validity` |
|---|---|
| no revocation recorded anywhere | `established` |
| authority says revoked after the instant | `established`, naming the later `revoked_at` |
| authority says revoked at or before the instant, no receiver record | `not_established`, basis names the missing `nti.revocation.application/1` |
| receiver's own signed application record, `applied_at` after the instant | `established`, naming the record |
| receiver's own signed application record, `applied_at` at or before the instant | `contradicted` → `FAIL` |

A receiver that needs the stronger answer supplies its own record with
`--revocation-application`. There is deliberately no switch that fails a decision
on the authority's `revoked_at` alone: that would put a claim back where an
attestation belongs.

What this moved, all of it visible rather than absorbed:

- `reports/evidence-packages/wimse-receiver-evaluation`: A1, A4 and A8 went from
  `FAIL`/1 to `INCONCLUSIVE`/2, and `EXPECTED_RESULTS.md`, `LIMITATIONS.md` §4 and
  the results files were regenerated from the run.
- `interop/authorization-v7-vectors/08-revoked-before-instant`,
  `14-revoked-before-acceptance`, `29-revocation-after-issuance`,
  `31-two-statements-latest-wins` and `interop/authorization-vectors/07-revoked-before-instant`:
  `authorized_execution` moved from `contradicted` to `not_established`.
- `interop/authority-publication-vectors` `published-later-revocation`: `FAIL` to
  `INCONCLUSIVE`, because one snapshot of a publication log cannot prove that no
  later revocation exists.
- `interop/revocation-application/`: eleven sealed cases, one per ordering outcome
  and per failure of the record itself (unsigned, tampered, wrong verifier,
  conflicting pair, instant exactly on `applied_at`), run by both verifiers.

Unchanged: a receipt that contradicts *itself* (status says revoked at 10:15,
`decision: Allow` at 10:30) is still `FAIL`. That is EMILIA's finding and it never
depended on whose clock the revocation was read from.

The version moves to `0.6.1`. The `0.6.0` candidate was reviewed and recorded but
never published, and a change that moves five published expectations should not
arrive under a version whose artefacts already exist; `releases/0.6.1.json` names
the commit and digests of the build that carries this one.

## What is still open

- **`nti.receipt.pq/5` and `/6` are not implemented in the TypeScript verifier.** It handles
  `/2`, `/3`, `/4` and the WIMSE profiles. A TypeScript receiver cannot check an authority object
  yet. Stated here rather than left to be discovered.
- **No second verifier for the RFC 8785 format in the neutral matrix.** The matrix reports this as
  a gap on every run; the second opinion is the `jcs` package in the test suite, not an independent
  NTI implementation.
- **A key-to-organisation binding is still out of band** for the base schemas. Nothing in a
  receipt says whose key signed it; `nti.key-manifest/1` covers the WIMSE profiles only.
- **Revocation is read from the receipt, never resolved.** `evaluation_time_validity` is
  `not_established` without independently signed authority-state evidence, which is why the
  authorization layer exists rather than a policy engine.
- **Revocation application records are not distributed.** Nothing publishes or registers an
  `nti.revocation.application/1` record; a receiver mints its own and hands it to its own verifier.
  There is no feed, registry or gossip channel, so a receiver that has not applied a withdrawal says
  `not_established` — correctly, and for as long as nobody builds the distribution step.

## Test state at 0.6.1

Measured on 2026-12-26, Linux, Python 3.13, with the dependency lock installed and `dist/` built.

| Suite | Result |
|---|---|
| `packages/nti-conformance` | 526 passed, 13 skipped |
| `packages/nti-neutral` | 35 passed |
| `packages/nti-verify-ts` | 139 passed, 1 skipped (live Python comparison, no verifier on `PATH`); 140 of 140 with `NTI_PYTHON_VERIFIER` set |
| `reports/participant-evaluations` | 29 passed |
| `tests/three-domain-interop` | 52 passed |
| `examples/firecrawl-evaluation` | 49 passed |
| `interop/revocation-application` | 11/11 in both the Python and TypeScript verifiers |
| REHT matrix | 11 agree, 0 disagree |
| SynomosAI matrix | Python and TypeScript agree on 10 of 10 |

## The evaluation package for the requester

`reports/evidence-packages/ravindra-evaluation/` is the package to hand to an
external team asked to check authorization, delegation, replay and revocation
ordering. It selects 63 cases that already exist under `interop/`, runs each
through both verifiers, and compares each answer against the expectation pinned
in the case, then compares the two implementations with each other. It adds no
fixtures, so it cannot drift from the suites in this file.

```
.venv/bin/python reports/evidence-packages/ravindra-evaluation/run_evaluation.py
64 records, 0 mismatches
```

The three-valued split is the point: 21 of the 63 cases are `INCONCLUSIVE`, and
most of those are in the revocation area, where a receiver that recorded no
application of a withdrawal cannot be shown to have applied one. A package that
reported `PASS` there would be asserting something the evidence does not carry.

`tools/evaluator/run.py` runs 17 checks: nine manifests (including
`interop/revocation-application`), the pin, two fixture runners and five receiver
checks. It exits non-zero on the first failure, so an evaluator can run it before
reading anything else.
