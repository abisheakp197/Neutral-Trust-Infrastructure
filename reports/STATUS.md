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

## Test state at 0.6.0

| Suite | Result |
|---|---|
| `packages/nti-conformance` | 188 passed |
| `packages/nti-neutral` | 34 passed |
| `packages/nti-verify-ts` | 89 passed, 1 skipped (live Python comparison, no verifier on `PATH`); 6 of 6 with `NTI_PYTHON_VERIFIER` set |
| `reports/participant-evaluations` | 25 passed |
| `tests/three-domain-interop` | 52 passed |
| `examples/firecrawl-evaluation` | 49 passed |
| REHT matrix | 11 agree, 0 disagree |
| SynomosAI matrix | Python and TypeScript agree on 10 of 10 |
