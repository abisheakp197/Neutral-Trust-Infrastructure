# Adopters

This file records organizations and projects that integrate with, deploy, or build on
Neutral Trust Infrastructure (NTI). It follows the LF Decentralized Trust
[defining adopters](https://lf-decentralized-trust.github.io/governance/governing-documents/defining-adopters)
guidance: an entry references publicly verifiable usage.

No named external adopter is listed at this time. Nothing is claimed here that is not
committed and reachable on `main`.

## Verified interoperability artefacts

| Artefact | What it is | Where |
| :--- | :--- | :--- |
| Reciprocal vector bundle, 2026-12 | 31 cases across receipt revisions 1, 2 and 3, run against one verifier build. 11 expect PASS, 9 expect INCONCLUSIVE, 11 expect FAIL. `run_all.py` exits non-zero if any verdict differs from the expected table. | [`interop/external/njal-2026-12/`](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/tree/main/interop/external/njal-2026-12) |

The counts above are read from
[`results.json`](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/blob/main/interop/external/njal-2026-12/results.json):
31 entries, every one with `"ok": true`. Case identifiers are
`v1/*`, `v2/*`, `v3/*` and `njal/*` in the same file.

## Registered test cases

A registration is not an adopter entry. It records that one NTI evidence bundle was submitted
to an external registrar and logged there; it says nothing about the registrar adopting NTI.

| Case | Registrar | What it is | Evidence |
| :--- | :--- | :--- | :--- |
| `nti-wimse-v2-ex01-20261219` | SAG-CTR / SCITT ledger (Business Cyber Guardian) | One NTI evidence bundle registered as a SCITT signed statement on 2026-12-20. Product `nti-sagctr-evidence-20261219.zip`, SHA-256 `94f1f243…4e38`, matching the label's ProductID. | [`interop/external/sag-ctr-2026-12/`](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/tree/main/interop/external/sag-ctr-2026-12) |

Registered test case in SAG-CTR / SCITT ledger — bundle `nti-wimse-v2-ex01-20261219`
(SHA-256 `94f1f243…4e38`).

Boundary: this is registration of one evidence bundle following a third-party risk assessment.
It is not Linux Foundation approval, not EU AI Act compliance or certification, not an
endorsement of every NTI claim, and not independent validation of execution reality.

## Independent technical reproductions

A reproduction is another party running the published tools themselves and publishing what they
saw. It is evidence that the artefacts work outside our environment. It is not an endorsement, not
certification, not LF approval, and not legal compliance.

| Executor | Date | Scope | Report | Report SHA-256 |
| :--- | :--- | :--- | :--- | :--- |
| Buzz HiveLife, Hive Life Haven Inc. (Riverview, New Brunswick, Canada) | 2026-12-23 | Independent clean-environment reproduction of `nti-conformance` 0.5.0 + `ube-foundation` 0.5.1 against the public NTI vectors: PASS/FAIL/INCONCLUSIVE, self-tests, canonicalization parity, AITB instrument, and `nti-spec` vectors all matched. | [`NTI-CONFORMANCE-REPRO-2026-12-23.md`](https://github.com/Buzz-Hive-Life/agent-authority-adherence/blob/main/docs/verdicts/NTI-CONFORMANCE-REPRO-2026-12-23.md) | `2704cca28cce6775ea5970f72383bfc509079d415f82523deca06669d5589bb1` |

The digest above was checked against the report as served on 2026-12-23 and matches. The report
also records that a `tree/main/conformance/nti-receipts/` link returned 404: that suite lives on
branch `nti-receipts-canonicalization-hardening` at `5eed7d4` in
`abisheakp197/wimse-delegation-interop-profile`, not on its `main`.

Boundary: independent technical reproduction, not endorsement, not certification, not LF approval,
not legal compliance. It confirms the tools behave as published on one machine; it does not confirm
that any receipt describes something that happened.

## Adding yourself

If you use NTI in a product, service, or research project, open a pull request adding a row
above with a publicly verifiable link. Adopters may be organizations or individuals. Entries
without a reachable public link are removed.
