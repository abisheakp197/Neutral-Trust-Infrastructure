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

## Adding yourself

If you use NTI in a product, service, or research project, open a pull request adding a row
above with a publicly verifiable link. Adopters may be organizations or individuals. Entries
without a reachable public link are removed.
