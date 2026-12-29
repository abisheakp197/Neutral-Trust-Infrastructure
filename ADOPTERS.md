# Adopters, integrations and evaluations

This file records who has done what with Neutral Trust Infrastructure (NTI). It follows the LF
Decentralized Trust [defining adopters](https://lf-decentralized-trust.github.io/governance/governing-documents/defining-adopters)
guidance: an entry references publicly verifiable usage.

The categories are kept apart on purpose, because conflating them is how projects acquire adopters
they do not have. **An evaluation is not adoption. A reproduction is not adoption. A registration is
not approval.** Nothing is listed here that is not committed and reachable on `main`.

| Category | Count | Where |
| :--- | :--- | :--- |
| 1. Actual organisational adopters | **0** | [§1](#1-actual-organisational-adopters) |
| 2. Active integrations | **0 independent** (4 by the author) | [§2](#2-active-integrations) |
| 3. Independent technical evaluations | 7 participant packages, 2 participant-reported reruns | [§3](#3-independent-technical-evaluations) |
| 4. Independent reproductions | 1 published, 1 reported | [§4](#4-independent-reproductions) |
| 5. Standards and community participation | 1 CG discussion, 1 Lab proposal | [§5](#5-standards-and-community-participation) |
| 6. Registered evidence or test cases | 1 ledger registration, 1 reciprocal vector bundle | [§6](#6-registered-evidence-or-test-cases) |

**Current adoption position:** no organisation uses NTI in a production workflow. No production
deployment is claimed anywhere in this repository. The first success this project is looking for is
an engineering team completing the [first integration kit](docs/first-integration-kit.md), not a
logo.

---

## 1. Actual organisational adopters

**None.**

An organisation is listed here only when all of the following hold:

1. NTI runs in a real workflow that organisation operates — not a demonstration, a fork, or a
   research notebook.
2. A publicly verifiable artefact exists that a third party can reach without asking permission: a
   repository, a published receipt set, a deployment document, or a report.
3. The organisation has confirmed in writing that it wants to be listed and what the entry says.

Anything short of that belongs in another category below. The three conditions are stated in
[the technical evaluation guide](docs/technical-evaluation-guide.md#8-evidence-required-before-claiming-an-adopter)
so they can be applied to the maintainer as well.

## 2. Active integrations

**No independent integration exists.** The following are by the same author, are not third-party
integrations, and are listed so that nobody mistakes them for one:

| Integration | What it is | Boundary |
| :--- | :--- | :--- |
| `langchain-nti`, `crewai-nti`, `autogen-nti`, `openhands-nti` | tool wrappers in sibling repositories, by the same author | same author, no external user, not evidence of adoption |
| `integrations/agentic-datacenter` | the reference adapter this repository's receipts are built with | first-party reference code |
| `integrations/otel-python` | OpenTelemetry span capture with a tamper-evident JSONL chain | emits a hash chain, not a receipt; first-party |
| `examples/firecrawl-mcp-nti`, `deploy/nti-proxy` | MCP policy gate | first-party demonstration |

If you integrate NTI into a product, service or research project, open a pull request adding a row
here with a publicly verifiable link. An integration that cannot be linked is not listed.

## 3. Independent technical evaluations

An evaluation is an external party asking a specific technical question and this repository
answering it with runnable material. **The maintainer ran these packages; none was sent, and no
participant has agreed with, endorsed or adopted anything.** Each package carries its own
`LIMITATIONS.md`, which is authoritative for that package.

| Participant | Request | Status and limits | Package |
| :--- | :--- | :--- | :--- |
| Xinghua Zhao — SynomosAI | VATE finding reproduced | VATE verifier exit 0; 7 variant rows, 3 accepted; WIMSE matrix 10/0; manifest 9/9. Open: VATE proof bytes still non-unique, no openssl fallback, full exchange not run | [`deliveries/synomosai/`](reports/participant-evaluations/deliveries/synomosai) |
| Allan Smeyatsky — VAID | hybrid-signature mapping | NTI side measured; **no VAID tooling, badge, chain or verifier was received**, so no bidirectional test exists | [`deliveries/vaid/`](reports/participant-evaluations/deliveries/vaid) |
| Kashish Kanojia — Creduent | canonicalisation boundary | `jcs_crosscheck.py` 15 cases, 0 mismatches, one RFC 8785 profile has a single verifier (`gap: 1`); no Creduent SDK or verifier received | [`deliveries/creduent/`](reports/participant-evaluations/deliveries/creduent) |
| Iman — EMILIA | one order under two authorisation rules | Case A exit 0, B exit 1, C exit 2; controls D1–D3; 17 tests; manifest 35/35. **Synthetic**: no EMILIA product was evaluated, keys are throwaway | [`deliveries/emilia/`](reports/participant-evaluations/deliveries/emilia) |
| Laura — Firecrawl | caller-signed receipt over a live API run | 49 tests; live and synthetic bundles `PASS`; **no provider signature exists anywhere in the bundle, and Firecrawl has not integrated NTI** | [`deliveries/firecrawl/`](reports/participant-evaluations/deliveries/firecrawl) |
| Njal Gaute Soll — REHT | digest and label question | 11-case matrix, 11 agree; `recompute.py` 5/5. Open: their #161 finding; the 0.5.1 wheel still differs from its tag, while the 0.6.1 wheel published on 2026-12-29 matches a build of its tag (`reports/releases/0.6.1.json`) | [`deliveries/reht/`](reports/participant-evaluations/deliveries/reht) |
| Buzz — Hive Life | ad hoc agent's evidence on an ordinary laptop | 8 documented commands re-run at their commit; outputs match apart from exit lines and random ports | [`deliveries/hive-life/`](reports/participant-evaluations/deliveries/hive-life) |

Index and status board: [`reports/participant-evaluations/DELIVERY_READINESS.md`](reports/participant-evaluations/DELIVERY_READINESS.md).
Findings and what changed: [`reports/STATUS.md`](reports/STATUS.md).

Two participant-reported reruns are on record. Neither was observed by the maintainer:

| Who | Date | What they report |
| :--- | :--- | :--- |
| Iman (EMILIA) | 2026-12-25 | re-ran `6ef2155` locally: 14 matching hashes and all three control results. The rerun predates the `received_at` rebuild, so those 14 hashes are not the current 35-entry manifest |
| Buzz HiveLife | 2026-12-23 | see §4 |

## 4. Independent reproductions

A reproduction is another party running the published tools themselves and publishing what they
saw. It is evidence that the artefacts work outside this environment. It is not an endorsement, not
certification, not LF approval, and not legal compliance.

| Executor | Date | Scope | Report | Report SHA-256 |
| :--- | :--- | :--- | :--- | :--- |
| Buzz HiveLife, Hive Life Haven Inc. (Riverview, New Brunswick, Canada) | 2026-12-23 | Independent clean-environment reproduction of `nti-conformance` 0.5.0 + `ube-foundation` 0.5.1 against the public NTI vectors: PASS/FAIL/INCONCLUSIVE, self-tests, canonicalisation parity, AITB instrument and `nti-spec` vectors all matched | [`NTI-CONFORMANCE-REPRO-2026-12-23.md`](https://github.com/Buzz-Hive-Life/agent-authority-adherence/blob/main/docs/verdicts/NTI-CONFORMANCE-REPRO-2026-12-23.md) | `2704cca28cce6775ea5970f72383bfc509079d415f82523deca06669d5589bb1` |

The digest was checked against the report as served on 2026-12-23 and matches. The report also
records that a `tree/main/conformance/nti-receipts/` link returned 404: that suite lives on branch
`nti-receipts-canonicalization-hardening` at `5eed7d4` in
`abisheakp197/wimse-delegation-interop-profile`, not on its `main`. The broken link is left recorded
rather than quietly repaired.

Boundary: a reproduction confirms that the tools behave as published on one machine. It does not
confirm that any receipt describes something that happened, and it is not an adoption.

## 5. Standards and community participation

Participation is not endorsement, and none of the bodies below has approved, certified or adopted
NTI.

| Body | What is happening | Status |
| :--- | :--- | :--- |
| W3C AI Agent Protocol Community Group (public-agentprotocol) | the draft specification is under public discussion; interop contributions are drafts for discussion | **not submitted**, no endorsement claimed |
| LF Decentralized Trust | application to host an Open Agent Audit lab | **onboarding in progress**, not an approved lab |
| IETF | an Internet-Draft outline for execution-provenance receipts | **not submitted** |

The draft specification (`1.0.0-draft`) is at <https://github.com/abisheakp197/nti-spec>. It is not a
ratified standard and is not the output of any accredited standards-development organisation.

## 6. Registered evidence or test cases

Registration records that an artefact was submitted somewhere and logged. It says nothing about the
registrar adopting NTI, and nothing about the truth of the receipt.

| Case | Registrar | What it is | Evidence |
| :--- | :--- | :--- | :--- |
| `nti-wimse-v2-ex01-20261219` | SAG-CTR / SCITT ledger (Business Cyber Guardian) | one NTI evidence bundle registered as a SCITT signed statement on 2026-12-20; product `nti-sagctr-evidence-20261219.zip`, SHA-256 `94f1f243…4e38`, matching the label's ProductID | [`interop/external/sag-ctr-2026-12/`](interop/external/sag-ctr-2026-12) |
| Reciprocal vector bundle `njal-2026-12` | supplied by Njal Gaute Soll (REHT) | 31 cases across receipt revisions 1, 2 and 3, with an expected verdict per case; run against one verifier build. 11 expect `PASS`, 9 `INCONCLUSIVE`, 11 `FAIL`; `run_all.py` exits non-zero on any difference and currently reports `31/31 as expected` | [`interop/external/njal-2026-12/`](interop/external/njal-2026-12) |

Boundary: the SAG-CTR registration followed a third-party risk assessment of one bundle. It is not
Linux Foundation approval, not EU AI Act compliance or certification, not an endorsement of any NTI
claim, and not independent validation of execution reality.

## Adding yourself

If you use NTI in a product, service or research project, open a pull request adding a row under the
category that matches what you actually did, with a publicly verifiable link. Adopters may be
organisations or individuals; entries without a reachable public link are removed. The maintainer
will not add you, and will not describe your work in terms you have not agreed to.

Not sure which category applies? Read
[the evidence rule](docs/technical-evaluation-guide.md#8-evidence-required-before-claiming-an-adopter)
first, then [the adoption playbook](docs/adoption-playbook.md), which defines what each stage
requires before it can be claimed.
