# NTI × Browserbase — reference integration

A reference implementation showing how Neutral Trust Infrastructure (NTI) binds
**browser-agent execution evidence**, **agent identity**, **delegated authority**
and **available execution evidence** into independently verifiable execution
receipts.

> **Honest boundary.** This repository has **no Browserbase API credentials, no
> Browserbase account, and no Browserbase session**. Every browser evidence item
> in this example is **synthetic** and says so. No Browserbase API call was made.
> This is not produced by Browserbase. The receipt signature is from the local NTI
> reference harness, not from Browserbase.

The integration is built so a real Browserbase adapter can be added later without
changing the receipt format, the verification path or the receiver. The future
adapter contract is in [`browserbase_contract.py`](browserbase_contract.py) and
[`EVIDENCE-MAPPING.md`](EVIDENCE-MAPPING.md). It refuses every live call until
real credentials and validated API access exist.

## Why this exists

Signing synthetic browser logs would be a weak trick. This example shows where
the value actually sits: the receipt binds the evidence digest to the agent's
identity, a signed delegation and a signed approval, and a **separate receiver**
reaches its own verdict with its own trust policy. The receiver catches:

* valid evidence → `PASS` (reliance `ACCEPT_EVIDENCE_ONLY`)
* modified evidence → `FAIL` (even when the attacker updates declared digests)
* missing evidence → `INCONCLUSIVE`, never `PASS` (reliance `HOLD`)
* invalid signature → `FAIL`
* identity mismatch → `FAIL` at the `identity` layer
* delegation mismatch → `FAIL` at the `delegation` layer
* expired authority → `FAIL` at `delegation_scope` and `authorization`
* revoked authority → `FAIL` at the receiver's `authority_revocation` policy layer

## Status

| State | What it covers |
| --- | --- |
| **Implemented** | Deterministic synthetic browser evidence producer; NTI adapter (`nti.receipt.pq/4`, ML-DSA-87) reusing `nti_domain.receipts.build`; signed `nti.delegation/2` and Ed25519 action authorisation; portable `nti.evidence.bundle/1` export; independent receiver with its own policy and replay memory; future Browserbase adapter contract; all six documents and tests. |
| **Tested** | 26 integration tests (no Browserbase credentials, no network); all eight receiver scenarios; adapter reuse of existing receipt builder; nti-conformance accepting the produced receipt; receiver run from a copied export without producer state; secret scan. Existing package tests and TypeScript parity are covered in the repository verification run recorded in the final report. |
| **Synthetic** | All browser evidence: session id `synthetic-session-0001`, four synthetic events, synthetic page content, synthetic identity, synthetic delegation and synthetic approval. Every evidence object carries `synthetic: true` and provenance `provider: none`. |
| **Proposed** | Browserbase Session metadata → evidence mapping; Session Logs (CDP events) → normalized events; acquisition boundary; error handling; unsupported capability list. No live behaviour is claimed. |
| **Not yet validated** | Anything against real Browserbase responses: session metadata, log shapes, pagination, rate limits, auth failures, non-`COMPLETED` sessions, replay API, DOM/title extraction from logs, and provider-attested evidence (Browserbase does not sign NTI receipts). |

## At a glance

| | |
| --- | --- |
| **Participants** | Synthetic planner agent (`agent:browser-task-planner@org:nti-reference-harness`), synthetic browser runner (`agent:browser-runner@org:nti-reference-harness`), synthetic approver (`org:nti-reference-harness:task-approver`), and an independent receiver acting for another organisation. |
| **Trust boundary** | Planner signs the delegation (ML-DSA-87); approver signs one exact action (Ed25519); runner signs the receipt (ML-DSA-87); receiver pins its own trust anchors, expected identity, expected effect and replay memory. |
| **Evidence producer** | `synthetic_producer.py` + `produce.py` + `nti_adapter.py`. |
| **Evidence receiver** | `receiver.py`, which does not import producer code. |
| **Verification** | `nti_domain.verify` calls `nti-conformance` as a separate process, then adds delegation, identity, evidence, receiver-policy and revocation layers. |
| **Expected outcomes** | `PASS`: valid. `INCONCLUSIVE`: missing evidence. `FAIL`: modified evidence, invalid signature, identity mismatch, delegation mismatch, expired authority, revoked authority. |
| **Real-workflow analogue** | A browser agent performs one authorised observation task; the operator later shows a third party what was observed, under whose authority, without the third party trusting the operator's database. |

## Quick start

From the repository root:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install ube-foundation==0.5.1 cryptography pytest
.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain

cd examples/integrations/browserbase
../../../.venv/bin/python demo.py
```

`demo.py` runs all eight scenarios through `receiver.py` in separate processes
and prints `all cases behaved as expected`. Full commands and real output are in
[`QUICKSTART.md`](QUICKSTART.md).

## Architecture

```mermaid
flowchart LR
    subgraph Producer["Producer (synthetic; no Browserbase call)"]
        SP[synthetic_producer.py<br/>synthetic evidence + identity + delegation] --> EV[nti.browser-evidence/1]
        DEL[nti.delegation/2<br/>signed by planner] --> AD
        AUTH[action authorization<br/>signed by approver] --> AD
        EV --> AD[nti_adapter.py<br/>validate + digest]
        AD --> RB[existing nti_domain.receipts.build<br/>-> nti_receipt.build_v4 ML-DSA-87]
        RB --> RCPT[nti.receipt.pq/4]
        RCPT --> BND[nti.evidence.bundle/1]
        EV --> BND
        DEL --> BND
        AUTH --> BND
    end
    subgraph Receiver["Independent receiver (own policy; no producer state)"]
        BND --> RCV[receiver.py]
        POL[receiver policy:<br/>trust anchors, expected identity/effect, revocation] --> RCV
        RCV --> VD[nti_domain.verify -> nti-conformance]
        VD --> LAYERS[layers: issuer_trust, integrity, authority, authorization,<br/>delegation, identity, evidence, revocation, replay]
        LAYERS --> VERDICT[PASS / FAIL / INCONCLUSIVE]
        VERDICT --> REL[reliance: ACCEPT_EVIDENCE_ONLY / HOLD / REFUSE]
    end
```

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the separated concerns and layer
semantics.

## What the receipt commits to

| Field | Value in this example |
| --- | --- |
| `schema` | `nti.receipt.pq/4` |
| `action.actor` | `agent:browser-runner@org:nti-reference-harness` (synthetic) |
| `action.capability_id` | `browser:observe` |
| `action.capability_token_ref` | `dlg-browserbase-synthetic-0001` |
| `action.payload_hash` | digests the authorised task effect |
| `observed_status.response_digest` | digests the whole normalized browser evidence bundle |
| `diagnostics.evidence.provenance` | preserved inside the signature; declares `data_origin: synthetic`, `provider: none` |
| `merkle_root` | commits to action, decision, observation, receipt identity |
| `signature` | ML-DSA-87 over the canonical receipt body |

A digest binds evidence bytes. It **does not prove** that Browserbase produced
them, that a real browser ran, or that the page content is true. See
[`LIMITATIONS.md`](LIMITATIONS.md).

## Files

| File | Role |
| --- | --- |
| `synthetic_producer.py` | Deterministic synthetic browser evidence, identity and unsigned delegation. |
| `nti_adapter.py` | Validates evidence, recomputes digests, binds identity/delegation, calls existing NTI receipt generation. |
| `produce.py` | Signs synthetic delegation/approval, builds receipt and export bundle, publishes public keys. |
| `make_receiver_policy.py` | Receiver-side script that writes the receiver's own trust policy from published public keys. |
| `receiver.py` | Independent receiver: verifies export with existing NTI checks plus receiver layers and reliance decision. |
| `browserbase_contract.py` | Future real Browserbase adapter contract; refuses live calls without credentials. |
| `demo.py` | Runs all eight cases and compares with `cases.json`. |
| `test_browserbase_integration.py` | 26 tests covering producer, adapter, receiver, contract and hygiene. |
| `cases.json` | Pinned expected verdicts, exit codes and reliance decisions. |
| `fixtures/synthetic-evidence.json` | Frozen deterministic synthetic evidence fixture. |
| `fixtures/MANIFEST.sha256` | SHA-256 manifest of the frozen fixture. |
| `common.py` | Producer-side key helpers (the receiver does not import it). |
| `INTRODUCTION.md` | Why browser execution, authority and portable verification are different concerns. |
| `QUICKSTART.md` | Exact commands and real output; no Browserbase credentials needed. |
| `ARCHITECTURE.md` | Components, trust boundaries, receipt fields, layer semantics. |
| `EVIDENCE-MAPPING.md` | Evidence fields, digest and NTI mapping, confirmed Browserbase interfaces, future adapter mapping. |
| `LIMITATIONS.md` | What is not done, what requires Browserbase access, and what is not yet validated. |

Generated files live under `run/` and are gitignored. Private demonstration keys
are created there with mode `0600`; they are not committed and not exported.
