# NTI and the EU AI Act: what a receipt proves

**Status:** Draft for review
**Scope:** Regulation (EU) 2024/1689, Articles 12, 14, 15, 19, 26(6), 72
**Audience:** deployers and providers of high-risk AI systems, and their auditors

---

This document says exactly which obligations a signed decision receipt helps
with, and which it does not. It is written to be read by an auditor, not a
buyer.

## 1. The obligation

Article 12(1) requires that high-risk AI systems "technically allow for the
automatic recording of events ('logs') over the lifetime of the system".
Article 12(2) requires that logging enable the recording of events relevant for:

- identifying situations that may result in the system presenting a risk;
- facilitating post-market monitoring under Article 72;
- monitoring the operation of the system under Article 26(5).

Articles 19 and 26(6) require the logs to be kept for at least six months.
Article 15 requires accuracy, robustness and cybersecurity.

These obligations apply from **2 August 2026** for Annex III systems, and
that date has passed: a deployer of an Annex III high-risk system needs
Article 12 evidence now, not in a future release. Systems covered by
Article 6(1) follow on **2 August 2027**.

## 2. What is hard about it

A log file says nothing about itself. When an auditor asks "was this action
permitted, under which policy, and by whom", the answer today is a text file
that the operator supplied and could have edited. Article 12 requires the system
to be *technically capable* of recording. The enterprise then has to *show* that
the recording is what it claims to be.

That gap — between "we log" and "here is a log you can check" — is where
Article 12 work stalls.

## 3. What NTI adds

One signed receipt per decision:

- ML-DSA-87 signature over a body that names the decision;
- a Merkle root over four leaves (request, engine input, engine answer,
  decision), so a receipt for one decision cannot be presented as a receipt for
  another;
- verification by a third party holding only the issuer's public key, offline.

The property is **tamper-evidence**, not tamper-proofness. A receipt proves a
decision was made and was not altered afterwards. It does not prevent an
operator from choosing not to record an action at all — that is a control
question, not a cryptographic one.

## 4. Mapping

| Obligation | NTI mechanism | Artifact handed to the auditor |
| --- | --- | --- |
| Art. 12(1) automatic recording | one receipt written per decision by the engine | receipt JSONL file |
| Art. 12(2)(a) risk situations | verdict `deny` / `abstain` recorded with the policy that produced it | receipt export filtered on verdict |
| Art. 12(2)(b) post-market monitoring | any receipt re-verifiable later from the public key alone | verification report per period |
| Art. 12(2)(c) operation monitoring | `decision_id` and `correlation_id` on every receipt | coverage statement: decisions recorded vs. actions observed |
| Art. 19 / 26(6) retention | append-only JSONL, Merkle-chained | archive manifest with root and count |
| Art. 15 integrity | ML-DSA-87 signature over a Merkle root | signature verification output |

## 5. The evidence pack

The mapping table is a claim until someone hands an auditor a file. That file is
produced by `integrations/agentic-datacenter/nti_report.py`, which takes the
receipts written over a period and reports what it verified:

```bash
python nti_report.py receipts.jsonl --key-file issuer-public.hex \
    --observed 6 --from 2026-11-01 --to 2026-11-30 \
    --out report.json --sign-key issuer-key.json
```

```
window     2026-11-01 .. 2026-11-30  (operator)
issuer     sha256:c1b85e9a1313aa34b5bfa331a5860f74757b757437cb2ec9c4ffda620dc0d75d
receipts   5  verified 5  failed 0
verdicts   ALLOW=3, DENY=2
root       17463e6ea45464778711b1a03f004900ca74f4dcee3fd8f1687076324da81da2
coverage   5 recorded / 6 observed  (operator)
signature  sha256:c1b85e9a1313aa34b5bfa331a5860f74757b757437cb2ec9c4ffda620dc0d75d
```

What each line answers:

- **receipts** — how many were in the file, how many verified, how many did not.
  A failed receipt is named by index with the reason; it is never dropped.
- **verdicts** — the split between permitted and refused decisions.
- **root** — one Merkle root over the order and content of every receipt root,
  so the pack covers this file and no other.
- **coverage** — receipts recorded against actions the operator observed. The
  tool does not observe the system; it states whose count it is using.
- **signature** — the report itself is signed, so the summary can be checked the
  same way as the receipts it summarises.

Two limits are printed rather than papered over. The window is supplied by the
operator, because receipts do not yet carry a timestamp. Coverage is a
comparison against a count the operator supplies, not a measurement.

## 6. What this does not cover

Being precise here is what makes the rest credible:

- **No quality management system** (Art. 17), **no risk management file**
  (Art. 9), **no data governance** (Art. 10), **no Annex IV technical
  documentation**. NTI produces evidence; it does not author the file.
- **No conformity assessment and no notified body role.** Nothing here is a
  legal opinion.
- **Receipts record decisions, not effects.** A `deny` receipt is evidence that
  an action was refused. It is not evidence that the action did not happen
  anyway.
- **Receipts do not yet carry a timestamp.** The period a report covers is
  supplied by the operator, so the pack shows which decisions were
  recorded, not when each one happened. A receipt format that records
  the time inside the signed body is the next change this document
  needs; until then, pair the pack with the gateway's own clock.
- **Post-quantum signatures are not required by the regulation.** ML-DSA-87 is a
  hedge against a future verification failure, not a compliance requirement.
  Ed25519 would satisfy Article 15 today; the receipts would not survive the
  migration.

## 7. The sentence to use with a customer

> We do not make you compliant. We make your Article 12 logs verifiable by your
> auditor without trusting us.

Everything in this document exists to support that one claim, and to stop anyone
from stretching it further.
