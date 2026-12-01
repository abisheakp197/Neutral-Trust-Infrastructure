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

These obligations apply from **2 August 2026** for Annex III systems and
**2 August 2027** for systems covered by Article 6(1).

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

## 5. What this does not cover

Being precise here is what makes the rest credible:

- **No quality management system** (Art. 17), **no risk management file**
  (Art. 9), **no data governance** (Art. 10), **no Annex IV technical
  documentation**. NTI produces evidence; it does not author the file.
- **No conformity assessment and no notified body role.** Nothing here is a
  legal opinion.
- **Receipts record decisions, not effects.** A `deny` receipt is evidence that
  an action was refused. It is not evidence that the action did not happen
  anyway.
- **Post-quantum signatures are not required by the regulation.** ML-DSA-87 is a
  hedge against a future verification failure, not a compliance requirement.
  Ed25519 would satisfy Article 15 today; the receipts would not survive the
  migration.

## 6. The sentence to use with a customer

> We do not make you compliant. We make your Article 12 logs verifiable by your
> auditor without trusting us.

Everything in this document exists to support that one claim, and to stop anyone
from stretching it further.
