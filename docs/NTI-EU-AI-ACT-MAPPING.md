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

These obligations apply from **2 December 2027** for Annex III systems, and
from **2 August 2028** for systems covered by Article 6(1). Regulation (EU)
2026/1744, the Digital Omnibus on AI, moved both dates from 2 August 2026 and
2 August 2027 respectively; it entered into force on 27 July 2026.

The deferral removes the crisis, not the lead time. A notified-body engagement
plus the technical documentation of Annex IV runs 12 to 18 months, and notified
bodies are still being designated, so a deployer preparing an Annex III file
starts now rather than in 2027.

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
    --observed 6 --out report.json
```

```
window     2026-11-02T08:14:03Z .. 2026-11-27T16:22:30Z  (receipts)
issuer     sha256:fefce0212106b3065f8bffba1ab52279c5a718f40bdab88617df124aa48b755e
receipts   5  verified 5  failed 0
verdicts   ALLOW=3, DENY=2
root       17463e6ea45464778711b1a03f004900ca74f4dcee3fd8f1687076324da81da2
coverage   5 recorded / 6 observed  (operator)
```

That output is from the pack shipped in `docs/eu-article-12/`: `receipts.jsonl`,
`issuer-public-key.hex` and `report.json`. The report there is unsigned, because
the signing key stays with the operator; `--sign-key` adds the signature line.

What each line answers:

- **receipts** — how many were in the file, how many verified, how many did not.
  A failed receipt is named by index with the reason; it is never dropped.
- **verdicts** — the split between permitted and refused decisions.
- **root** — one Merkle root over the order and content of every receipt root,
  so the pack covers this file and no other.
- **coverage** — receipts recorded against actions the operator observed. The
  tool does not observe the system; it states whose count it is using.
- **signature** — when `--sign-key` is used, the report itself is signed, so the
  summary can be checked the same way as the receipts it summarises.

The window is read from the receipts themselves: `recorded_at` sits inside the
signed body of every schema v3 receipt, so the period cannot be widened or
narrowed after the fact without breaking the signature. Receipts written before
v3 carry no timestamp; they are counted, and the report says how many could not
be placed in time.

One limit is printed rather than papered over: coverage is a comparison against
a count the operator supplies, not a measurement by this tool. The tool does not
watch the system, and says so.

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
- **Schema v2 receipts carry no timestamp.** Version 3 puts `recorded_at`
  inside the signed body, so a period cannot be re-drawn after the fact. A
  receipt written before v3 is still verifiable, but it cannot be placed in
  time; the report counts those separately rather than guessing.
- **Post-quantum signatures are not required by the regulation.** ML-DSA-87 is a
  hedge against a future verification failure, not a compliance requirement.
  Ed25519 would satisfy Article 15 today; the receipts would not survive the
  migration.

## 7. The sentence to use with a customer

> We do not make you compliant. We make your Article 12 logs verifiable by your
> auditor without trusting us.

Everything in this document exists to support that one claim, and to stop anyone
from stretching it further.
