# Auditor outreach list

Generated 2026-12-02. Every address below was read off a public page on that date;
nothing is guessed. Where a firm publishes only a form, the row says **form only** —
do not invent an address for it.

## Finding first: there are no AI Act notified bodies yet

The official register has **zero** active entries for the AI Act:

- NANDO, search by legislation, Regulation (EU) 2024/1689, status Active → **Search results (0)**
  <https://webgate.ec.europa.eu/single-market-compliance-space/notified-bodies/notified-body-list?filter=legislationId:168380,notificationStatusId:1>
- The register's own RSS feed for the same legislation is an empty channel (200, no items)
  <https://api.tech.ec.europa.eu/nando-prod/files?repo=nando&name=Regulation+%28EU%29+2024%2F1689.xml&group=RSS>

Consequence: there is nobody to email in the AI Act notified-body tier today. The
reachable assessors are the bodies already auditing AI under ISO/IEC 42001, the
accreditation bodies that will designate the notified bodies, and the national
points of contact. Re-check NANDO monthly — the first designations will be worth
a personal email within a day of appearing.

## Tier 1 — bodies already auditing AI (start here)

| Organisation | Contact person (public) | Email | Verify URL | Notes |
|---|---|---|---|---|
| Schellman | Danny Manimbo, Managing Principal, AI & ISO practices; Joe Sigman, Manager, AI Assessments & ISO Certification Services | danny.manimbo@schellman.com (personal, published); rfp@schellman.com (intake) | <https://www.nysenate.gov/sites/default/files/admin/structure/media/manage/filefile/a/2026-01/danny-manimbo-schellman-testimony_0.pdf> | First ANAB-accredited ISO 42001 certification body. Direct line 866.254.0000 x156. Address printed in his NY Senate testimony, Jan 2026 |
| BSI | — | inquiry.msamericas@bsigroup.com; consulting@bsigroup.com | <https://www.bsigroup.com/en-US/contact-us/> | First UKAS-accredited ISO 42001 body; states 100+ ISO 42001 clients |
| TÜV SÜD | Ali Behbahani, Global Product Line Manager, Cybersecurity & AI Certification | info-us@tuvsud.com | <https://www.tuvsud.com/en/services/management-system-certification/iso-iec-42001> | Publishes a named AI certification product lead |
| Prescient Assurance | — | saleshelp@prescientassurance.com | <https://www.prescientassurance.com/> | US, SOC 2 and ISO; small enough to answer |
| A-LIGN | — | form only | <https://www.a-lign.com/articles/iso-42001-buyers-guide> | Publishes an "questions to ask an ISO 42001 auditor" guide — they think about assessment criteria |
| BARR Advisory | — | form only | <https://www.barradvisory.com/> | US, cloud/GRC |
| DNV | — | form only | <https://www.dnv.com/assurance/Management-Systems/iso-42001-ai-management/certification-steps> | Publishes the full certification-step sequence |
| DEKRA | — | form only | <https://www.dekra.com/en/artificial-intelligence/> | |
| Bureau Veritas | — | form only | <https://www.bureauveritas.com/> | |
| SGS | — | form only | <https://www.sgs.com/> | |
| Intertek | — | form only | <https://www.intertek.com/> | |
| Lloyd's Register | — | form only | <https://www.lr.org/> | |
| TÜV Rheinland | — | form only | <https://www.tuv.com/> | |

## Tier 2 — accreditation and notifying authorities

These decide who becomes a notified body, so they know the pipeline before it is public.

| Organisation | Country | Email | Verify URL |
|---|---|---|---|
| DAkkS | Germany | form only | <https://www.dakks.de/en/contact.html> |
| COFRAC | France | form only | <https://www.cofrac.fr/en/contact> |
| UKAS | United Kingdom | info@ukas.com (site footer — confirm on first reply) | <https://www.ukas.com/> |
| ANAB | United States | form only | <https://www.anab.org/> |

## Tier 3 — national single points of contact

Published by the Commission, updated continuously:
<https://digital-strategy.ec.europa.eu/en/policies/market-surveillance-authorities-under-ai-act>

Example entry: Germany's SPoC, Bundesnetzagentur —
<https://www.bundesnetzagentur.de/EN/Areas/Digitalisation/AI/16_SPoC/start.html>

Rules for this tier: institutional address only, factual, one page maximum, never
a second email.

## Tier 4 — notified bodies under adjacent legislation

Bodies already notified under machinery (2023/1230), medical devices (2017/745) or
radio equipment (2014/53) are the ones most likely to extend scope to the AI Act.
Find them in NANDO by legislation, not by guessing:

<https://webgate.ec.europa.eu/single-market-compliance-space/notified-bodies/by-legislation>

Do not state a body's four-digit number unless you read it in NANDO that day.

## Cadence

| Day | Action |
|---|---|
| 1 | 10 emails, Tier 1 only, individually |
| 2–5 | 10 more, never a follow-up before day 7 |
| 7 | One follow-up to non-responders: the same question, one line |
| 14 | Tier 2 and Tier 3 |
| Monthly | Re-check NANDO; email any new AI Act notified body within a day |

Track three columns only: sent, replied, forwarded. A "forwarded" is worth ten replies.

## The IAPP Connect post

Post in the AI Governance group. Question, not announcement.

**Title:** Article 12 logs: do you accept operator-signed records, or do you need an external anchor?

> When you review Article 12 record-keeping for a high-risk system, what do you
> actually accept as evidence?
>
> The reason I ask: a signed, Merkle-rooted receipt per decision closes the
> "the operator could have edited the log" problem — each receipt verifies
> offline with only the issuer's public key, and the timestamp sits inside the
> signature. It does not close two others: the operator could have chosen not to
> log an action at all, and the operator still controls the clock.
>
> Two questions for people who assess these files:
>
> 1. Is tamper-evidence against the operator's own log enough, or do you require
>    anchoring to something the deployer cannot write — a third-party timestamp,
>    an external witness, an escrowed root?
> 2. If anchoring is required, which mechanism do you accept in practice today —
>    RFC 3161 TSA, a transparency log, a notarised archive?
>
> Nothing is for sale here. I want to know what an assessor signs off on. The
> pack is public if it is useful for making the question concrete:
> <https://abisheakp197.github.io/Neutral-Trust-Infrastructure/eu-article-12/>
>
> "It depends — here is how" is a good answer.

## Follow-up email, if an auditor says anchoring is required

**Subject:** Re: Article 12 evidence — anchoring

> Thank you — that is the answer I was hoping for, and it tells me what to build.
>
> What the pack already gives you: one signed receipt per decision with
> `recorded_at` inside the signature; a Merkle root per report, so the file cannot
> be edited without detection; verification offline with only the issuer's public
> key.
>
> What it does not give you, and what I am adding next: the root anchored outside
> the operator's control, so "we logged everything" stops being a claim only the
> operator can make.
>
> Two options, and I would rather build the one you would actually accept:
>
> (a) an RFC 3161 timestamp from a qualified TSA over the report root — standard,
> cheap, already understood in assessment;
> (b) periodic publication of the root to an append-only log the deployer cannot
> rewrite.
>
> Which would you accept, and is there a TSA or log your clients already use?
>
> If useful, I will send a two-page note showing exactly what you would check, in
> the order you would check it. And if you have a client preparing an Annex III
> file, I will produce the pack from their export at no cost — one real file is
> worth more to me than ten opinions.
