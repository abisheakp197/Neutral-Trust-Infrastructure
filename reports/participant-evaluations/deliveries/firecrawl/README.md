# Firecrawl — what the evaluation package establishes, and what it does not

Prepared 2026-12-24 for Laura. Nothing here has been sent.

Laura forwarded NTI to the Firecrawl engineering team. There is **no request from Firecrawl** on
record in this repository, and this package does not pretend there is one. What exists is a
self-contained evaluation package her team can read and run without asking us anything:
`examples/firecrawl-evaluation/`.

## Read in this order

1. `REQUEST.md` — what was and was not asked.
2. `EVIDENCE-KINDS.md` — the four kinds of thing in the bundle, kept apart deliberately:
   recorder-signed evidence, provider-signed evidence, provider response bytes, recorder claims.
3. `RUN.md` — install, run, verify.
4. `EXPECTED_RESULTS.md` — what each step prints.
5. `LIMITATIONS.md` — the pins, the gaps, and the one thing code cannot establish.

## The one-paragraph summary

The package records two real responses from `POST /v2/scrape`, keeps the bytes unmodified behind
digests, and lets a verifier say whether the record is complete, whether the request set was signed
by the requester, and whether the key manifest chains to a trust anchor. **Every receipt in it is
signed by this repository's recorder, `org:local-recorder`. Firecrawl has not signed anything.**
That is the honest limit of it, and it is stated in the package's own `LIMITATIONS.md` before
anyone gets to the interesting parts.
