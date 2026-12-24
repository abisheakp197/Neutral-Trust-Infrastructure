# Limitations and assumptions

What this package does not establish, written so that a reader can check each
line rather than take it on trust.

## State of each property

| Property | State | Where |
| --- | --- | --- |
| Receipts verify without the signer's code | established | `VERIFICATION.md` step 2 |
| Tampering is caught by cryptography | established | step 4 |
| A second implementation agrees | established | step 5 |
| Every requested URL is accounted for under a signature | established for this bundle | step 4d |
| The recorder works over real HTTP | established against a local server | step 7 |
| A run against the live Firecrawl API | not established: no key here | below |
| Provider-signed receipts | not implemented | below |
| The request set was the user's | not checkable | below |
| Revocation, anchoring, external time | not implemented | below |

## Not supported by this package

**Provider-signed receipts.** Every receipt here is signed by the caller. A
provider-signed receipt would say "this is what I served", and would need
Firecrawl to run a signer. Nothing in this package does that, and no wording in it
suggests otherwise.

**The request set's honesty.** The commitment is complete *with respect to the
URLs the signer chose to commit to*. A recorder that drops a URL before signing
produces a bundle that verifies perfectly. Only comparing the commitment against
an independently known request list (a user's job spec, an upstream queue entry)
closes that gap, and that list is not in the bundle.

**Crawl-level coverage across runs.** One commitment covers one request set. Two
bundles say nothing jointly about a site, and nothing here deduplicates pages
across crawls.

**Revocation.** A receipt can carry `revoked_at`, and the bundle sets it to
`null`. Nothing here operates a revocation feed, and no verifier state is
consulted, so a receipt remains `PASS` after the key it names is retired. Revoking
a key means distributing a new trust store, out of band.

**Anchoring and clearing.** The `nti.wimse.interop/2` profile has no anchor slot;
the bundle uses it. `nti-verify-ts` reports `anchor: null` and `clearing: null`
for these receipts. Transparency-log inclusion and single-use clearing are
revision-3 features and are not exercised here.

**External time.** `recorded_at` and `issued_at` are the signer's clock. The
verifier bounds their ordering and the freshness window; it cannot bound them
against a timestamp authority, because no timestamp is obtained.

**Content truth.** A receipt binds bytes. A crawler that returns a wrong, stale or
injected page produces a receipt that verifies.

**Live Firecrawl evidence.** `record_firecrawl.py` has been run against a local
server that answers `POST /v2/scrape`, not against `api.firecrawl.dev`: there is
no key in this repository, and the recorder refuses a remote endpoint without one.
So the HTTP path, the signing, the failure handling and the completeness check are
exercised; the claim "this is what Firecrawl returned" is not made anywhere,
because it has not been observed.

**A published npm package.** `nti-verify-ts` is installed from this repository
(`npm install github:abisheakp197/Neutral-Trust-Infrastructure#main`), not from
the npm registry. An `npm i nti-verify` today would fetch a different package with
that name.

## The older JavaScript verifier does not cover this profile

`interop/second-implementation/` verifies the base `nti.receipt.pq/4` and `/5`
profiles. Given a receipt under `nti.wimse.interop/2` it returns `INCONCLUSIVE`
with `receipt is missing observed_status`, because the WIMSE profile renames that
block to `receiver_observation`. That is that verifier's coverage, not a defect in
this bundle. The verifier that does cover the profile is `packages/nti-verify-ts`,
and step 5 of `VERIFICATION.md` runs it.

Two verifiers is also why "independent" is a claim worth being precise about: the
signature is checked by `dilithium-py` while it was produced by `ube-foundation`,
and canonicalisation is reimplemented in TypeScript. What is *not* independent is
`verify_bundle.py`'s own file-hash and completeness logic, which is this
repository's code — a reader who distrusts it should check the commitment by hand,
which is possible because it is a plain JSON document.

## Assumptions this package makes

* **Python 3.9+** for the harness, **Node 23+** for step 5. Without Node, step 5
  is skipped and the parity tests skip with it.
* **`nti-conformance==0.5.1` is on PyPI.** Once installed, verification makes no
  network call.
* **The upstream route shape** for the recorder is `POST /v2/scrape` returning a
  JSON object with `success`, and page fields under `data` — `markdown`,
  `metadata.scrapeId`, `metadata.statusCode`. The parser is deliberately tolerant:
  it accepts `data` as an object or absent, `markdown` or `content`, and
  `metadata.scrapeId`, `scrapeId` or `id` for the identifier, falling back to a
  digest of the URL when none is present. Those field names are this repository's
  reading of the documented API and have not been checked against a live response.
  A different shape would not break the evidence — the receipt commits whatever
  bytes arrived — but it would change which identifier ends up in the receipt.
* **The response body is committed whole.** A recorded page file is the endpoint's
  JSON, so it can contain fields the evaluation does not otherwise use. That is
  intentional: the digest then covers the response, not a subset chosen by this
  script.
* **A failed URL is evidence too.** A URL that errors produces no receipt; it is
  recorded in the commitment with its error, and its absence from `receipts/` is
  then explainable rather than suspicious.

## What would have to change for a real workflow

1. **A signer on the serving side**, if the claim needs to be about what Firecrawl
   served rather than what a client received. That is the largest change, and it
   is not in the client's gift.
2. **Key distribution and pinning.** The verifier trusts the key it is handed. A
   real deployment needs a published key, a rotation story, and a decision about
   trust-on-first-use.
3. **A revocation feed**, if a receipt must stop verifying when a key is retired.
4. **An anchor**, if two parties must agree that a receipt existed at a time
   without trusting either clock.
5. **An independently known request list**, if completeness must be checked
   against the user's intent rather than the signer's commitment.
6. **A retention decision.** Every response is stored to be verifiable later. The
   bundle in this directory is 8 small files; a real crawl is not.

## Claims this package does not make

It does not claim that Firecrawl has adopted, integrated, evaluated or endorsed
NTI. It does not claim that NTI is a standard, that it is certified, or that it is
production-ready. It
does not claim that a live Firecrawl run has happened. It does not claim that a
receipt proves a page was retrieved, or that its content is true, or that a crawl
was complete beyond the URLs one signer committed to.
