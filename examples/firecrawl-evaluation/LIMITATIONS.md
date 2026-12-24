# Limitations and assumptions

What this package does not establish, written so that a reader can check each line
rather than take it on trust.

## State of each property

| Property | State | Where |
| --- | --- | --- |
| Receipts verify without the signer's code | established | `VERIFICATION.md` step 2 |
| Tampering is caught by cryptography | established | step 4a–4c |
| A second implementation agrees | established | step 5 |
| Completeness under a signed commitment | established | step 4d |
| Request-set honesty | established when a separate requester signs the list; otherwise `SELF-DECLARED` or `NOT CLAIMED` | step 6a |
| Identity cannot be borrowed from another party | established | step 6b |
| Key rotation and revocation | established, against the manifest a verifier is given | step 6c |
| Provider-signed receipts | implemented and verified; no provider produces them | step 6b |
| The recorder works over real HTTP | established, local and live | step 7a, 7b |
| A run against the live API | recorded on 2026-12-24, unauthenticated, two URLs | step 7b |
| An npm package that installs and runs | established from a tarball; not on the registry | step 8 |
| Crawl-level coverage across runs | not implemented | below |
| Anchoring and clearing | not implemented for this profile | below |
| External time | not implemented | below |
| Content truth | out of scope by construction | below |

## Not supported by this package

**Provider-signed receipts.** Every receipt in both bundles is signed by a client.
The mechanism for a provider signature exists — `--signer-key`, plus the manifest
binding that makes the identity checkable — and a bundle recorded that way verifies
with `signer_id: org:provider-standin`. What does not exist is a provider holding a
key. No wording here suggests Firecrawl has signed anything.

**Request-set honesty without a requester.** The commitment is complete *with
respect to the URLs the recorder committed to*. A recorder that drops a URL before
signing produces a bundle that verifies perfectly — unless a different party signed
the list it was asked to fetch, which is why that document exists. When both
documents share a signer the verifier prints `SELF-DECLARED`; when there is no
request list it prints `NOT CLAIMED`. Neither is silence, and neither is a pass.

**Crawl-level coverage across runs.** One commitment covers one request set. Two
bundles say nothing jointly about a site, and nothing here deduplicates pages
across crawls.

**Revocation at verification time.** A `revoked` key fails every receipt that
names it, but only if the manifest the verifier reads says `revoked`. No feed is
consulted, so a verifier with an old manifest trusts an old world. Distributing a
new manifest is out of band.

**Anchoring and clearing.** The `nti.wimse.interop/2` profile has no anchor slot.
`nti-verify-ts` reports `anchor: null` and `clearing: null` for these receipts.
Transparency-log inclusion and single-use clearing are revision-3 features and are
not exercised here.

**External time.** `recorded_at` and `issued_at` are the signer's clock. The
verifier bounds their ordering and the freshness window (`issued_at - recorded_at
<= 300s` by default); beyond the window, or with the two out of order, the
authority layer answers `INCONCLUSIVE`, not `FAIL`. The live recorder also stores
the endpoint's `Date` header and the measured skew, which is evidence about the
clock, not proof of the time.

**Content truth.** A receipt binds bytes. A crawler that returns a wrong, stale or
injected page produces a receipt that verifies.

**Bytes versus canonical JSON.** Receipts commit `sha256(canonical_bytes(body))`,
not the raw bytes. Reformatting a stored response does not break its digest; it
breaks the file hash in the index. Changing a value breaks both. If byte-exact
provenance matters, the response file needs its own digest, which this bundle
records per file in the index and per receipt in the commitment.

**A published npm package.** `nti-verify` builds to `dist/`, packs, installs into a
clean project and verifies a real receipt. It is not on the registry: that needs an
npm account and a token. An `npm i nti-verify` today would fetch someone else's
package with that name.

**A live-source guarantee.** `live-run-20261224/` is a recording of two responses
on one day. It is evidence about that day. Re-running the recorder will produce
different identifiers and different signatures, and the endpoint may require a key
tomorrow.

## The two JavaScript entry points do different things

`packages/nti-verify-ts` implements `nti.wimse.interop/1-3` and is what step 5
runs. `interop/second-implementation/` verifies the base `nti.receipt.pq/4` and
`/5` profiles; given a receipt under `nti.wimse.interop/2` it answers
`INCONCLUSIVE` with `receipt is missing observed_status`, because the WIMSE profile
renames that block to `receiver_observation`. That is coverage, not a defect.

"Independent" deserves precision: the signature is checked by `dilithium-py` when
the signer used `ube-foundation`, and canonicalisation and the Merkle root are
reimplemented in TypeScript. What is *not* independent is `verify_bundle.py`'s own
file-hash, completeness and request-set logic, which is this repository's code. A
reader who distrusts it can check the commitment and request list by hand: they are
plain JSON, and the digests are SHA-256 over the canonical form.

## Assumptions this package makes

* **Python 3.9+** for the harness, **Node 20+** for steps 5 and 8. Without Node,
  those steps and their tests skip.
* **`nti-conformance==0.5.1` is on PyPI.** Once installed, verification makes no
  network call. Note which code that is: the wheel uploaded on 2026-12-23 does not
  match the repository tag `v0.5.1` (it carries the layered-verdict rewrite from a
  later commit), and it predates `--expected-payload-hash`. A reader who needs the
  authorised-effect comparison has to run the source tree; this is recorded in
  `reports/participant-evaluations/reht/REPRODUCTION.md`, section 3.
* **The route shape** is `POST /v2/scrape` returning a JSON object with `success`,
  and page fields under `data` — `markdown`, `metadata.scrapeId`,
  `metadata.statusCode`. The parser is tolerant: `data` as an object or absent,
  `markdown` or `content`, `metadata.scrapeId`, `scrapeId` or `id` for the
  identifier, falling back to a digest of the URL. The live run confirmed those
  field names on 2026-12-24; a shape change would not break the evidence — the
  receipt commits whatever bytes arrived — but it would change which identifier
  ends up in the receipt.
* **`success: true` was not a 2xx signal in the one run recorded here.** In
  `live-run-20261224`, the body for one URL carried `success: true` with
  `metadata.statusCode: 404`. That is a single response, on one date, and says
  nothing about how the service labels failures in general. The recorder commits
  the status code and counts non-2xx separately, so a caller that wants to treat
  those as failures has the evidence to do so.
* **The transport-level HTTP status is not recorded.** The bundle stores the
  response bytes and, inside them, `metadata.statusCode`. A reader who needs the
  HTTP status of the call itself cannot get it from the receipt; the recorder's own
  rule, that it refuses a transport status of 400 or above, is the only basis for
  saying the live run's transport status was below 400.
* **Provider output is not provider-signed evidence.** The page files are the API's
  bytes, committed unmodified; the receipts, commitment, request list and key
  manifest are signed by `org:local-recorder`. No provider key signs anything here,
  so nothing in a bundle asserts that the provider's answer was correct.
* **The response body is committed whole.** A recorded page file is the endpoint's
  JSON, so it contains fields the evaluation does not otherwise use, and those
  fields are covered by the digest.
* **A failed URL is evidence too.** A URL that errors produces no receipt; the
  commitment records its error, so its absence from `receipts/` is explainable.
* **`--allow-unauthenticated` is an operator's assertion.** It says "this endpoint
  answers without a key, and I am recording that no key was sent". The bundle then
  carries `authenticated: false` forever.

## What would have to change for a real workflow

1. **A signer on the serving side**, if the claim must be about what the provider
   served. The client-side code is done; the key is the provider's to hold.
2. **Root key distribution.** The sample ships its root so the walkthrough runs
   unattended and says so. Production needs a published key, a rotation plan and a
   decision about trust-on-first-use.
3. **A revocation feed**, if a receipt must stop verifying when a key retires.
4. **An anchor**, if two parties must agree a receipt existed at a time without
   trusting either clock.
5. **An independently known request list**, if completeness must be checked against
   a user's intent rather than a signed job spec. The request list is that, when
   the requester is a different party from the recorder.
6. **A retention decision.** Every response is stored to be verifiable later. The
   bundles here are 13 and 14 small files; a real crawl is not.

## Where the receipt and the run disagree

A bundle records what a recorder saw. Sometimes what it saw disagrees with itself,
and the package's rule is that the disagreement is reported, not smoothed:

1. **A body that says both.** In `live-run-20261224/`, one response carried
   `success: true` in the body together with `metadata.statusCode: 404`. The
   recorder commits `metadata.statusCode`; the verifier never reads `success`; the
   bundle therefore reports a 404 page. That is one observation on one day and not
   a claim about how the service reports failures in general.
2. **The transport status is not in the bundle.** The HTTP status of the call
   itself is not recorded, so a bundle cannot confirm or refute a statement about
   it. Step 3 of `VERIFICATION.md` says the same in the place it matters.
3. **The receipt binds bytes, so it cannot disagree with the provider about
   truth.** If the provider returns a wrong page, the receipt verifies. The only
   party positioned to contradict a recorder is a different party who signed the
   request list — `SELF-DECLARED` and `NOT CLAIMED` exist to say when there is no
   such party.

Where a written account and `verify_bundle.py` disagree, the evaluator's output is
what this package stands behind. A prose summary is a convenience for a reader; it
is not evidence, and it is not the verdict.

## Claims this package does not make

It does not claim that Firecrawl has adopted, integrated, evaluated or endorsed
NTI. It does not claim that NTI is a standard, that it is certified, or that it is
production-ready. It does not claim that a receipt proves content is true, or that
a crawl was complete beyond the URLs one signer committed to, or that an
unauthenticated endpoint will answer tomorrow.
