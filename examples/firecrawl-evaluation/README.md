# Firecrawl evaluation package

A reproducible bundle that lets an engineer answer one question in a few minutes:
**does an NTI receipt add anything to the logs a crawl already produces?**

Firecrawl has not adopted, integrated or endorsed NTI, and this package is not a
claim that it should. It contains two bundles: a synthetic one, and one recorded
from `https://api.firecrawl.dev/v2/scrape` on 2026-12-24 — two real responses,
recorded by this repository's recorder, signed by this repository's key, not by
Firecrawl.

## What is established, and what is not

| Property | State | Evidence |
| --- | --- | --- |
| Independent TypeScript verification for WIMSE /1–3 | **established** | `VERIFICATION.md` step 5, `test_typescript_verifier_agrees_*`, and the npm tarball in step 8 |
| Tamper detection across both verifiers | **established** | step 4; both verifiers report the same recomputed root on the same edit |
| Bundle completeness against a signed request commitment | **established** | step 4d, `test_dropped_page_fails_even_when_the_manifest_is_rewritten` |
| Request-set honesty | **established when a separate requester signs the list**; `SELF-DECLARED` when one party signs both; `NOT CLAIMED` when there is no list | step 6, `test_a_url_the_requester_asked_for_cannot_vanish_from_the_commitment` |
| Firecrawl-compatible recorder | **established against a local server and against the live API** | step 7, and `live-run-20261224/` |
| Actual run against the Firecrawl API | **recorded and verifiable**: 2 real responses, 2026-12-24, unauthenticated | step 7b, `live-run-20261224/README.md` |
| Provider-signed execution evidence | **implemented and verified; no provider produces it** | step 6b, `test_provider_signed_bundle_verifies_as_the_provider` |
| Published npm package | **packs, installs and verifies from a tarball**; not on the registry | step 8, `test/package.test.ts` |
| Key distribution | **manifest with identity binding, validity windows and revocation** | step 6c, `test_a_caller_cannot_use_another_party_s_identity` |

The rows that carry a qualifier say exactly where they stop:

* **Provider-signed** — the shape works end to end, and a verifier rejects a
  receipt that names a party whose key did not sign it. What is missing is the
  party: Firecrawl would have to hold a key and run the recorder. Nothing here can
  manufacture that.
* **Published npm package** — `npm pack`, `npm install <tarball>` and
  `npx nti-verify` all work against a live receipt. Uploading to the registry
  needs an npm account and token, which this repository does not have.
* **Key distribution** — the manifest, rotation and revocation are real and
  tested. Publishing the root key somewhere a reader already trusts is an
  operational act, not code; the sample ships its root key so the walkthrough runs
  unattended, and prints that it did.

### Whose statement is whose

Two kinds of statement live in these bundles and they are not interchangeable.

* **Provider output.** A recorded page file is the bytes the Firecrawl API
  returned, kept unmodified and covered by a digest. Those bytes are Firecrawl's
  statements about a page. Nothing here validates them, and no Firecrawl key signs
  them.
* **Recorder evidence.** The receipts, the commitment, the request list and the key
  manifest are NTI documents signed by `org:local-recorder`, this repository's
  harness. They attest that this client captured those bytes at that time, for that
  request set. They do not attest that the provider's answer was accurate.

A verifier here checks integrity of capture, and nothing more. It cannot upgrade a
provider's HTTP response into provider-signed evidence, and it does not try.

## Files

| File | What it is |
| --- | --- |
| `README.md` | this page: the five-minute path |
| `WORKFLOW.md` | the two-party workflow being proposed, and where the evidence stops |
| `VERIFICATION.md` | receiver-side setup, exact commands, expected output, verdict meanings |
| `FIRECRAWL_ENGINEERING_REQUEST.md` | what we are asking the engineering team for, now with findings from the live run |
| `LIMITATIONS.md` | what this does not support, and the assumptions it makes |
| `sample-bundle/` | synthetic: 2 page receipts, 1 commitment receipt, a signed request list, a key manifest, 2 responses, 1 negative control |
| `live-run-20261224/` | recorded: 2 real responses from `api.firecrawl.dev`, same layout |
| `make_bundle.py` | generates the synthetic bundle with fresh keys (needs `ube-foundation`) |
| `record_firecrawl.py` | records scrape calls into the same layout, as caller or as provider |
| `verify_bundle.py` | file hashes, receipts, completeness, request set, key manifest |
| `keyring.py` | builds and signs the `nti.key-manifest/1` document |
| `test_firecrawl_evaluation.py` | keeps the claims on these pages true in CI (49 tests) |

Each bundle's `manifest.json` says what it is, in its own words: `data_origin` is
`synthetic` or `recorded`, and `what_this_is_not` states that the receipts are not
provider-signed and do not prove content is true.

## Five minutes

Verification needs one dependency and no code from this repository — only the
bundle files:

```console
$ python3 -m venv .venv && . .venv/bin/activate
$ pip install nti-conformance==0.5.1
```

Verify the recorded bundle, which is the one that came from a real endpoint:

```console
$ python verify_bundle.py --bundle live-run-20261224
```

```
bundle      : live-run-20261224
data origin : recorded (recorded from an endpoint; signed by the identity in the manifest)
file hashes : PASS (13 files)
receipts    : 2
  01a2a66f-4b84-75f3-8a95-bf42ac89a0fe digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  01a2a66f-4c29-719f-9059-c21f82477ab1 digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: PASS (2 requested, 2 returned, 0 failed; commitment receipt PASS)
request set : PASS (2 URLs signed by org:requester-evaluation, request receipt PASS)
key manifest: PASS (3 keys from org:nti-evaluation-root, manifest receipt PASS, trust anchor bundle-local)
              the root key travels with the bundle; pin it out of band for real use
  non-2xx but returned: https://example.com/nti-live-check-missing-page
verdict     : PASS (exit 0)
```

That `non-2xx` line is the one observation in this package worth reading twice, and
it is one observation only. In the single run recorded here, the body returned for
`https://example.com/nti-live-check-missing-page` carried `success: true` while the
same body reported `metadata.statusCode: 404`. The verifier never reads `success`:
its verdict comes from the digests, the signatures, and the committed
`metadata.statusCode`, so the 404 is recorded instead of hidden. The bundle does not
store the transport-level HTTP status; what can be said is that the recorder refuses
any transport status of 400 or above and still wrote a receipt for this URL, so the
transport status was below 400 while the body announced 404.

Do not generalise this into a claim about Firecrawl. One response on one date is
not evidence about how the service labels failures in general. What it does show is
that, in this response, a consumer reading only `success` had no way to tell this
404 page from a served page.

Then break it, on a copy:

```console
$ cp -r sample-bundle /tmp/drop
$ rm /tmp/drop/pages/page-2.json /tmp/drop/receipts/scr_eval_0001_configure.json
$ python verify_bundle.py --bundle /tmp/drop
```

```
file hashes : PASS (12 files)
receipts    : 2
  scr_eval_0001_configure      digest FAIL   receipt FAIL         (integrity -, authority -, exit -)
      the receipt the index lists is missing
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: FAIL (3 requested, 2 returned, 1 failed; commitment receipt PASS)
      scr_eval_0001_configure: committed as returned, but its page is not in the bundle
      pages/page-2.json: listed by the commitment, absent from the bundle
      receipts/scr_eval_0001_configure.json: listed by the commitment, absent from the bundle
verdict     : FAIL (exit 1)
```

A file index would also have noticed a missing file, and an index is what an
attacker edits. What fails here is not the index, which was rewritten to match:
it is the signed commitment the removed page is named in.

## Three parties, three keys

The bundle is built so each interesting property has a party who can be wrong:

| Party | Key | Signs | What it makes checkable |
| --- | --- | --- | --- |
| requester | `requester-public-key.hex` | `request-list.json` | the recorder fetched what someone else asked for |
| recorder | `issuer-public-key.hex` | page receipts, `crawl-commitment.json` | what came back, and that nothing was dropped afterwards |
| key distributor | `root-public-key.hex` | `keys.json` | which key belongs to which name, and whether it was live |

`keys.json` binds a key identifier to an identity. Without that binding,
`signer_id: org:firecrawl` is a string anyone can write; with it, the name has to
belong to the key that signed, or `verify_bundle.py` says so.

## Recording a run yourself

Against a local server, with no key:

```console
$ python record_firecrawl.py --url https://example.test/a --base-url http://127.0.0.1:8099 --out /tmp/run
```

Against Firecrawl, with a key:

```console
$ export FIRECRAWL_API_KEY=fc-...
$ python record_firecrawl.py --url https://example.com --out /tmp/run \
    --root-key root.json --root-id org:my-keys \
    --requester-key requester.json --requester-id org:my-requester
```

Against Firecrawl on the day this was recorded, no key was needed:

```console
$ python record_firecrawl.py --url https://example.com --out /tmp/run --allow-unauthenticated
```

That is what `live-run-20261224/` is, and the bundle records
`authenticated: false` so nobody has to guess how it was made. Whether an
unauthenticated endpoint stays open is Firecrawl's decision, not a property of
this package.
