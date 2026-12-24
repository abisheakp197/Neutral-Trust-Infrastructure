# The recorded live run

Two real scrapes, recorded on 2026-12-24 against `https://api.firecrawl.dev/v2/scrape`
by `record_firecrawl.py`. This directory is the output of that run, unedited.

## What happened

```console
$ python record_firecrawl.py --url https://example.com \
    --url https://example.com/nti-live-check-missing-page \
    --allow-unauthenticated --out live-run-20261224 \
    --root-key root.json --root-id org:nti-evaluation-root \
    --requester-key requester.json --requester-id org:requester-evaluation
  returned https://example.com (3197 bytes)
  returned https://example.com/nti-live-check-missing-page (3267 bytes)
wrote live-run-20261224
  receipts      : 2 page receipts + 1 crawl commitment
  commitment    : {'requested': 2, 'returned': 2, 'failed': 0, 'non_2xx': 1}
```

No key was sent: the endpoint answered without one, and `--allow-unauthenticated`
is the flag that says, explicitly, that this was noticed and is being recorded.
The bundle carries `upstream.authenticated: false` permanently, so nobody has to
infer afterwards how it was made.

Both URLs are on `example.com`, which is a reserved documentation domain. No
third-party content was scraped and no Firecrawl system was touched.

## What it establishes

* The recorder talks to the real API: two `scrapeId` values issued by the service,
  two response bodies stored byte for byte, two receipts, a signed commitment, a
  signed request list, a signed key manifest.
* The whole path works against a live endpoint, not only against a local stub.
* A real ambiguity is now recorded rather than smoothed over: the second URL
  returned 404, and the API reported `success: true` anyway. The commitment
  carries `statusCode: 404` and counts it under `non_2xx`, so the bundle says what
  happened instead of what the flag said.

```console
$ python verify_bundle.py --bundle live-run-20261224 | tail -4
request set : PASS (2 URLs signed by org:requester-evaluation, request receipt PASS)
key manifest: PASS (3 keys from org:nti-evaluation-root, manifest receipt PASS, trust anchor bundle-local)
  non-2xx but returned: https://example.com/nti-live-check-missing-page
verdict     : PASS (exit 0)
```

## What it does not establish

* **Not provider-signed.** The signer is `org:local-recorder`, this repository's
  harness, not Firecrawl. The receipts say what this client received.
* **Not a durable claim about the endpoint.** Whether an unauthenticated caller is
  served is Firecrawl's decision and may change without notice. Re-running the
  recorder today may require a key.
* **Not reproducible byte for byte.** Re-running produces new identifiers, new
  signatures and possibly different markdown, because the service's cache and the
  page's content both change. The bundle is a record of one run, which is what a
  receipt is for.
* **Not Firecrawl's endorsement.** Nothing about this directory suggests the
  company has seen, reviewed or agreed with any of it.

## What is in here

| File | What it is |
| --- | --- |
| `manifest.json` | the index, and the bundle's own description of itself |
| `crawl-commitment.json` | every requested URL, its outcome, status code and digests |
| `receipts/crawl-commitment.json` | the receipt committing that document |
| `request-list.json` | the two URLs, as the requester signed them |
| `receipts/crawl-request.json` | the receipt committing the request list |
| `keys.json` | three keys, bound to identities, signed by the root |
| `receipts/key-manifest.json` | the receipt committing the key manifest |
| `pages/page-1.json`, `pages/page-2.json` | the response bodies, verbatim as the endpoint returned them |
| `receipts/01a2a66f-*.json` | one receipt per page, keyed by the service's `scrapeId` |
| `issuer-public-key.hex` | the recorder's public key |
| `requester-public-key.hex` | the requester's public key |
| `root-public-key.hex` | the key-manifest root, shipped here so the walkthrough runs unattended |

The private keys for this run were generated for it and discarded. Nothing here
can sign new receipts in the name of those identities, which is the point: the
bundle is evidence, not a key store.
