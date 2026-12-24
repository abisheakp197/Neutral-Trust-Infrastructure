# Firecrawl evaluation package

A reproducible bundle that lets an engineer answer one question in a few minutes:
**does an NTI receipt add anything to the logs a crawl already produces?**

Firecrawl has not adopted, integrated or endorsed NTI, and this package is not a
claim that it should. It is a test fixture with the smallest honest shape: two
receipts over two invented scrape responses, a signed commitment covering every
URL the crawl asked for, the responses those receipts commit to, the public key
that verifies them, and instructions that make a tampered copy fail on demand.

The evaluation is caller-side. It needs no change to Firecrawl's serving path and
no API key to verify. `record_firecrawl.py` is the same workflow pointed at a real
endpoint, and it does need a key.

## What is established, and what is not

| Property | State | Evidence |
| --- | --- | --- |
| A third party can verify what a caller received, offline | established | `VERIFICATION.md` steps 2–3 |
| Tampering is caught by cryptography, not by an index | established | step 4, including 4c and 4d |
| A second implementation in TypeScript reaches the same verdicts | established | step 5, and `test_typescript_verifier_agrees_*` |
| Completeness: every requested URL is accounted for under a signature | established for this bundle | step 4d, `test_dropped_page_fails_even_when_the_manifest_is_rewritten` |
| The recorder talks to a real HTTP endpoint and signs what came back | established against a local server | step 7 |
| A run against the live Firecrawl API | **not established** — no key here | the recorder refuses a remote endpoint without one |
| Provider-signed receipts, where Firecrawl attests what it served | **not implemented** | `LIMITATIONS.md` |

## Files

| File | What it is |
| --- | --- |
| `README.md` | this page: the five-minute path |
| `WORKFLOW.md` | the workflow being proposed, and where the evidence stops |
| `VERIFICATION.md` | receiver-side setup, exact commands, expected output, verdict meanings |
| `FIRECRAWL_ENGINEERING_REQUEST.md` | what we are asking the engineering team for |
| `LIMITATIONS.md` | what this does not support, and the assumptions it makes |
| `sample-bundle/` | the generated bundle: 2 page receipts, 1 commitment receipt, 2 responses, 1 commitment document, 1 public key, 1 negative control |
| `make_bundle.py` | generates a bundle with a fresh key (needs `ube-foundation`) |
| `record_firecrawl.py` | records real scrape calls into the same layout |
| `verify_bundle.py` | file hashes, completeness, and every receipt delegated to `nti-conformance` |
| `test_firecrawl_evaluation.py` | keeps the claims on these pages true in CI |

`sample-bundle/manifest.json` says, in its own words, that `data_origin` is
`synthetic` and that the receipts are not Firecrawl output. Every identifier in a
receipt names `org:nti-evaluation`, the harness in this directory. Nothing in the
bundle is attributed to Firecrawl.

## Five minutes

Verification needs one dependency and no code from this repository — only the
bundle files:

```console
$ python3 -m venv .venv && . .venv/bin/activate
$ pip install nti-conformance==0.5.1
```

Verify one receipt:

```console
$ nti-conformance --receipt sample-bundle/receipts/scr_eval_0001_install.json \
    --public-key sample-bundle/issuer-public-key.hex
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  signer org:nti-evaluation (same operator as actor)
```

Then the bundle as a whole — file hashes, the link from each response to the
digest its receipt commits, the signed commitment, and every receipt verdict:

```console
$ python verify_bundle.py
file hashes : PASS (8 files)
completeness: PASS (3 requested, 2 returned, 1 failed; commitment receipt PASS)
verdict     : PASS (exit 0)
```

`VERIFICATION.md` has every command with its real output, including four ways to
make it fail.

## Completeness, in one paragraph

A receipt says what came back, never what was asked for, so a page that goes
missing leaves no trace. The bundle therefore carries `crawl-commitment.json`: the
request set, listing every URL with its outcome, the digest of each response and
the hash of each receipt file. One ordinary receipt commits to that document
through its `response_digest`. No new protocol surface, one more response object.
Delete a page and rewrite the manifest to match, and the signed commitment still
names it, so the bundle fails. What that does **not** establish is that the
request set was the one a user actually asked for: the signer chose it, and the
signer is the trust anchor.

## Recording a real call

```console
$ export FIRECRAWL_API_KEY=fc-...
$ python record_firecrawl.py --url https://example.com/docs --out /tmp/run
$ python verify_bundle.py --bundle /tmp/run
```

One `POST /v2/scrape` per URL. The receipt commits the response body exactly as it
arrived, not a subset the script picked. URLs that fail are committed as failures,
which is what keeps a missing page visible. The signer is the recorder on the
caller's side, so the receipts establish what this client received and nothing
about what the service attests.

This has been run against a local server that speaks the same route, not against
the live API: there is no key in this repository, and the recorder refuses a
remote endpoint without one. That is the honest state of the integration — the
code path is real and tested, the evidence from Firecrawl's own endpoint is not
collected yet.

## What the sample demonstrates

* A caller can record what a scrape call returned, and a third party can check
  that record later with the signer's public key alone.
* Editing the receipt after signing is caught by the Merkle root and the
  signature, not by the manifest: re-hashing the manifest does not rescue it.
* Editing a response is caught by comparing it with the digest the receipt
  committed.
* Dropping a response, or adding one, is caught by the signed commitment.
* A second implementation, written in TypeScript from the specification, returns
  the same verdict on every receipt in the bundle — including the one that is
  validly signed and still not adjudicable.

## What it does not demonstrate

* That Firecrawl produced any of this. It did not; the pages are invented.
* That a live Firecrawl call has been recorded. It has not; no key here.
* That the committed request set was the one a user asked for. The signer chose it.
* That the content is true. A receipt binds bytes, not truth.
* That Firecrawl attests anything. Provider-signed receipts do not exist yet.
* That NTI is production-ready, certified or a standard — it is none of those, and
  this package does not suggest otherwise.

## Regenerating the bundle

```console
$ pip install ube-foundation==0.5.0
$ python make_bundle.py --out /tmp/eval-bundle
```

A fresh bundle has a fresh key, so its digests and key id differ from the
committed one. Both verify; that is the point of shipping a generator.

## Next

1. Read `WORKFLOW.md` and decide whether the caller-side shape is the one worth
   evaluating, or whether you would need provider-signed receipts.
2. Run `VERIFICATION.md` end to end — it takes about four minutes.
3. If it is worth continuing, `FIRECRAWL_ENGINEERING_REQUEST.md` lists the five
   things that would let a real workflow replace the synthetic one.
