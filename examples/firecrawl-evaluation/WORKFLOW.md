# Proposed workflow, and where the evidence stops

## The workflow

One scrape call, recorded by the caller, verified later by someone who does not
trust the caller's logs.

```
1. the caller sends a scrape request                     -> url, options
2. the response comes back                               -> status, body, scrape id
3. the caller mints a receipt over what it received       -> signed, ML-DSA-87
4. the caller signs one commitment for the whole request set
                                                          -> url, outcome, digests
5. caller and verifier exchange the bundle                -> receipts, responses, commitment, public key
6. a third party runs one command                         -> PASS, FAIL or INCONCLUSIVE
```

Steps 3 and 4 are the whole of the integration, and both happen in the client.
Nothing in Firecrawl's serving path changes, because the recorder observes a
request it sent and bytes it received. That is why the evaluation needs no
cooperation from the serving side to be reproducible, and why `record_firecrawl.py`
can be pointed at any endpoint that answers `POST /v2/scrape`.

The bundle in `sample-bundle/` is step 5 for a three-page crawl in which two pages
returned and one failed. The failed page has no receipt: it produced no response
to commit to. It is named in the signed commitment, with its error, which is what
makes its absence visible rather than silent.

## Two shapes, and only one of them is in this package

| Shape | Who signs | What it establishes | In this package |
| --- | --- | --- | --- |
| Caller-signed | the party that made the call | "this is what I received at this time, and it has not changed since" | yes |
| Provider-signed | the party that served the call | "this is what I served" | no |

The sample is caller-signed. Its `signer_id` is `org:nti-evaluation`, and a
recorded bundle signs as whatever `--signer-id` the operator passes. The
observation names the caller's own source. A caller-signed receipt is useful when
the dispute is *"you say your crawler returned X, I say it returned Y, and my log
is a text file I could have edited"*. It is not useful for establishing what
Firecrawl itself did, because the signer is the caller.

Provider-signed receipts would need Firecrawl to sign, and nothing in this
package does that or claims it does.

## What the receipts prove

For the receipts in `sample-bundle/`, with `issuer-public-key.hex`:

* The response object whose digest is in `receiver_observation.response_digest`
  is the object the signer committed to, byte for byte, under the
  canonicalisation in the specification.
* The receipt body — action, decision, observation, receipt id, issue time, key
  identifier — is the body that was signed. Editing any of them changes the
  Merkle root and breaks the signature.
* The signature was made by the key whose identifier is committed inside the
  root, and that key is the one supplied to the verifier.
* The status read carries provenance (`source_id`, `source_version`,
  `recorded_at`), and the read happened before the receipt was issued and inside
  the freshness window the verifier was given.
* The signer and the actor name the same operator, which the verifier reports as
  `same operator as actor`. It reports the comparison; it does not decide whether
  you trust that operator.

## What the commitment adds

A per-response receipt cannot say that a page is missing, because a page that was
never returned leaves nothing behind. `crawl-commitment.json` is the request set:

```json
{
  "document": "nti.crawl-commitment/1",
  "crawl_id": "crawl_eval_0001",
  "requested": [
    {"url": ".../guide/broken", "scrape_id": "scr_eval_0001_broken",
     "outcome": "failed", "error": "404 Not Found"},
    {"url": ".../guide/configure", "scrape_id": "scr_eval_0001_configure",
     "outcome": "returned", "response_digest": "b47242…",
     "receipt_id": "scr_eval_0001_configure", "receipt_sha256": "eeec76…",
     "page": "pages/page-2.json", "receipt": "receipts/scr_eval_0001_configure.json"}
  ],
  "counts": {"requested": 3, "returned": 2, "failed": 1}
}
```

One ordinary receipt commits to that document through its `response_digest`, so
the document is as signed as any response. `verify_bundle.py` then checks that
every entry marked `returned` has its page and its receipt present, that the
digests agree, that every file in the bundle is named by the commitment, and that
no URL appears twice. A page that disappears after signing fails, even if the
manifest was rewritten to match — the manifest is an unsigned index, the
commitment is not.

## What it still does not prove

* **That the request set was the user's.** The signer chose which URLs to commit
  to. Completeness is relative to that choice, and nothing inside the bundle can
  check it. A recorder that quietly drops a URL before signing produces a
  perfectly complete-looking bundle.
* **Truth.** A receipt says the bytes are what the signer signed. A crawler that
  returned a wrong or stale page produces a valid receipt over it.
* **That Firecrawl served it.** The signer is the caller. Only provider-signed
  receipts would speak for Firecrawl.
* **That the content is unaltered at the origin.** The receipt covers the bytes as
  received, not the page as it existed upstream.
* **Retrieval time in any strong sense.** `recorded_at` and `issued_at` are the
  signer's clock. The verifier checks their ordering and the freshness window; it
  cannot check them against an external time source.
* **Anything about a second crawl.** Each commitment covers one request set. Two
  bundles do not add up to a statement about a site.

## Why one response, and not a whole site

A receipt per response keeps the unit small enough to reason about and cheap
enough to keep for every call. The commitment then covers the set, one level up,
without changing the per-response evidence. Neither layer claims anything about a
site beyond the URLs the caller asked for.

## What an engineer has to decide

1. Is the failure mode you care about *"the response I received is disputed
   later"*? Then caller-signed receipts are enough, and the sample is the shape.
2. Or is it *"an auditor must be able to establish what the provider served"*?
   Then the signer has to be the provider, and the work is on the serving side,
   not the client.
3. Is a per-response record enough, or do you need a completeness claim over a
   crawl? The commitment in this package answers that for one request set; it does
   not answer it for a site.

The sample answers the first and third questions. `LIMITATIONS.md` lists the rest.
