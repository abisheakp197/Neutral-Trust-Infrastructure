# Proposed workflow, and where the evidence stops

## The workflow

One scrape call, recorded by the caller, verified later by someone who does not
trust the caller's logs.

```
1. the caller sends a scrape request                -> url, options
2. the response comes back                          -> status, markdown, scrape id
3. the caller mints a receipt over what it received  -> signed, ML-DSA-87
4. caller and verifier exchange the bundle           -> receipts + responses + public key
5. a third party runs one command                    -> PASS, FAIL or INCONCLUSIVE
```

Step 3 is the whole of the integration, and it happens in the client. Nothing in
Firecrawl's serving path changes, because the recorder observes a request it
sent and bytes it received. That is why this evaluation needs no API key and no
cooperation from the serving side to be reproducible.

The bundle in `sample-bundle/` is step 4 for a three-page crawl in which two
pages returned and one failed. The failed page has no receipt: it produced no
response to commit to. It is listed in the manifest so a reader can see it was
accounted for rather than quietly dropped — but see the boundary below, because
that listing is not evidence.

## Two shapes, and only one of them is in this package

| Shape | Who signs | What it establishes | In this package |
| --- | --- | --- | --- |
| Caller-signed | the party that made the call | "this is what I received at this time, and it has not changed since" | yes |
| Provider-signed | the party that served the call | "this is what I served" | no |

The sample is caller-signed. Its `signer_id` is `org:nti-evaluation` and its
observation names `caller:nti-evaluation-harness` as the source. A caller-signed
receipt is useful when the dispute is *"you say your crawler returned X, I say it
returned Y, and my log is a text file I could have edited"*. It is not useful for
establishing what Firecrawl itself did, because the signer is the caller.

Provider-signed receipts would need Firecrawl to sign, and nothing in this
package does that or claims it does.

## What the receipt proves

For the two receipts in `sample-bundle/`, with `issuer-public-key.hex`:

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

## What it does not prove

* **Truth.** A receipt says the bytes are what the signer signed. A crawler that
  returned a wrong or stale page produces a perfectly valid receipt over it.
* **Completeness.** The manifest lists three requested URLs, two receipts and one
  failure. The manifest is unsigned, so a bundle can be missing a page and still
  verify. Proving a crawl was complete needs a signed commitment over the set of
  page digests, which is not implemented here.
* **That Firecrawl served it.** The signer is the caller. Only provider-signed
  receipts would speak for Firecrawl.
* **That the content is unaltered at the origin.** The receipt covers the bytes
  as received, not the page as it existed upstream.
* **Retrieval time in any strong sense.** `recorded_at` and `issued_at` are the
  signer's clock. The verifier checks their ordering and the freshness window; it
  cannot check them against an external time source.

## Why a crawl, and not a whole site

A receipt per response keeps the unit small enough to reason about and cheap
enough to keep for every call. A crawl-level claim would need the set commitment
described above. Neither the per-page receipts nor the manifest in this package
add up to a statement about a whole site.

## What an engineer has to decide

1. Is the failure mode you care about *"the response I received is disputed
   later"*? Then caller-signed receipts are enough, and the sample is the shape.
2. Or is it *"an auditor must be able to establish what the provider served"*?
   Then the signer has to be the provider, and the work is on the serving side,
   not the client.
3. Is a per-response record enough, or do you need a completeness claim over a
   crawl? If the second, the set commitment does not exist yet.

The sample answers the first question only. `LIMITATIONS.md` lists the rest.
