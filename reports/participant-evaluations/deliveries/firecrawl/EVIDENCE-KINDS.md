# Four kinds of thing, kept apart

The most common misreading of this package is that a receipt with Firecrawl's URL in it is
Firecrawl's statement. It is not. There are four distinct kinds of thing in the bundle, and only
one of them is ours.

| # | Kind | Who asserts it | Where it is | What it proves |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Provider response bytes | the provider | `pages/` and the digests in `receipts/` | what the provider returned, once the recorder's transport claim is accepted |
| 2 | Recorder-signed evidence | `org:local-recorder` | every receipt signature, the crawl commitment, the request list | that the recorder asserts what happened, and that the assertion is intact and attributable |
| 3 | Recorder claims | `manifest.json` fields such as `data_origin`, `upstream.authenticated`, measured clock skew | `manifest.json` | what the recorder says about its own run. A claim, not a proof |
| 4 | Provider-signed evidence | the provider's own key | **no delivered bundle**; one test builds a synthetic example | would prove the provider asserts the response. No provider has produced one |

## 1. The recorder workflow

`record_firecrawl.py` sends the request, reads the response, and writes a receipt that commits:

- the request bytes (so the request set can be checked against what was asked),
- the response body digest and the status code the provider returned,
- the connection facts it can see (server `Date`, clock skew, `upstream.authenticated`),
- a signature over all of it, with `org:local-recorder`'s key.

`WORKFLOW.md` in `examples/firecrawl-evaluation/` is the full description, including why the caller
records rather than the provider. `verify_bundle.py` then answers three separate questions:
completeness (did every requested URL get an outcome?), request set (was the list signed by the
requester?), and key manifest (does the chain reach a trust anchor the bundle names?).

## 2. Provider signing, and why it is not here

A provider signature would be the same receipt signed by a key the provider controls, ideally over
the response bytes it served. Nothing about the format prevents it, and a test constructs a
synthetic provider-signed bundle to check the shape. The delivered bundles contain none: the current
recorder has no key from any provider, and Firecrawl has not signed anything.

Consequences a reader should hold on to:

- A receipt proves the **recorder** is committed to those bytes. It does not prove the provider is.
- `success: true` with `metadata.statusCode: 404` is recorded faithfully. The recorder commits the
  contradiction; it does not resolve it.
- A malicious recorder can commit fabricated bytes and sign them correctly. Provider signing is the
  only thing that closes that, and it is the one thing code cannot establish on the provider's
  behalf.

## 3. What the distinguishing looks like in the artefact

| Question | Answer from this bundle |
| :--- | :--- |
| Did Firecrawl serve these bytes? | the recorder says so; the transport is not independently attested |
| Is the record intact? | yes, verifiable by anyone with the public keys |
| Did Firecrawl agree with this record? | **no evidence either way** |
| Is the scrape complete? | complete against one signer's request set, and nothing across crawls |
