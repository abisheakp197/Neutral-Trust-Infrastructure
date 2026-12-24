# Request to the Firecrawl engineering team

This is a request for review, not a request for adoption. Nothing here needs a
decision about standards, procurement or positioning. Five questions, each
answerable in a few minutes by someone who knows the code, and one experiment that
needs a key.

Run `VERIFICATION.md` first if you want to see the artefact before reading the
questions. It takes about four minutes and needs no account.

## The five things

### 1. Is a caller-side receipt worth anything to your users?

The bundle shows a client recording what it received and a third party checking it
later. If your users' actual dispute is *"the page your crawler gave me is not what
the page said"*, this helps: the client can prove what it got, without you changing
anything. If the dispute is *"prove what you served"*, it does not help, and only a
provider-side signature would.

Which one do you see more of? That answer decides whether the rest of this is
worth your time.

### 2. Does the response body carry everything a receipt should commit to?

The receipt commits a digest of the response object. The recorder commits the body
whole, so the evidence covers whatever your endpoint returned — including fields
this evaluation does not read. If a response can be meaningfully different for the
same URL and the same options (localisation, caching, per-key variation), that is
worth knowing: it changes what "the same response" means to a verifier.

### 3. Is the scrape identifier stable, and is it the right identifier?

The receipt's `receipt_id` is your `metadata.scrapeId` when present, and a digest
of the URL when it is not. If `scrapeId` is per-request rather than per-page, or if
it can be reused, the receipt should name something else. The recorder falls back
to a URL digest silently; a note about the identifier's semantics would let it
stop guessing.

### 4. How do failures surface, and are they distinguishable?

A URL that 404s produces no response to commit to, so it is recorded in the crawl
commitment as failed with the error string. The recorder treats `success: false`
and any `4xx`/`5xx` as failure. If your API distinguishes "page does not exist"
from "crawler was blocked" from "we timed out" in a way a client can see, those
distinctions should reach the commitment, because they mean different things to
someone auditing a crawl.

### 5. Would you run the recorder once against the live API and send the bundle?

This is the one thing in this package that is not established, and it cannot be
established from here: the repository has no key, and the recorder refuses to call
a remote endpoint without one.

```console
$ export FIRECRAWL_API_KEY=fc-...
$ python record_firecrawl.py --url <any public page> --out /tmp/run
$ python verify_bundle.py --bundle /tmp/run
```

Two or three URLs are enough, one of them deliberately broken. What comes back is
a signed bundle plus the verifier's output. It would replace the synthetic pages
with real ones and turn "the recorder works over HTTP" into "the recorder works
against Firecrawl". If the response shape differs from what the parser assumes,
the bundle will still verify — the receipt commits whatever bytes arrived — and
the mismatch itself would be the useful finding.

## What we are not asking for

* Not a partnership, endorsement, or a line in your documentation.
* Not a change to your serving path, and not a signer on your side. That would be
  a different project, and it is not what this package tests.
* Not your customers' data, or any data at all beyond one public page you are
  happy to have in a signed test fixture.
* Not a decision on whether NTI is a standard. It is not one, and this package does
  not suggest otherwise.

## What we will do with the answers

* Publish the recorder's limitations as they actually are, including anything you
  tell us that contradicts an assumption in `LIMITATIONS.md`.
* If question 1 comes back "provider-side", say so in the package and stop
  proposing the caller-side shape as if it answered that.
* If a live run happens, the bundle goes in the repository with its real output,
  labelled as recorded, and the synthetic fixture stays as the offline one.

## Where to look first

| If you have | Read |
| --- | --- |
| four minutes | `VERIFICATION.md`, steps 2–4 |
| ten minutes | `WORKFLOW.md`, then `LIMITATIONS.md` |
| a code reviewer's interest | `make_bundle.py` (`build_receipt`), `verify_bundle.py` (`check_completeness`) |
| a security reviewer's interest | `LIMITATIONS.md`, the trust-on-first-use and freshness notes in `VERIFICATION.md` |
