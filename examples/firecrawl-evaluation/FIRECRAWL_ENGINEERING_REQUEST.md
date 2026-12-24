# Request to the Firecrawl engineering team

This is a request for review, not a request for adoption. Nothing here needs a
decision about standards, procurement or positioning.

It also contains one finding you may care about regardless of NTI: **`POST
/v2/scrape` answered `success: true` with `metadata.statusCode: 404`** for a URL
that does not exist. Details in finding 1.

Run `VERIFICATION.md` first if you want to see the artefact before reading the
questions. Steps 1–4 take about four minutes, need no account, and end with a
tampered copy failing on demand.

## What was actually run

On 2026-12-24 this repository recorded two real scrapes against
`https://api.firecrawl.dev/v2/scrape`, with no API key, using
`record_firecrawl.py`. The bundle is in `live-run-20261224/`, and it states all of
that in its own `manifest.json`: `data_origin: recorded`,
`upstream.authenticated: false`, the server's `Date` header, and the measured
clock skew.

No Firecrawl system was changed, and nothing was scraped that is not a reserved
documentation domain (`example.com`).

## Findings

### 1. `success: true` for a page that returned 404

```
$ # request: POST /v2/scrape {"url": "https://example.com/nti-live-check-missing-page"}
   success : true
   data.metadata.statusCode : 404
   data.markdown : (a 404 page body)
```

A client that branches on `success` treats this as a successful scrape and will
happily index an error page. The NTI recorder commits `metadata.statusCode` and
counts non-2xx separately, which is why the bundle says:

```
completeness: PASS (2 requested, 2 returned, 0 failed; commitment receipt PASS)
  non-2xx but returned: https://example.com/nti-live-check-missing-page
```

**Question:** is `success` intended to mean "the request was served" rather than
"the page was fetched"? If so, a documented `metadata.statusCode`-based rule for
clients would prevent a class of silent bad data. If `success: false` should cover
4xx pages, that is a behaviour change worth knowing about.

### 2. The scrape identifier

`metadata.scrapeId` came back as a UUIDv7-style value
(`01a2a66f-4c29-719f-9059-c21f82477ab1`), distinct per request even for the same
URL, one of which was a cache hit (`cacheState: hit`).

**Question:** is `scrapeId` per request or per page-version? If two clients scrape
the same URL and get the same cached body, do they share an identifier? That
decides whether a receipt should name `scrapeId` or a digest of the content — the
recorder currently prefers `scrapeId` and falls back to a URL digest.

### 3. Failures are hard to tell apart

A URL that cannot be fetched produces no body, so the recorder records an outcome
of `failed` with the error string it got. In the live run, the 404 did *not*
surface as a failure, because the endpoint returned a page body for it.

**Question:** can a client distinguish "page does not exist", "crawler was
blocked", "timeout" and "unsupported content" from the response alone? Those mean
different things to someone auditing a crawl, and only the first is currently
visible, via `statusCode`.

### 4. An unauthenticated endpoint answered a full scrape

`POST /v2/scrape` returned a complete result with no `Authorization` header and no
key in the environment. That may be a free tier, a demo allowance or an
unintended opening. It is recorded here because it is surprising, not because it
is useful to this evaluation: an unauthenticated caller cannot be attributed, and
every receipt in `live-run-20261224/` therefore says `authenticated: false`.

**Question:** none. Flagging it is the whole point; whether it is intended is your
call.

## The asks

1. **Is a caller-side receipt worth anything to your users?** If the dispute they
   have is *"the page your crawler gave me is not what the page said"*, this helps
   and needs nothing from you. If it is *"prove what you served"*, it does not, and
   only provider-side signing answers it. Which do you see more of?
2. **Should the receipt commit `scrapeId` or the content digest?** See finding 2.
3. **Can failures be made distinguishable?** See finding 3.
4. **Would you publish a key manifest?** An empty one is enough to start: it makes
   a future provider signature checkable, and it costs a JSON file.
5. **Would you run the recorder once on your side?** This is the only thing in the
   package that cannot be established from here:

   ```console
   $ export FIRECRAWL_API_KEY=fc-...
   $ python record_firecrawl.py --url <a URL you are happy to have in a fixture> \
       --out /tmp/run --signer-key your-key.json --signer-id org:firecrawl \
       --root-key your-root.json --root-id org:firecrawl-keys
   $ python verify_bundle.py --bundle /tmp/run
   ```

   With `--signer-key`, the receipts are signed by the party that ran it, and
   `verify_bundle.py` will reject any copy where the name does not match the key.
   What comes back is a provider-signed bundle, which is the one row in the state
   table that code cannot fill.

## What we are not asking for

* Not a partnership, endorsement, or a line in your documentation.
* Not a change to your serving path, and not a signer bolted onto production. The
  experiment above can run from a laptop.
* Not your customers' data, or any data beyond URLs you are happy to see in a
  signed fixture.
* Not a decision on whether NTI is a standard. It is not one, and this package does
  not suggest otherwise.

## What we will do with the answers

* Publish the recorder's limitations as they actually are, including anything you
  tell us that contradicts an assumption in `LIMITATIONS.md` — as finding 1 already
  did.
* If caller-side evidence turns out to be the wrong shape for your users, say so in
  the package and stop proposing it as if it answered the provider question.
* If a provider-signed run happens, the bundle goes in the repository with its real
  output, labelled recorded, and the synthetic fixture stays as the offline one.

## Where to look first

| If you have | Read |
| --- | --- |
| four minutes | `VERIFICATION.md`, steps 2–4 |
| ten minutes | `live-run-20261224/README.md`, then `LIMITATIONS.md` |
| a code reviewer's interest | `make_bundle.py` (`build_receipt`), `verify_bundle.py` (`check_completeness`, `check_request`, `check_keys`) |
| a security reviewer's interest | `keyring.py`, and the trust-anchor and freshness notes in `VERIFICATION.md` |
