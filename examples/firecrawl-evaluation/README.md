# Firecrawl evaluation package

A small, reproducible bundle that lets an engineer answer one question in a few
minutes: **does an NTI receipt add anything to the logs a crawl already
produces?**

Firecrawl has not adopted, integrated or endorsed NTI, and this package is not a
claim that it should. It is a test fixture with the smallest honest shape: two
receipts over two invented scrape responses, the responses they commit to, the
public key that verifies them, and instructions that make a tampered copy fail on
demand.

The evaluation is deliberately caller-side. It needs no change to Firecrawl's
infrastructure, no API key, and no network access at verification time.

## Files

| File | What it is |
| --- | --- |
| `README.md` | this page: the five-minute path |
| `WORKFLOW.md` | the workflow being proposed, and where the evidence stops |
| `VERIFICATION.md` | receiver-side setup, exact commands, expected output, verdict meanings |
| `FIRECRAWL_ENGINEERING_REQUEST.md` | what we are asking the engineering team for |
| `LIMITATIONS.md` | what this does not support, and the assumptions it makes |
| `sample-bundle/` | the generated bundle: 2 receipts, 2 responses, 1 public key, 1 negative control |
| `make_bundle.py` | regenerates a bundle with a fresh key (needs `ube-foundation`) |
| `verify_bundle.py` | checks the files and delegates every receipt to `nti-conformance` |
| `test_firecrawl_evaluation.py` | keeps the claims in these pages true in CI |

`sample-bundle/manifest.json` says, in its own words, that `data_origin` is
`synthetic` and that the receipts are not Firecrawl output. Every identifier in
a receipt names `org:nti-evaluation`, the harness in this directory. Nothing in
the bundle is attributed to Firecrawl.

## Five minutes

Verification needs one dependency and no code from this repository — only the
bundle files:

```console
$ python3 -m venv .venv && . .venv/bin/activate
$ pip install nti-conformance==0.5.1
```

Then verify one receipt:

```console
$ nti-conformance --receipt sample-bundle/receipts/scr_eval_0001_install.json \
    --public-key sample-bundle/issuer-public-key.hex
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  signer org:nti-evaluation (same operator as actor)
```

Exit code `0`. Change one byte of the receipt and the same command exits `1` with
the recomputed Merkle root and the failed signature named. Both are in
`VERIFICATION.md` with their real output.

To check the bundle as a whole — file hashes, the link from each response file to
the digest its receipt commits, and every receipt verdict — run the harness:

```console
$ python verify_bundle.py
verdict     : PASS (exit 0)
```

## What the sample demonstrates

* A caller can record what a scrape call returned, and a third party can check
  that record later with the signer's public key alone.
* Editing the receipt after signing is caught by the Merkle root and the
  signature, not by the manifest: re-hashing the manifest does not rescue it.
* Editing a response file is caught by comparing it with the digest the receipt
  committed.
* A receipt can be validly signed and still not adjudicable — the negative
  control in `variants/` is signed by the same key and returns `INCONCLUSIVE`
  because the status read names no source version. The tool refuses to call it
  either true or false.

## What it does not demonstrate

* That Firecrawl produced any of this. It did not; the pages are invented.
* That a crawl was complete. The manifest is an unsigned index, so it records the
  failed page for the reader but cannot prove no page was dropped.
* That the content is true. A receipt binds bytes, not truth.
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
2. Run `VERIFICATION.md` end to end — it takes about three minutes.
3. If it is worth continuing, `FIRECRAWL_ENGINEERING_REQUEST.md` lists the five
   things that would let a real workflow replace the synthetic one.
