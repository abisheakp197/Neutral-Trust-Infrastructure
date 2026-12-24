# Limitations and assumptions

Everything here is a limit of what exists in the repository today, checked
against the code rather than assumed. Where something is not implemented, it says
so.

## Not supported by this package

| Capability | Status | Consequence |
| --- | --- | --- |
| Provider-signed receipts | not present | The bundle is signed by the caller (`org:nti-evaluation`). Nothing here attests what Firecrawl served |
| Completeness of a crawl | not implemented | The manifest is an unsigned index. A bundle can be missing a page and still verify `PASS` |
| Crawl-level commitment over the set of page digests | not implemented | Each receipt covers one response; nothing covers "these were all the pages" |
| Revocation checks | not in this profile path | The receipts carry `revoked_at: null`. No revocation service was consulted, and none is configured |
| Log inclusion / transparency anchoring | not in this profile | The `nti.wimse.interop/2` profile has no anchor or clearing layer; those exist only for the revision 3 profiles, which this bundle does not use |
| External timestamp authority | not used | `recorded_at` and `issued_at` are the signer's clock, checked only for ordering and the freshness window |
| Content truth | out of scope | A receipt binds bytes. It cannot tell you whether the crawled page was accurate, current, or the page you expected |
| Independent JavaScript verification of this profile | partial | `interop/second-implementation/` returns `INCONCLUSIVE` on `nti.wimse.interop/2` (see below) |

## The JavaScript second implementation does not cover this profile

The repository has a second verifier written in JavaScript, sharing no code with
the Python packages. Run against a receipt from this bundle it returns:

```console
$ cd interop/second-implementation
$ node src/verify.mjs ../../examples/firecrawl-evaluation/sample-bundle/receipts/scr_eval_0001_install.json \
    --key ../../examples/firecrawl-evaluation/sample-bundle/issuer-public-key.hex
INCONCLUSIVE
  receipt is missing observed_status
EXIT=2
```

It covers the base `nti.receipt.pq/4` and `/5` profiles, which carry
`observed_status`; this bundle uses the WIMSE projection profile, which does not.
The refusal is correct behaviour — it does not pass what it cannot check — but it
means the "two independent implementations agree" property does **not** extend to
this bundle. If a JavaScript-side check matters, that is a real gap, not a
formality.

## Assumptions this package makes

* **The response object is the unit of evidence.** The harness defines the page
  JSON (`url`, `status`, `markdown`, `scrape_id`) and commits its canonical
  digest. That shape is the harness's, not Firecrawl's. A real integration would
  have to decide which fields are committed, and every change to that decision
  changes every digest.
* **Canonicalisation is the specification's**, not the harness's: JSON with
  sorted keys, `,`/`:` separators, non-ASCII preserved. The bundle commits only
  strings and integers, so it never reaches the case where `1.0` in Python and
  `1` in JavaScript canonicalise differently; the JavaScript verifier refuses
  non-integer numbers outright for that reason.
* **The public key reaches the verifier out of band.** This bundle ships the key
  next to the evidence, which is fine for a fixture and wrong for production: an
  attacker who supplies both a bundle and its key gets a `PASS`. Pinning the key
  is the receiver's decision and is not solved here.
* **`issued_at` follows `recorded_at` by one second** in the generator, so the
  freshness check (`<= 300s` by default) passes. A real recorder would use its
  own clock for both and would need to keep them consistent.
* **One key, one operator.** `signer_id` and the actor's operator are both
  `org:nti-evaluation`, so the verifier reports `same operator as actor`. That
  comparison is reported, not judged; it says nothing about whether the operator
  is trustworthy.

## What would have to change for a real workflow

1. A recorder inside the client, or inside the serving path if provider-signed
   receipts are wanted, writing receipts for real responses rather than fixtures.
2. A decision about which fields of a real API response are committed, and a
   version for that decision.
3. Key distribution and pinning on the verifier side.
4. If completeness matters, a signed commitment over the set of page digests —
   designed and implemented, not present today.
5. If revocation matters, a status source and the fields that name it.

None of these is in this package, and none is claimed to be.

## Claims this package does not make

* Firecrawl has not adopted, integrated, endorsed or approved NTI.
* No part of `sample-bundle/` is Firecrawl output; it is invented.
* NTI is not certified, not a standard, and not production-ready.
* A `PASS` here does not mean the crawled content was correct, complete, or
  current. It means these bytes were signed by this key and have not changed.
