# Expected results

Produced 2026-12-24 on this repository's working tree.

## 1. Tests

```
$ .venv/bin/python -m pytest examples/firecrawl-evaluation -q
49 passed
```

The tests that matter are the ones that assert failure: `SELF-DECLARED` and `NOT CLAIMED`
labelling, the dropped-page test that rewrites the manifest, the separate-requester signature test,
the borrowing-another-party's-identity test, the revocation test, and the TypeScript agreement
tests.

## 2. The recorded live bundle

```
$ .venv/bin/python examples/firecrawl-evaluation/verify_bundle.py \
    --bundle examples/firecrawl-evaluation/live-run-20261224
...
the root key travels with the bundle; pin it out of band for real use
  non-2xx but returned: https://example.com/nti-live-check-missing-page
verdict     : PASS (exit 0)
```

Three separate results are inside that one verdict, and a reader should look at all three:

```
completeness: PASS (2 requested, 2 returned, 0 failed; commitment receipt PASS)
request set : PASS (2 URLs signed by org:requester-evaluation, request receipt PASS)
key manifest: PASS (3 keys from org:nti-evaluation-root, manifest receipt PASS, trust anchor bundle-local)
```

`trust anchor bundle-local` is the caveat: the root key travels with the bundle, so this proves
internal consistency, not that the keys belong to anyone in particular. A real deployment pins the
root out of band.

## 3. The synthetic bundle

```
scr_eval_0001_broken         no receipt: 404 Not Found committed as failed
verdict     : PASS (exit 0)
```

PASS here means the bundle correctly records a request that failed — not that the scrape succeeded.
A verifier that turned a committed 404 into a FAIL would be unable to represent an honest failure.

## 4. What a reader should conclude

| Observation | Conclusion |
| :--- | :--- |
| both bundles verify | the format and this recorder work end to end |
| the 404 is inside the commitment | the recorder commits contradictory provider output faithfully |
| the root travels with the bundle | integrity yes, identity no |
| no Firecrawl provider signature anywhere | **Firecrawl has not signed anything**; a synthetic provider key exists only in a test |
