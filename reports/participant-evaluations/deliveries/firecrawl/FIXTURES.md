# Fixtures

| Path | What it is |
| :--- | :--- |
| `../../../examples/firecrawl-evaluation/live-run-20261224/` | two real `POST /v2/scrape` responses, recorded 2026-12-24, no API key, `example.com` only |
| `…/live-run-20261224/manifest.json` | the recorder's claims about the run: `data_origin: recorded`, `upstream.authenticated: false`, server `Date`, measured clock skew |
| `…/live-run-20261224/pages/` | the response bytes, unmodified |
| `…/live-run-20261224/receipts/` | one receipt per URL, plus the crawl commitment |
| `…/live-run-20261224/request-list.json` | the signed request set |
| `…/live-run-20261224/keys.json`, `*-public-key.hex` | keys: recorder, requester, root |
| `../../../examples/firecrawl-evaluation/sample-bundle/` | a synthetic bundle built to be awkward, including a committed 404 |
| `…/sample-bundle/variants/no-provenance-receipt.json` | a receipt with no provenance, for the negative tests |

```console
$ cd reports/participant-evaluations/deliveries/firecrawl
$ sha256sum -c MANIFEST.sha256
```

The manifest covers every file in both the live and synthetic bundles (30 files), including the
page bodies, receipts, request list and public keys. The page bodies are covered here as delivery
fixtures; inside a bundle their integrity is still bound by the receipts, which remain the
authority for what was observed.

## Provenance of the live bundle

Recorded 2026-12-24 by `record_firecrawl.py` against `https://api.firecrawl.dev/v2/scrape`, without
an API key. The URLs are `example.com` documentation paths, one of which does not exist — that was
deliberate, and it is the finding. The server's `Date` header and the measured skew are in
`manifest.json` because a recorder should not silently trust its own clock.
