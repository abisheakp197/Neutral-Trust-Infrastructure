# Firecrawl MCP tool calls with NTI receipts

An integration demo. One `firecrawl_scrape` call goes through
[`nti-proxy`](../../deploy/nti-proxy/) — a deny-by-default gate for MCP tool
calls — and the response is bound into an `nti.receipt.pq/4` receipt, signed
with ML-DSA-87, and checked with `nti-conformance` 0.5.0.

This is an integration demo, not an endorsement by Firecrawl, and not part of
their product.

Drafted with AI assistance and reviewed before posting.

```
this script  ->  nti-proxy  ->  Firecrawl MCP server
                    |                |
                    |                +-- returns the scraped page
                    +-- policy decision, hash-chained log entry
                                     |
        receipt: action + decision + receiver observation, signed
```

The proxy records what was permitted. The receipt records what came back, and
the response digest cannot be changed afterwards without breaking the Merkle
root and the signature.

## Prerequisites

```console
pip install nti-conformance==0.5.0 ube-foundation==0.5.1
```

The bundled `firecrawl_mcp_server.py` is a stand-in that speaks the same
JSON-RPC shape and returns `fixtures/example-com.json`, so the demo runs with no
API key and no network. To use the real server, export your key and point the
proxy at it; the key is read from the environment and never written to disk by
this demo:

```console
export FIRECRAWL_API_KEY=...            # not committed, not printed
export FIRECRAWL_MCP_CMD="npx -y firecrawl-mcp"
```

## Joining a receipt to a Firecrawl SIEM audit event

Firecrawl's Enterprise SIEM Audit Logging emits one event per fetched URL, carrying a per-fetch
`scrape_id` and echoing any `auditMetadata` the caller put in the request body. The scrape response
returns that same `scrape_id` to the caller as `metadata.scrapeId`, which means the join key is
already inside the bytes the receipt signs.

[`siem_join.py`](siem_join.py) runs five checks between the receipt and the event: the signature (C1),
`scrape_id` against `metadata.scrapeId` (C2), the optional `auditMetadata` echo (C3), URL / status /
outcome / time (C4) and the payload digest (C5).

```console
python siem_join.py demo                      # writes join-demo/ and checks it: PASS
python siem_join.py check --receipt join-demo/receipt.json \
                          --public-key join-demo/signer.pub \
                          --event join-demo/siem-event.json \
                          --payload join-demo/payload.json
python -m unittest -v test_siem_join          # 22 cases, including every failure shape
```

What it buys: the SIEM event and the signed record are shown to describe the same fetch, using
Firecrawl's identifier rather than one the caller asserts. What it does not buy: a signature from
Firecrawl. Their event is not attested, so the join is an equality between two records and not a
cryptographic binding. [`join-demo/README.md`](join-demo/README.md) states that limit in full; do not
describe the result as Firecrawl-signed evidence.

### A crawl, page by page

One-off scrapes are the easy case. A crawl has three properties that a naive join gets wrong, and
Firecrawl confirmed all three: a page that fails never appears in the results data but still emits a
failure event and appears in the errors endpoint, large result sets paginate, and every event carries
the crawl id as `request_id`.

[`crawl_join.py`](crawl_join.py) checks a crawl page by page. Each successful page is joined to its
own event and its own receipt (C1, C2, C4, C5). A failed page is reported as `failed-page` when the
errors endpoint lists it: accounted for, not counted as agreement. An event claiming a success for a
page the caller never received is a FAIL, because that is the shape of a fabricated record.

```console
python crawl_join.py demo                     # two result pages, one failed page: PASS
python -m unittest -v test_crawl_join         # 11 cases
```

[`crawl-demo/README.md`](crawl-demo/README.md) has the output and the meaning of every state.

## Run it

```console
# 1. proxy + one firecrawl_scrape call on a public URL
python demo.py --url https://example.com

# 2. verify the receipt it wrote
nti-conformance --receipt demo-out/receipt.json --public-key demo-out/signer.pub

# 3. the three failure shapes: tampered bytes FAIL, missing observation INCONCLUSIVE
python negative_cases.py
```

Step 1 prints the decision, both digests and the verdict:

```
call       : firecrawl_scrape url=https://example.com
proxy      : Allow (granted, chain hash 93f3a6dc33491560…)
payload    : sha256 af431070f676476200662cc7517950a60dc4db65662b55dd1e24fca130ed5e51
response   : sha256 9bf2c240b58c965e4b1af26bfd3c592f6b7a1a1ba8f1268c8fa639a7860934de
verify     : PASS (integrity PASS, authority PASS) exit 0
```

Step 2 exits 0. Step 3 prints:

```
case                       integrity     authority    final         exit
------------------------------------------------------------------------------
clean                      PASS          PASS         PASS          0
tampered-response-digest   FAIL          PASS         FAIL          1
tampered-payload-hash      FAIL          PASS         FAIL          1
missing-observation        INCONCLUSIVE  PASS         INCONCLUSIVE  2
```

`cases.json` holds those expectations and `test_demo.py` asserts them:

```console
python -m unittest -v test_demo
```

## What is in the receipt

| Field | Value in this demo |
| --- | --- |
| `action.capability_token_ref` | the grant the proxy checked the call against |
| `action.payload_hash` | `sha256(canonical({tool, url}))`, the authorised request |
| `decision` | `Allow`, the proxy's decision for this call |
| `receiver_observation.response_digest` | `sha256(canonical(response))`, the bytes the server returned |
| `receiver_observation.attempt_id` | the proxy's `call_id` for this call |
| `receiver_observation.arrivals` / `submission_sealed` | `1` / `true` |
| `merkle_root` | five slots: action, decision, observation, receipt identity, signing key |
| `signature` | ML-DSA-87 over the canonical body |

## Boundary

The receipt proves that a gate allowed a specific request, and that a receiver
observed a specific response, and that neither record was altered afterwards.
It does not prove that the page content is true or of good quality, that
scraping it was lawful, or that Firecrawl itself is trustworthy. It does not
prove that the request was a good idea, only that it is the request that was
authorised. Where a verifier has no reference for the authorised effect, it
cannot check equality either; this demo supplies the payload hash from the same
process that made the call.

## Files

| File | What it is |
| --- | --- |
| `demo.py` | starts the proxy, makes one call, mints and verifies the receipt |
| `negative_cases.py` | the tampered and incomplete receipts, checked against `cases.json` |
| `cases.json` | expected verdict and exit code per case |
| `test_demo.py` | asserts the table, the binding, and that no key is committed |
| `firecrawl_mcp_server.py` | the stand-in MCP server |
| `fixtures/example-com.json` | the response it returns |
| `policy.json` | deny by default, allow `firecrawl_scrape` on `https://example.com` |
| `SECURITY.md` | key handling and what this demo does not touch |

`demo-out/` is generated and ignored by git.
