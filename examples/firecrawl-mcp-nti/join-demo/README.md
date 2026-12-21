# Joining an NTI receipt to a Firecrawl SIEM event

Firecrawl does not sign its SIEM audit events. It does not have to: the join below uses identifiers
their product already emits, and the stronger of the two sits inside the response body that the
receipt hashes.

Four files, written by `python siem_join.py demo` and checked by `python siem_join.py check`:

| File | What it is |
| :--- | :--- |
| `payload.json` | the scrape response the caller received (the fixture page) |
| `receipt.json` | an `nti.receipt.pq/4` receipt, signed with ML-DSA-87, whose response digest covers that payload |
| `signer.pub` | the caller's public key, hex, pinned by whoever verifies |
| `siem-event.json` | one SIEM audit event in the shape Firecrawl described on 2026-12-20 |

```console
python siem_join.py check \
  --receipt join-demo/receipt.json \
  --public-key join-demo/signer.pub \
  --event join-demo/siem-event.json \
  --payload join-demo/payload.json
```

```text
receipt id  : 7716f94b-9b39-4fcd-aba3-5d69734ea672
scrape id   : fixture-0001
  C1 PASS         receipt verifies offline
  C2 PASS         event scrape_id equals the scrapeId in the signed response
  C3 PASS         auditMetadata echoed verbatim
  C4 PASS         event URL, status, outcome and time agree
  C5 PASS         payload digest equals the observed response digest
  note        request_id req_58fefe5aa65641b9 groups every URL of one API request
join        : PASS (exit 0)
```

## The two identifiers, as Firecrawl describes them

Confirmed by their team:

- **`scrape_id`** — per fetch. The same value is returned to the caller as `metadata.scrapeId` in
  the scrape response. For `/v2/crawl` and `/v2/batch/scrape`, `request_id` matches the top-level
  job `id` those endpoints return; for a single `/v2/scrape`, `request_id` is not returned to the
  caller at all.
- **`auditMetadata`** — an object in the **request body** (not a header), available on scrape, batch
  scrape, crawl, search, extract, agent and parse. The validated shape today accepts a `username`
  string of up to 1,024 characters. The emitter echoes it verbatim, and on a **Cribl** destination
  it appears unchanged at the top level of the JSON. On **Microsoft Sentinel**, the customer's Data
  Collection Rule maps fields into the ASIM schema, so any renaming happens in the customer's DCR,
  not in Firecrawl's emitter.

That difference decides which identifier to join on. `metadata.scrapeId` is inside the bytes the
receipt signs, so a reader needs to trust nobody. `auditMetadata` is chosen by the caller, so it can
only corroborate.

## The five checks

| | Check | Depends on | Failure it catches |
| :--- | :--- | :--- | :--- |
| C1 | receipt verifies offline with `nti-conformance` against a pinned key | pinned key | wrong key, edited root, edited body |
| C2 | event `scrape_id` equals `payload.data.metadata.scrapeId` | Firecrawl's own id, inside the hash | another fetch's event, an id edited inside the payload |
| C3 | `auditMetadata` echoed verbatim | the caller's chosen value | rewritten metadata; on Sentinel expect a DCR rename, and C2 still stands |
| C4 | event URL, 2xx, `success`, within 300 seconds | the receipt's `payload_hash` and timestamps | different URL, 403, `blocked`, stale event |
| C5 | payload digest equals `response_digest` | the receipt's signature | substituted response bytes |

C3 is skipped when no `auditMetadata` was sent: an unsent field is not a pass, and reporting it as
one would be a lie. Exit codes follow the verifier: `0` PASS, `1` FAIL, `2` INCONCLUSIVE, `64` usage
error.

## What it establishes, and what it does not

The chain for one fetch:

```text
event.scrape_id == payload.data.metadata.scrapeId
                 -> response_digest      (C5)
                 -> Merkle root          (C1)
                 -> signature
```

A reader holding the SIEM event and the payload can check that the event describes the same fetch
as the signed record, that the fetch succeeded at that URL at that time, and that the payload in
front of them is the payload that was signed. Neither Firecrawl nor the caller has to be trusted for
the identifier itself.

The limits, stated rather than implied:

- **The event is not signed by Firecrawl.** The join is an equality between two records, not an
  attestation by the producer. Two independent records agreeing is stronger than one, and it is not
  the same as Firecrawl signing.
- Exact JSON key names beyond the ones their team used in prose are modelled here and may need
  adjusting against a live event; the parsers accept `scrape_id`/`scrapeId` at the top level or under
  `fetch`, `job`, `request`, `data`.
- Nothing here says the fetch was authorised. That is the receipt's `decision` slot, reported and
  never rewritten.
- Nothing here says the page's contents were true.

## Failure cases

`test_siem_join.py` covers each way the join can break: another `scrape_id`, an event without one, a
payload without `scrapeId`, an id edited inside the payload (which breaks C2 and C5 together),
absent `auditMetadata`, rewritten `auditMetadata`, a receipt id changed after signing (breaks C1 and
leaves C2 standing, because C2 does not use the caller's id), another URL, a blocked outcome, a 403,
a stale timestamp, a configurable skew, a tampered payload, a foreign public key, an edited root,
absent inputs and malformed JSON.

```console
python -m unittest -v test_siem_join
```
