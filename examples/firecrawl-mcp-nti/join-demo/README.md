# Joining an NTI receipt to a Firecrawl SIEM event

Four files, produced by `python siem_join.py demo` and checked by
`python siem_join.py check`:

| File | What it is |
| :--- | :--- |
| `payload.json` | the scrape response the caller received (the fixture page) |
| `receipt.json` | an `nti.receipt.pq/4` receipt signed with ML-DSA-87, whose receipt id is the caller's correlation id |
| `signer.pub` | the caller's public key, hex, pinned by whoever verifies |
| `siem-event.json` | one Firecrawl SIEM audit event in the shape their documentation describes |

```console
python siem_join.py check \
  --receipt join-demo/receipt.json \
  --public-key join-demo/signer.pub \
  --event join-demo/siem-event.json \
  --payload join-demo/payload.json
```

```text
correlation : a9bc7c9c-5136-4785-8630-a20ea9ec35d2
  C1 PASS         receipt verifies offline
  C2 PASS         receipt id equals the event correlation id
  C3 PASS         event URL, status, outcome and time agree
  C4 PASS         payload digest equals the observed response digest
join        : PASS (exit 0)
```

## The four conditions

1. **C1 — the receipt verifies offline** with `nti-conformance`, an implementation that shares no
   signing code with the producer, against the caller's pinned key.
2. **C2 — the correlation id matches, byte for byte.** A case-insensitive match does not count.
   The id is committed by slot 4 of the Merkle root, so relabelling the receipt to fit another
   event breaks C1 as well as C2.
3. **C3 — the event agrees with what the receipt bound.** The URL is recomputed into
   `payload_hash`, the status must be 2xx, the outcome must be `success`, and the event's end time
   must sit within 300 seconds of the receipt's observation.
4. **C4 — the bytes are the bytes that were signed.** The digest of the payload the reader holds
   must equal `receiver_observation.response_digest`.

Exit codes follow the verifier: `0` PASS, `1` FAIL, `2` INCONCLUSIVE, `64` usage error.

## What it establishes, and what it does not

Two independent producers describe one fetch: the caller signs the bytes it received, and Firecrawl
streams an event saying a fetch of that URL happened, under that request, with that status and
outcome, carrying the caller's id. An outside reader holding both can check that the two accounts
agree.

The limits, stated plainly:

- **The event is not signed by Firecrawl.** The join is a correlation, not a cryptographic
  binding. Agreement between two producers is stronger than one producer's word, and it is not the
  same as Firecrawl attesting. Do not describe this as Firecrawl-signed evidence.
- The transport for the correlation id is not pinned down in their documentation at the time of
  writing. This demo models it as a mapping and compares values only, so it does not depend on the
  transport.
- Nothing here says the fetch was authorised. That is the receipt's `decision` slot, reported and
  never rewritten.
- Nothing here says the page's contents were true.

## Failure cases

`tests` in `test_siem_join.py` cover each way the join can break: a different correlation id, a
case variant, a missing correlation field, another URL, a blocked outcome, a 403, a stale
timestamp, a tampered payload, another public key, an edited root, an edited id after signing,
absent inputs and malformed JSON. Run them with:

```console
python -m unittest -v test_siem_join
```
