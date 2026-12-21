# A crawl, page by page, joined to its SIEM events

Two result pages, two pages that succeeded, one page that failed. Every value here was written by
`python crawl_join.py demo`.

| File | What it is |
| :--- | :--- |
| `page-1.json`, `page-2.json` | `/v2/crawl` results, paginated: the first page carries a `next` link |
| `events.jsonl` | one SIEM event per line: two successes and one failure |
| `errors.json` | the crawl errors endpoint, listing the failed page under its own id |
| `receipt-scr_*.json` | one receipt per page the caller received, signed by the caller |
| `signer.pub` | the caller's public key |
| `crawl-id.txt` | the crawl id, which every event carries as `request_id` |

```console
python crawl_join.py check \
  --crawl-id "$(cat crawl-demo/crawl-id.txt)" \
  --results crawl-demo/page-1.json --results crawl-demo/page-2.json \
  --events crawl-demo/events.jsonl --errors crawl-demo/errors.json \
  --receipts crawl-demo --public-key crawl-demo/signer.pub
```

```text
crawl id    : crawl_65bf8dd9e29e
  joined               scr_crawl_65bf8dd9e29e_alpha C1=PASS C2=PASS C4=PASS C5=PASS
  joined               scr_crawl_65bf8dd9e29e_beta  C1=PASS C2=PASS C4=PASS C5=PASS
  failed-page          scr_crawl_65bf8dd9e29e_gamma
  note        followed 2 result page(s), 2 page(s) in total
pages       : 3 reported, 2 joined, 1 failed and accounted for, 0 unaccounted
crawl join  : PASS (exit 0)
```

## The three details that made this work

Firecrawl confirmed each of these, and each one is a case in the checker:

- **A page that fails does not appear in the results data.** It still emits its own event with a
  failure outcome, and the errors endpoint lists it under the same per-page id. A naive join would
  report that page as missing evidence. Here it is `failed-page`: accounted for, not silently
  dropped, and not counted as agreement either.
- **Large result sets paginate.** The checker requires the `next` chain to be followed, and says how
  many result pages it read.
- **Every event carries the crawl id as `request_id`.** That groups the pages, and a page whose event
  carries some other crawl id is reported rather than ignored.

## What each state means

| State | Meaning | Effect on the verdict |
| :--- | :--- | :--- |
| `joined` | receipt, event and page agree on all four checks | contributes its own verdict |
| `failed-page` | failure event, and the errors endpoint lists it | accounted for, does not lower the verdict |
| `missing-event` | a page the caller received has no event | INCONCLUSIVE |
| `missing-receipt` | the page joins its event, but no receipt was supplied | INCONCLUSIVE |
| `event-without-result` | an event claims a success for a page the caller never received | FAIL |
| `failure-not-listed` | a failure event that the errors endpoint does not list | FAIL |
| `duplicate` | the same scrape id twice in the results, or two events for one page | FAIL |

## The limit, again

Firecrawl's events are not signed by Firecrawl. A page is tied to its event because the scrape id
appears in both, and the page's own bytes are covered by the caller's signature. That is a join
between two records, not an attestation by the crawler, and no amount of checking in this folder
changes it.
