#!/usr/bin/env python3
"""Page-by-page join for a Firecrawl crawl, including the pages that failed.

Firecrawl confirmed on 2026-12-21 how a crawl lines up with its SIEM events:

* every page in `/v2/crawl` results carries `metadata.scrapeId`, and that value
  matches the `scrape_id` on the page's own event, so the join holds per page;
* every event carries the crawl id as its `request_id`, which groups the pages;
* a page that failed does **not** appear in the results data, but still emits an
  event with a failure outcome, and the crawl errors endpoint lists it under the
  same per-page id;
* large result sets paginate, so a reader has to follow every page.

That is enough to check a crawl without Firecrawl changing anything. The
caller signs each page it received; this script joins those receipts to the
events, and treats a failed page as accounted for rather than as a missing one.

    python crawl_join.py demo
    python crawl_join.py check --crawl-id <id> --results join-demo/crawl/page-1.json \\
        --results join-demo/crawl/page-2.json --events join-demo/crawl/events.jsonl \\
        --errors join-demo/crawl/errors.json --receipts join-demo/crawl \\
        --public-key join-demo/crawl/signer.pub

Exit codes: 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 64 usage.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

import siem_join

PASS, FAIL, INCONCLUSIVE = siem_join.PASS, siem_join.FAIL, siem_join.INCONCLUSIVE
EXIT = siem_join.EXIT
SEVERITY = siem_join.SEVERITY
FAIL_STATES = {"duplicate", "event-without-result", "failure-not-listed"}


@dataclass
class PageRow:
    scrape_id: str
    url: str | None
    state: str
    detail: str
    checks: dict = field(default_factory=dict)


@dataclass
class CrawlReport:
    crawl_id: str | None
    pages: list[PageRow] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if not self.pages:
            return INCONCLUSIVE
        seen = {PASS}
        for row in self.pages:
            if row.state in FAIL_STATES:
                seen.add(FAIL)
            elif row.state in ("missing-event", "missing-receipt"):
                seen.add(INCONCLUSIVE)
            for verdict in row.checks.values():
                if verdict != PASS:
                    seen.add(verdict)
        return max(seen, key=lambda v: SEVERITY[v])

    @property
    def exit_code(self) -> int:
        return EXIT[self.verdict]

    def to_dict(self) -> dict:
        joined = [r for r in self.pages if r.state == "joined"]
        return {
            "crawl_id": self.crawl_id,
            "verdict": self.verdict,
            "counts": {
                "pages_reported": len(self.pages),
                "joined": len(joined),
                "failed_and_accounted": len([r for r in self.pages if r.state == "failed-page"]),
                "missing_receipt": len([r for r in self.pages if r.state == "missing-receipt"]),
                "unaccounted": len([r for r in self.pages if r.state in FAIL_STATES or r.state == "missing-event"]),
            },
            "pages": [asdict(r) for r in self.pages],
            "notes": self.notes,
        }


def _page_id(page: dict) -> str | None:
    data = page.get("metadata") if isinstance(page.get("metadata"), dict) else page.get("data", {}).get("metadata")
    return (data or {}).get("scrapeId")


def _page_url(page: dict) -> str | None:
    data = page.get("metadata") if isinstance(page.get("metadata"), dict) else page.get("data", {}).get("metadata")
    return (data or {}).get("sourceURL")


def collect_pages(result_pages: list[dict]) -> tuple[list[dict], list[str]]:
    """Flatten result pages in order and check the next-link chain."""
    pages: list[dict] = []
    notes: list[str] = []
    for index, result in enumerate(result_pages, start=1):
        pages.extend(result.get("data") or [])
        has_next = bool(result.get("next"))
        if index < len(result_pages) and not has_next:
            notes.append(f"result page {index} has no next link but {len(result_pages)} pages were supplied")
        if index < len(result_pages) and has_next is False:
            notes.append(f"pagination gap after page {index}")
    notes.append(f"followed {len(result_pages)} result page(s), {len(pages)} page(s) in total")
    return pages, notes


def _compare_page_id(scrape_id: str, event: dict) -> str:
    """A crawl result item carries metadata at its top level, not under data."""
    in_event = siem_join.scrape_id_from_event(event)
    if in_event is None:
        return INCONCLUSIVE
    return PASS if in_event == scrape_id else FAIL


def _receipt_for(scrape_id: str, receipts: Path | None) -> Path | None:
    if receipts is None:
        return None
    candidate = receipts / f"receipt-{scrape_id}.json"
    return candidate if candidate.exists() else None


def check_crawl(*, crawl_id: str | None, result_pages: list[dict], events: list[dict],
                errors: list[dict] | None = None, receipts: Path | None = None,
                public_key: Path | None = None, tool: str = "firecrawl_crawl",
                skew_seconds: int = siem_join.DEFAULT_SKEW_SECONDS) -> CrawlReport:
    report = CrawlReport(crawl_id=crawl_id)
    pages, notes = collect_pages(result_pages)
    report.notes.extend(notes)

    events_by_id = {}
    for event in events:
        scrape_id = siem_join.scrape_id_from_event(event)
        if scrape_id:
            events_by_id.setdefault(scrape_id, []).append(event)
    error_ids = {str(item.get("id")) for item in (errors or []) if item.get("id")}

    seen: set[str] = set()
    for page in pages:
        scrape_id = _page_id(page) or ""
        url = _page_url(page)
        if scrape_id in seen:
            report.pages.append(PageRow(scrape_id, url, "duplicate",
                                        "the same scrape id appears twice in the results"))
            continue
        seen.add(scrape_id)

        matches = events_by_id.get(scrape_id, [])
        if not matches:
            report.pages.append(PageRow(scrape_id, url, "missing-event",
                                        "no SIEM event carries this page's scrape id"))
            continue
        if len(matches) > 1:
            report.pages.append(PageRow(scrape_id, url, "duplicate",
                                        f"{len(matches)} events share this scrape id"))
            continue

        event = matches[0]
        receipt_path = _receipt_for(scrape_id, receipts)
        if receipt_path and public_key:
            receipt = json.loads(receipt_path.read_text())
            checks = {
                "C1": siem_join.check_c1(receipt_path, public_key).verdict,
                "C2": _compare_page_id(scrape_id, event),
                "C4": siem_join.check_c4_subject(receipt, event, skew_seconds, tool).verdict,
                "C5": siem_join.check_c5_payload(receipt, page).verdict,
            }
            report.pages.append(PageRow(scrape_id, url, "joined",
                                        "receipt, event and page agree", checks))
        else:
            checks = {
                "C1": INCONCLUSIVE,
                "C2": _compare_page_id(scrape_id, event),
                "C4": INCONCLUSIVE,
                "C5": INCONCLUSIVE,
            }
            report.pages.append(PageRow(scrape_id, url, "missing-receipt",
                                        "page joins its event by scrape id, but no receipt was supplied",
                                        checks))

    for scrape_id, matches in events_by_id.items():
        if scrape_id in seen:
            continue
        for event in matches:
            outcome = event.get("outcome")
            if outcome == "success":
                report.pages.append(PageRow(scrape_id, event.get("fetch", {}).get("url"),
                                            "event-without-result",
                                            "the event reports success for a page the results do not contain"))
            elif scrape_id in error_ids:
                report.pages.append(PageRow(scrape_id, event.get("fetch", {}).get("url"),
                                            "failed-page",
                                            f"failure event, and the errors endpoint lists it ({outcome})"))
            else:
                report.pages.append(PageRow(scrape_id, event.get("fetch", {}).get("url"),
                                            "failure-not-listed",
                                            f"failure event with outcome {outcome!r} that the errors endpoint does not list"))

    if crawl_id:
        wrong = [e for e in events if siem_join._as_text(siem_join._lookup(
            e, siem_join.REQUEST_ID_KEYS, ("job", "fetch", "request"))) not in (None, crawl_id)]
        if wrong:
            report.notes.append(f"{len(wrong)} event(s) carry a request_id other than the crawl id")
    return report


def cmd_check(args) -> int:
    result_pages = [json.loads(Path(p).read_text()) for p in args.results]
    events = [json.loads(line) for line in Path(args.events).read_text().splitlines() if line.strip()]
    errors = json.loads(Path(args.errors).read_text()) if args.errors else None
    if isinstance(errors, dict):
        errors = errors.get("errors") or errors.get("data") or []
    report = check_crawl(crawl_id=args.crawl_id, result_pages=result_pages, events=events,
                         errors=errors, receipts=Path(args.receipts) if args.receipts else None,
                         public_key=Path(args.public_key) if args.public_key else None,
                         skew_seconds=args.skew)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"crawl id    : {report.crawl_id}")
        for row in report.pages:
            checks = " ".join(f"{k}={v}" for k, v in sorted(row.checks.items())) or ""
            print(f"  {row.state:<20} {row.scrape_id:<16} {checks}")
            print(f"      {row.detail}")
        for note in report.notes:
            print(f"  note        {note}")
        counts = report.to_dict()["counts"]
        print(f"pages       : {counts['pages_reported']} reported, {counts['joined']} joined, "
              f"{counts['failed_and_accounted']} failed and accounted for, {counts['unaccounted']} unaccounted")
        print(f"crawl join  : {report.verdict} (exit {report.exit_code})")
    return report.exit_code


def build_crawl_demo(out: Path, tool: str = "firecrawl_crawl") -> dict:
    """Three pages, one of them failing, split over two result pages."""
    from ube_foundation import PqcKeyPair

    out.mkdir(parents=True, exist_ok=True)
    crawl_id = f"crawl_{uuid.uuid4().hex[:12]}"
    key = PqcKeyPair()
    (out / "signer.pub").write_text(key.public_key_hex() + "\n")

    manifest = {"pages": [], "events": [], "errors": []}
    for index, slug in enumerate(("alpha", "beta"), start=1):
        page = {
            "markdown": f"# {slug}\n\npage {index}",
            "metadata": {"title": slug, "sourceURL": f"https://example.com/{slug}",
                         "statusCode": 200, "scrapeId": f"scr_{crawl_id}_{slug}"},
        }
        receipt = siem_join.build_receipt(
            response=page, call_id=f"call-{slug}", url=page["metadata"]["sourceURL"], key=key,
            source_version="firecrawl-mcp/stand-in", receipt_id=str(uuid.uuid4()),
            tool=tool)
        (out / f"receipt-{page['metadata']['scrapeId']}.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        event = siem_join.build_event(
            url=page["metadata"]["sourceURL"], scrape_id=page["metadata"]["scrapeId"],
            observed_through=receipt["receiver_observation"]["observed_through"],
            request_id=crawl_id, audit_metadata={"username": "crawl-demo"})
        manifest["pages"].append(page)
        manifest["events"].append(event)

    failed_id = f"scr_{crawl_id}_gamma"
    manifest["events"].append(siem_join.build_event(
        url="https://example.com/gamma", scrape_id=failed_id,
        observed_through=manifest["events"][0]["fetch"]["ended_at"],
        request_id=crawl_id, http_status=504, outcome="failure",
        audit_metadata={"username": "crawl-demo"}))
    manifest["errors"].append({"id": failed_id, "url": "https://example.com/gamma",
                               "error": "upstream timeout"})

    first, second = manifest["pages"][:1], manifest["pages"][1:]
    (out / "page-1.json").write_text(json.dumps(
        {"status": "completed", "data": first, "next": "https://api.firecrawl.dev/v2/crawl/x?skip=1"},
        indent=2, sort_keys=True) + "\n")
    (out / "page-2.json").write_text(json.dumps(
        {"status": "completed", "data": second, "next": None}, indent=2, sort_keys=True) + "\n")
    (out / "events.jsonl").write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in manifest["events"]))
    (out / "errors.json").write_text(json.dumps({"errors": manifest["errors"]}, indent=2) + "\n")
    (out / "crawl-id.txt").write_text(crawl_id + "\n")
    return {"crawl_id": crawl_id, "pages": 2, "failed": 1}


def cmd_demo(args) -> int:
    out = Path(args.out)
    summary = build_crawl_demo(out)
    report = check_crawl(
        crawl_id=summary["crawl_id"],
        result_pages=[json.loads((out / "page-1.json").read_text()),
                      json.loads((out / "page-2.json").read_text())],
        events=[json.loads(l) for l in (out / "events.jsonl").read_text().splitlines() if l.strip()],
        errors=json.loads((out / "errors.json").read_text())["errors"],
        receipts=out, public_key=out / "signer.pub",
    )
    print(f"wrote {out}/page-1.json page-2.json events.jsonl errors.json receipts, signer.pub")
    print(f"crawl id    : {summary['crawl_id']}")
    for row in report.pages:
        checks = " ".join(f"{k}={v}" for k, v in sorted(row.checks.items())) or ""
        print(f"  {row.state:<20} {row.scrape_id:<28} {checks}")
        print(f"      {row.detail}")
    for note in report.notes:
        print(f"  note        {note}")
    counts = report.to_dict()["counts"]
    print(f"pages       : {counts['pages_reported']} reported, {counts['joined']} joined, "
          f"{counts['failed_and_accounted']} failed and accounted for, {counts['unaccounted']} unaccounted")
    print(f"crawl join  : {report.verdict} (exit {report.exit_code})")
    return report.exit_code


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="join every page of a crawl to its own event")
    check.add_argument("--crawl-id", default=None)
    check.add_argument("--results", action="append", required=True,
                       help="one /v2/crawl results page, repeat in order")
    check.add_argument("--events", required=True, help="JSONL, one SIEM event per line")
    check.add_argument("--errors", default=None, help="crawl errors endpoint output")
    check.add_argument("--receipts", default=None, help="directory of receipt-<scrape_id>.json")
    check.add_argument("--public-key", default=None)
    check.add_argument("--skew", type=int, default=siem_join.DEFAULT_SKEW_SECONDS)
    check.add_argument("--json", action="store_true")
    check.set_defaults(func=cmd_check)
    demo = sub.add_parser("demo", help="write a two-result-page crawl with one failed page")
    demo.add_argument("--out", default=str(Path(__file__).resolve().parent / "crawl-demo"))
    demo.set_defaults(func=cmd_demo)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
