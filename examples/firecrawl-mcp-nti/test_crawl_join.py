#!/usr/bin/env python3
"""Crawl join: every page in the results, every failure event, and the ways it can lie.

    python -m unittest -v test_crawl_join
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import crawl_join


class CrawlBase(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp()) / "crawl"
        self.summary = crawl_join.build_crawl_demo(self.dir)
        self.crawl_id = self.summary["crawl_id"]
        self.pages = [json.loads((self.dir / "page-1.json").read_text()),
                      json.loads((self.dir / "page-2.json").read_text())]
        self.events = [json.loads(line) for line in
                       (self.dir / "events.jsonl").read_text().splitlines() if line.strip()]
        self.errors = json.loads((self.dir / "errors.json").read_text())["errors"]

    def run_check(self, pages=None, events=None, errors=None, receipts=True):
        return crawl_join.check_crawl(
            crawl_id=self.crawl_id,
            result_pages=self.pages if pages is None else pages,
            events=self.events if events is None else events,
            errors=self.errors if errors is None else errors,
            receipts=self.dir if receipts else None,
            public_key=(self.dir / "signer.pub") if receipts else None,
        )

    def states(self, report):
        return {row.scrape_id: row.state for row in report.pages}


class CleanCrawl(CrawlBase):
    def test_two_result_pages_join_and_the_failed_page_is_accounted(self) -> None:
        report = self.run_check()
        self.assertEqual(report.verdict, crawl_join.PASS, report.to_dict())
        self.assertEqual(report.exit_code, 0)
        counts = report.to_dict()["counts"]
        self.assertEqual(counts["joined"], 2)
        self.assertEqual(counts["failed_and_accounted"], 1)
        self.assertEqual(counts["unaccounted"], 0)

    def test_each_joined_page_passes_all_four_checks(self) -> None:
        report = self.run_check()
        joined = [row for row in report.pages if row.state == "joined"]
        self.assertTrue(joined)
        for row in joined:
            self.assertEqual(set(row.checks), {"C1", "C2", "C4", "C5"})
            self.assertEqual(set(row.checks.values()), {"PASS"}, row)

    def test_pagination_is_reported(self) -> None:
        report = self.run_check()
        self.assertTrue(any("2 result page" in note for note in report.notes), report.notes)


class PagesMissingEvidence(CrawlBase):
    def test_page_without_event_is_undecidable(self) -> None:
        report = self.run_check(events=self.events[1:])   # alpha's event is gone
        states = self.states(report)
        self.assertIn("missing-event", states.values())
        self.assertEqual(report.verdict, crawl_join.INCONCLUSIVE)
        self.assertEqual(report.exit_code, 2)

    def test_missing_receipt_keeps_the_join_but_not_the_verdict(self) -> None:
        report = self.run_check(receipts=False)
        self.assertEqual(report.verdict, crawl_join.INCONCLUSIVE)
        for row in report.pages:
            if row.state == "missing-receipt":
                self.assertEqual(row.checks["C2"], crawl_join.PASS)
                self.assertEqual(row.checks["C5"], crawl_join.INCONCLUSIVE)


class EventsThatLie(CrawlBase):
    def test_success_event_without_a_result_fails(self) -> None:
        ghost = dict(self.events[0])
        ghost["scrape_id"] = "scr_not_in_results"
        report = self.run_check(events=self.events + [ghost])
        self.assertIn("event-without-result", self.states(report).values())
        self.assertEqual(report.verdict, crawl_join.FAIL)

    def test_failure_event_missing_from_the_errors_endpoint_fails(self) -> None:
        report = self.run_check(errors=[])
        self.assertIn("failure-not-listed", self.states(report).values())
        self.assertEqual(report.verdict, crawl_join.FAIL)

    def test_duplicate_scrape_id_in_results_fails(self) -> None:
        duplicated = {"status": "completed", "data": [self.pages[0]["data"][0]], "next": None}
        report = self.run_check(pages=self.pages + [duplicated])
        self.assertIn("duplicate", self.states(report).values())
        self.assertEqual(report.verdict, crawl_join.FAIL)

    def test_two_events_for_one_page_fails(self) -> None:
        report = self.run_check(events=self.events + [self.events[0]])
        self.assertIn("duplicate", self.states(report).values())
        self.assertEqual(report.verdict, crawl_join.FAIL)


class PayloadTampered(CrawlBase):
    def test_edited_page_after_signing_fails_c5(self) -> None:
        pages = [json.loads(json.dumps(self.pages[0])), self.pages[1]]
        pages[0]["data"][0]["markdown"] = "rewritten after the receipt was signed"
        report = self.run_check(pages=pages)
        self.assertEqual(report.verdict, crawl_join.FAIL)
        first = next(row for row in report.pages if row.checks)
        self.assertEqual(first.checks["C5"], crawl_join.FAIL)


class Boundary(unittest.TestCase):
    def test_module_docstring_states_the_limit(self) -> None:
        text = (Path(__file__).resolve().parent / "crawl_join.py").read_text()
        self.assertIn("without Firecrawl changing anything", text)


if __name__ == "__main__":
    unittest.main()
