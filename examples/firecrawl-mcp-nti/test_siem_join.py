#!/usr/bin/env python3
"""Checks the SIEM join against every condition it claims, and against each way it can
be made to lie.

    python -m unittest -v test_siem_join

The negative cases matter more than the clean one: a checker that says PASS when the
scrape id differs is worse than no checker at all. The two joins are also tested for
independence, because the scrape-id join must not depend on the caller's own id.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import siem_join
from ube_foundation import PqcKeyPair

HERE = Path(__file__).resolve().parent
URL = "https://example.com"
RECEIPT_ID = "7d4c2f8e-1b3a-4c5d-9e0f-aa11bb22cc33"


class JoinTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.out = Path(tempfile.mkdtemp()) / "join"
        self.out.mkdir()
        self.payload = json.loads((HERE / "fixtures" / "example-com.json").read_text())
        self.scrape_id = self.payload["data"]["metadata"]["scrapeId"]

        self.key = PqcKeyPair()
        (self.out / "signer.pub").write_text(self.key.public_key_hex() + "\n")
        self.receipt = siem_join.build_receipt(
            response=self.payload, call_id="call-0001", url=URL, key=self.key,
            source_version="firecrawl-mcp/stand-in", receipt_id=RECEIPT_ID,
        )
        self.event = siem_join.build_event(
            url=URL, scrape_id=self.scrape_id,
            observed_through=self.receipt["receiver_observation"]["observed_through"],
            audit_metadata={"username": RECEIPT_ID},
        )

    def write(self, receipt=None, event=None, payload=None, key_path=None, **kwargs):
        receipt_path = self.out / "receipt.json"
        event_path = self.out / "siem-event.json"
        payload_path = self.out / "payload.json"
        receipt_path.write_text(json.dumps(receipt if receipt is not None else self.receipt))
        event_path.write_text(json.dumps(event if event is not None else self.event))
        payload_path.write_text(json.dumps(payload if payload is not None else self.payload))
        return siem_join.check_join(
            receipt_path=receipt_path,
            public_key_path=key_path or (self.out / "signer.pub"),
            event_path=event_path,
            payload_path=payload_path,
            **kwargs,
        )

    def verdict_of(self, result, name: str) -> str:
        return next(c.verdict for c in result.conditions if c.name == name)

    def check_names(self, result) -> list[str]:
        return [c.name for c in result.conditions]


class CleanJoin(JoinTestCase):
    def test_every_check_passes(self) -> None:
        result = self.write()
        self.assertEqual(result.verdict, siem_join.PASS, result.to_dict())
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(self.check_names(result), ["C1", "C2", "C3", "C4", "C5"])

    def test_join_key_is_firecrawls_own_scrape_id(self) -> None:
        result = self.write()
        self.assertEqual(result.scrape_id, self.scrape_id)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.PASS)

    def test_request_id_is_reported_not_used(self) -> None:
        result = self.write()
        self.assertTrue(any("request_id" in n for n in result.notes), result.notes)


class ScrapeIdFails(JoinTestCase):
    def test_other_scrape_id_fails_c2(self) -> None:
        result = self.write(event=dict(self.event, scrape_id="fixture-9999"))
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.FAIL)
        self.assertEqual(result.verdict, siem_join.FAIL)
        self.assertEqual(result.exit_code, 1)

    def test_event_without_scrape_id_is_undecidable(self) -> None:
        event = {k: v for k, v in self.event.items() if k != "scrape_id"}
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.INCONCLUSIVE)
        self.assertEqual(result.exit_code, 2)

    def test_payload_without_scrape_id_is_undecidable(self) -> None:
        payload = json.loads(json.dumps(self.payload))
        payload["data"]["metadata"].pop("scrapeId")
        receipt = siem_join.build_receipt(
            response=payload, call_id="call-0002", url=URL, key=self.key,
            source_version="firecrawl-mcp/stand-in", receipt_id=RECEIPT_ID,
        )
        result = self.write(receipt=receipt, payload=payload)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.INCONCLUSIVE)

    def test_editing_the_id_inside_the_payload_breaks_both_joins(self) -> None:
        """The scrape id lives in the hashed body, so changing it breaks C5 and C2."""
        payload = json.loads(json.dumps(self.payload))
        payload["data"]["metadata"]["scrapeId"] = "fixture-9999"
        result = self.write(payload=payload)
        self.assertEqual(self.verdict_of(result, "C5"), siem_join.FAIL)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.FAIL)


class AuditMetadataIsSeparate(JoinTestCase):
    def test_absent_metadata_is_not_a_pass_and_not_a_failure(self) -> None:
        event = {k: v for k, v in self.event.items() if k != "audit_metadata"}
        result = self.write(event=event)
        self.assertNotIn("C3", self.check_names(result))
        self.assertEqual(result.verdict, siem_join.PASS)
        self.assertTrue(any("does not apply" in n for n in result.notes), result.notes)

    def test_verbatim_metadata_passes_c3(self) -> None:
        result = self.write()
        self.assertEqual(self.verdict_of(result, "C3"), siem_join.PASS)

    def test_renamed_metadata_fails_c3_but_the_scrape_join_stands(self) -> None:
        result = self.write(event=dict(self.event, audit_metadata={"username": "rewritten-by-a-dcr"}))
        self.assertEqual(self.verdict_of(result, "C3"), siem_join.FAIL)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.PASS)
        detail = next(c.detail for c in result.conditions if c.name == "C3")
        self.assertIn("DCR", detail)

    def test_changing_the_receipt_id_after_signing_breaks_c1_not_c2(self) -> None:
        """C2 does not depend on the caller's id, which is the point of using theirs."""
        receipt = json.loads(json.dumps(self.receipt))
        receipt["receipt_id"] = "00000000-0000-0000-0000-000000000000"
        result = self.write(receipt=receipt)
        self.assertEqual(self.verdict_of(result, "C1"), siem_join.FAIL)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.PASS)


class SubjectFails(JoinTestCase):
    def test_other_url_fails_c4(self) -> None:
        event = json.loads(json.dumps(self.event))
        event["fetch"]["url"] = "https://example.org"
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C4"), siem_join.FAIL)
        self.assertIn("payload_hash", next(c.detail for c in result.conditions if c.name == "C4"))

    def test_blocked_outcome_fails_c4(self) -> None:
        result = self.write(event=dict(self.event, outcome="blocked"))
        self.assertEqual(self.verdict_of(result, "C4"), siem_join.FAIL)

    def test_non_2xx_status_fails_c4(self) -> None:
        event = json.loads(json.dumps(self.event))
        event["fetch"]["http_status"] = 403
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C4"), siem_join.FAIL)

    def test_time_outside_skew_fails_c4(self) -> None:
        event = json.loads(json.dumps(self.event))
        event["fetch"]["ended_at"] = "2020-01-01T00:00:00Z"
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C4"), siem_join.FAIL)
        self.assertIn("skew", next(c.detail for c in result.conditions if c.name == "C4"))

    def test_skew_is_configurable(self) -> None:
        event = json.loads(json.dumps(self.event))
        event["fetch"]["ended_at"] = "2020-01-01T00:00:00Z"
        result = self.write(event=event, skew_seconds=10 ** 12)
        self.assertEqual(self.verdict_of(result, "C4"), siem_join.PASS)


class PayloadFails(JoinTestCase):
    def test_tampered_payload_fails_c5(self) -> None:
        payload = json.loads(json.dumps(self.payload))
        payload["data"]["markdown"] = "something else entirely"
        result = self.write(payload=payload)
        self.assertEqual(self.verdict_of(result, "C5"), siem_join.FAIL)
        self.assertEqual(result.verdict, siem_join.FAIL)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.PASS)


class SignatureFails(JoinTestCase):
    def test_other_public_key_fails_c1(self) -> None:
        other = self.out / "other.pub"
        other.write_text(PqcKeyPair().public_key_hex() + "\n")
        result = self.write(key_path=other)
        self.assertEqual(self.verdict_of(result, "C1"), siem_join.FAIL)

    def test_edited_root_fails_c1(self) -> None:
        receipt = json.loads(json.dumps(self.receipt))
        receipt["merkle_root"] = "00" * 32
        result = self.write(receipt=receipt)
        self.assertEqual(self.verdict_of(result, "C1"), siem_join.FAIL)


class InputsMissing(JoinTestCase):
    def test_absent_event_is_undecidable(self) -> None:
        (self.out / "receipt.json").write_text(json.dumps(self.receipt))
        (self.out / "payload.json").write_text(json.dumps(self.payload))
        result = siem_join.check_join(
            receipt_path=self.out / "receipt.json", public_key_path=self.out / "signer.pub",
            event_path=self.out / "missing.json", payload_path=self.out / "payload.json",
        )
        self.assertEqual(result.verdict, siem_join.INCONCLUSIVE)
        self.assertEqual(result.exit_code, 2)

    def test_broken_json_is_undecidable(self) -> None:
        result = self.write()
        (self.out / "receipt.json").write_text("{not json")
        result = siem_join.check_join(
            receipt_path=self.out / "receipt.json", public_key_path=self.out / "signer.pub",
            event_path=self.out / "siem-event.json", payload_path=self.out / "payload.json",
        )
        self.assertEqual(result.verdict, siem_join.INCONCLUSIVE)


class BoundaryIsStated(unittest.TestCase):
    def test_readme_does_not_claim_firecrawl_signs_the_event(self) -> None:
        text = (HERE / "join-demo" / "README.md").read_text().lower()
        self.assertIn("not signed by firecrawl", text)


if __name__ == "__main__":
    unittest.main()
