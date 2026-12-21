#!/usr/bin/env python3
"""Checks the SIEM join against the four conditions it claims, and against each way it
can fail.

    python -m unittest -v test_siem_join

The negative cases matter more than the clean one: a join checker that says PASS when
the correlation id differs is worse than no checker at all.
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


class JoinTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp())
        self.out = self.work / "join"
        self.out.mkdir()
        self.payload = json.loads((HERE / "fixtures" / "example-com.json").read_text())
        (self.out / "payload.json").write_text(json.dumps(self.payload, sort_keys=True))

        self.key = PqcKeyPair()
        (self.out / "signer.pub").write_text(self.key.public_key_hex() + "\n")
        self.correlation_id = "7d4c2f8e-1b3a-4c5d-9e0f-aa11bb22cc33"
        self.receipt = siem_join.build_receipt(
            response=self.payload, call_id="call-0001", url=URL, key=self.key,
            source_version="firecrawl-mcp/stand-in", receipt_id=self.correlation_id,
        )
        self.event = siem_join.build_event(
            url=URL, correlation_id=self.correlation_id,
            observed_through=self.receipt["receiver_observation"]["observed_through"],
        )

    def write(self, receipt=None, event=None, payload=None, key_path=None) -> siem_join.JoinResult:
        receipt_path = self.out / "receipt.json"
        event_path = self.out / "siem-event.json"
        payload_path = self.out / "payload.json"
        receipt_path.write_text(json.dumps(receipt if receipt is not None else self.receipt))
        event_path.write_text(json.dumps(event if event is not None else self.event))
        if payload is not None:
            payload_path.write_text(json.dumps(payload))
        return siem_join.check_join(
            receipt_path=receipt_path,
            public_key_path=key_path or (self.out / "signer.pub"),
            event_path=event_path,
            payload_path=payload_path,
        )

    def verdict_of(self, result: siem_join.JoinResult, name: str) -> str:
        return next(c.verdict for c in result.conditions if c.name == name)


class CleanJoin(JoinTestCase):
    def test_all_four_conditions_pass(self) -> None:
        result = self.write()
        self.assertEqual(result.verdict, siem_join.PASS, result.to_dict())
        self.assertEqual(result.exit_code, 0)
        self.assertEqual([c.name for c in result.conditions], ["C1", "C2", "C3", "C4"])

    def test_correlation_id_is_the_receipt_id(self) -> None:
        result = self.write()
        self.assertEqual(result.correlation_id, self.correlation_id)
        self.assertEqual(self.receipt["receiver_observation"]["receipt_id"], self.correlation_id)

    def test_exit_code_matches_verdict(self) -> None:
        self.assertEqual(self.write().exit_code, 0)


class CorrelationFails(JoinTestCase):
    def test_different_correlation_id_fails_c2(self) -> None:
        event = dict(self.event, correlation_ids={"nti-receipt-id": "00000000-0000-0000-0000-000000000000"})
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.FAIL)
        self.assertEqual(result.verdict, siem_join.FAIL)
        self.assertEqual(result.exit_code, 1)

    def test_case_variant_does_not_count(self) -> None:
        event = dict(self.event, correlation_ids={"nti-receipt-id": self.correlation_id.upper()})
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.FAIL)
        self.assertIn("case-insensitive", result.to_dict()["conditions"][1]["detail"])

    def test_missing_correlation_field_is_undecidable(self) -> None:
        event = {k: v for k, v in self.event.items() if k != "correlation_ids"}
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.INCONCLUSIVE)
        self.assertEqual(result.verdict, siem_join.INCONCLUSIVE)
        self.assertEqual(result.exit_code, 2)

    def test_observation_receipt_id_must_agree(self) -> None:
        receipt = json.loads(json.dumps(self.receipt))
        receipt["receiver_observation"]["receipt_id"] = "someone-elses-id"
        result = self.write(receipt=receipt)
        self.assertEqual(self.verdict_of(result, "C2"), siem_join.FAIL)


class SubjectFails(JoinTestCase):
    def test_other_url_fails_c3(self) -> None:
        event = json.loads(json.dumps(self.event))
        event["fetch"]["url"] = "https://example.org"
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C3"), siem_join.FAIL)
        self.assertIn("payload_hash", result.to_dict()["conditions"][2]["detail"])

    def test_blocked_outcome_fails_c3(self) -> None:
        result = self.write(event=dict(self.event, outcome="blocked"))
        self.assertEqual(self.verdict_of(result, "C3"), siem_join.FAIL)

    def test_non_2xx_status_fails_c3(self) -> None:
        event = json.loads(json.dumps(self.event))
        event["fetch"]["http_status"] = 403
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C3"), siem_join.FAIL)

    def test_time_outside_skew_fails_c3(self) -> None:
        event = json.loads(json.dumps(self.event))
        event["fetch"]["ended_at"] = "2020-01-01T00:00:00Z"
        result = self.write(event=event)
        self.assertEqual(self.verdict_of(result, "C3"), siem_join.FAIL)
        self.assertIn("skew", result.to_dict()["conditions"][2]["detail"])

    def test_skew_is_configurable(self) -> None:
        event = json.loads(json.dumps(self.event))
        event["fetch"]["ended_at"] = "2020-01-01T00:00:00Z"
        (self.out / "receipt.json").write_text(json.dumps(self.receipt))
        (self.out / "siem-event.json").write_text(json.dumps(event))
        (self.out / "payload.json").write_text(json.dumps(self.payload))
        result = siem_join.check_join(
            receipt_path=self.out / "receipt.json", public_key_path=self.out / "signer.pub",
            event_path=self.out / "siem-event.json", payload_path=self.out / "payload.json",
            skew_seconds=10 ** 12,
        )
        self.assertEqual(self.verdict_of(result, "C3"), siem_join.PASS)


class PayloadFails(JoinTestCase):
    def test_tampered_payload_fails_c4(self) -> None:
        tampered = dict(self.payload)
        tampered["data"] = dict(tampered.get("data") or {}, markdown="something else entirely")
        result = self.write(payload=tampered)
        self.assertEqual(self.verdict_of(result, "C4"), siem_join.FAIL)
        self.assertEqual(result.verdict, siem_join.FAIL)

    def test_untouched_payload_passes_c4(self) -> None:
        result = self.write()
        self.assertEqual(self.verdict_of(result, "C4"), siem_join.PASS)


class SignatureFails(JoinTestCase):
    def test_other_public_key_fails_c1(self) -> None:
        other = self.work / "other.pub"
        other.write_text(PqcKeyPair().public_key_hex() + "\n")
        result = self.write(key_path=other)
        self.assertEqual(self.verdict_of(result, "C1"), siem_join.FAIL)
        self.assertEqual(result.verdict, siem_join.FAIL)

    def test_edited_root_fails_c1(self) -> None:
        receipt = json.loads(json.dumps(self.receipt))
        receipt["merkle_root"] = "00" * 32
        result = self.write(receipt=receipt)
        self.assertEqual(self.verdict_of(result, "C1"), siem_join.FAIL)

    def test_edited_correlation_after_signing_breaks_the_signature(self) -> None:
        """Changing the id to match a different event breaks C1, not just C2.

        The id is committed by slot 4 of the Merkle root, so it cannot be relabelled
        to fit someone else's event without the signature failing. This is the
        property that makes the join worth anything.
        """
        receipt = json.loads(json.dumps(self.receipt))
        receipt["receipt_id"] = "00000000-0000-0000-0000-000000000000"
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
        (self.out / "receipt.json").write_text("{not json")
        (self.out / "siem-event.json").write_text(json.dumps(self.event))
        (self.out / "payload.json").write_text(json.dumps(self.payload))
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
