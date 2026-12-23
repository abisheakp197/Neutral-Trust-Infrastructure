#!/usr/bin/env python3
"""Receipts over Temporal activity attempts, success and failure alike.

    python -m unittest -v test_receipt

The execution callable is a real coroutine, not a mock of our code. The only
stand-in is Temporal's own execution boundary, which cannot run without a server.
Everything below that boundary — identity, digest, receipt, signature, sink — is
the code that would run in a worker.
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import interceptor
import nti_receipt
from nti_conformance.canonical import canonical_bytes, sha256_hex
from ube_foundation import PqcKeyPair


class ReceiptBase(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())
        self.key = PqcKeyPair()
        self.written: list[dict] = []
        self.minter = nti_receipt.ReceiptMinter(self.key, self.written.append)
        self.identity = interceptor.ExecutionIdentity(
            namespace="prod", workflow_id="wf-123", run_id="run-abc",
            activity_type="refund", attempt=1)
        self.input = {"amount": 4200, "order": "A-1"}

    def observe(self, call) -> object:
        return asyncio.run(interceptor.observe(self.minter, self.identity, self.input, call))

    def verify(self, receipt: dict) -> dict:
        work = self.dir / "receipt.json"
        work.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        pub = self.dir / "signer.pub"
        pub.write_text(self.key.public_key_hex() + "\n")
        out = subprocess.run(
            [sys.executable, "-m", "nti_conformance.cli", "--receipt", str(work),
             "--public-key", str(pub), "--json"],
            capture_output=True, text=True)
        return json.loads(out.stdout)


class SuccessMints(ReceiptBase):
    def test_one_receipt_per_attempt_and_the_result_passes_through(self) -> None:
        async def call():
            return {"refunded": True}

        result = self.observe(call)
        self.assertEqual(result, {"refunded": True})
        self.assertEqual(len(self.written), 1)
        self.assertEqual(self.written[0]["receiver_observation"]["reason_code"], "executed")

    def test_receipt_verifies_offline(self) -> None:
        async def call():
            return {"refunded": True}

        self.observe(call)
        receipt = self.written[0]
        self.assertEqual(receipt["schema"], "nti.receipt.pq/4")
        self.assertEqual(self.verify(receipt)["final_verdict"], "PASS")

    def test_payload_hash_names_the_activity(self) -> None:
        async def call():
            return 1

        self.observe(call)
        expected = sha256_hex(canonical_bytes({
            "tool": "temporal_activity", "url": "temporal://prod/wf-123/refund"}))
        self.assertEqual(self.written[0]["action"]["payload_hash"], expected)

    def test_attempt_id_carries_run_and_attempt(self) -> None:
        async def call():
            return 1

        self.observe(call)
        self.assertEqual(self.written[0]["receiver_observation"]["attempt_id"], "run-abc:1")


class FailureMints(ReceiptBase):
    def test_failure_mints_a_receipt_and_reraises(self) -> None:
        class Upstream(Exception):
            pass

        async def call():
            raise Upstream("card declined")

        with self.assertRaises(Upstream):
            self.observe(call)
        self.assertEqual(len(self.written), 1)
        receipt = self.written[0]
        self.assertEqual(receipt["receiver_observation"]["reason_code"], "failed")
        # The error string is hashed, not stored: the receipt says a failure happened
        # and the digest pins which failure, without writing customer data into a log.
        self.assertNotIn("card declined", json.dumps(receipt))

    def test_failure_receipt_still_verifies(self) -> None:
        async def call():
            raise RuntimeError("boom")

        with self.assertRaises(RuntimeError):
            self.observe(call)
        self.assertEqual(self.verify(self.written[0])["final_verdict"], "PASS")

    def test_success_and_failure_have_different_digests(self) -> None:
        async def ok():
            return 1

        async def bad():
            raise RuntimeError("no")

        self.observe(ok)
        with self.assertRaises(RuntimeError):
            self.observe(bad)
        digests = {r["receiver_observation"]["response_digest"] for r in self.written}
        self.assertEqual(len(digests), 2)

    def test_retry_attempts_produce_separate_receipts(self) -> None:
        async def call():
            return 1

        for attempt in (1, 2, 3):
            identity = interceptor.ExecutionIdentity(
                namespace="prod", workflow_id="wf-123", run_id="run-abc",
                activity_type="refund", attempt=attempt)
            asyncio.run(interceptor.observe(self.minter, identity, self.input, call))
        ids = [r["receiver_observation"]["attempt_id"] for r in self.written]
        self.assertEqual(ids, ["run-abc:1", "run-abc:2", "run-abc:3"])


class SinkWrites(ReceiptBase):
    def test_jsonl_sink_appends_one_line_per_receipt(self) -> None:
        path = self.dir / "receipts" / "worker.jsonl"
        minter = nti_receipt.ReceiptMinter(self.key, interceptor.jsonl_sink(path))

        async def call():
            return 1

        for _ in range(2):
            asyncio.run(interceptor.observe(minter, self.identity, self.input, call))
        lines = path.read_text().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(json.loads(line)["schema"] == "nti.receipt.pq/4" for line in lines))


class Boundary(unittest.TestCase):
    def test_the_receipt_layer_does_not_import_temporalio(self) -> None:
        source = (Path(__file__).resolve().parent / "nti_receipt.py").read_text()
        self.assertNotIn("temporalio", source)

    def test_readme_states_what_a_receipt_does_not_prove(self) -> None:
        text = (Path(__file__).resolve().parent / "README.md").read_text().lower()
        self.assertIn("does not prove", text)


if __name__ == "__main__":
    unittest.main()
