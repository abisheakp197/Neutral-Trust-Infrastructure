"""The Agentic-Datacenter integration: receipt shape and simulated-time mapping.

The integration lives outside the wheel, so this reaches into
`integrations/agentic-datacenter` by path. It is here rather than in its own
job because CI already builds the extension these tests need.
"""

import hashlib
import json
import sys
import unittest
from pathlib import Path

import ube_foundation

INTEGRATION = Path(__file__).resolve().parents[2] / "integrations" / "agentic-datacenter"
sys.path.insert(0, str(INTEGRATION))

import nti_receipt  # noqa: E402  (path set above)


def independent_root(leaves):
    """RFC 6962 shape recomputed from scratch, to pin the algorithm independently."""
    level = [
        hashlib.sha256(b"nti-s5-leaf-v1:" + bytes.fromhex(leaf)).digest() for leaf in leaves
    ]
    while len(level) > 1:
        nxt = [
            hashlib.sha256(b"nti-s5-node-v1:" + level[i] + level[i + 1]).digest()
            for i in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


class ReceiptTest(unittest.TestCase):
    def setUp(self):
        self.key = ube_foundation.PqcKeyPair()
        self.verifier = ube_foundation.PqcVerifier.from_public_key_hex(self.key.public_key_hex())
        self.request = {"session": "s1", "premises": {"time_ms": 600000}}
        self.nti_request = {"actor": "site-agent", "capability": "chw.set_supply_setpoint.v1"}
        self.nti_response = {"decision": "Allow", "reason": "granted"}
        self.decision = {"schema": "agentic_datacenter.gate.http/1", "verdict": "ALLOW"}
        self.receipt = nti_receipt.build(
            request=self.request,
            nti_request=self.nti_request,
            nti_response=self.nti_response,
            decision=self.decision,
            signing_key=self.key,
        )

    def test_root_matches_an_independent_recomputation(self):
        self.assertEqual(self.receipt["merkle_root"], independent_root(self.receipt["leaves"]))

    def test_a_fresh_receipt_verifies(self):
        self.assertEqual(nti_receipt.verify(self.receipt, self.verifier), [])

    def test_editing_the_verdict_breaks_the_signature(self):
        tampered = json.loads(json.dumps(self.receipt))
        tampered["decision"]["verdict"] = "DENY"
        failures = nti_receipt.verify(tampered, self.verifier)
        self.assertTrue(any("signature" in failure for failure in failures), failures)

    def test_editing_a_leaf_breaks_the_root(self):
        tampered = json.loads(json.dumps(self.receipt))
        tampered["leaves"][0] = "00" * 32
        failures = nti_receipt.verify(tampered, self.verifier)
        self.assertTrue(any("merkle root" in failure for failure in failures), failures)

    def test_another_key_is_refused(self):
        other = ube_foundation.PqcVerifier.from_public_key_hex(
            ube_foundation.PqcKeyPair().public_key_hex()
        )
        failures = nti_receipt.verify(self.receipt, other)
        self.assertTrue(any("other than the one supplied" in failure for failure in failures), failures)

    def test_foreign_merkle_domain_is_refused(self):
        tampered = json.loads(json.dumps(self.receipt))
        tampered["merkle_domain"]["leaf_prefix"] = "raw-0x00"
        failures = nti_receipt.verify(tampered, self.verifier)
        self.assertTrue(any("merkle_domain" in failure for failure in failures), failures)

    def test_an_empty_tree_has_no_root(self):
        with self.assertRaises(ValueError):
            nti_receipt.merkle_root([])


class SimulatedTimeTest(unittest.TestCase):
    def setUp(self):
        import adapter

        self.adapter = adapter

    def test_uses_issued_at_when_the_site_provided_it(self):
        request = {"correlation": {"issued_at": "2026-01-01T00:10:00.000Z"}, "premises": {"time_ms": 1}}
        self.assertEqual(self.adapter.simulated_now(request), "2026-01-01T00:10:00.000Z")

    def test_computes_from_time_ms_and_the_anchor(self):
        request = {
            "correlation": {"time_anchor": "2026-01-01T00:00:00Z"},
            "premises": {"time_ms": 600_000},
        }
        self.assertEqual(self.adapter.simulated_now(request), "2026-01-01T00:10:00.000Z")

    def test_defaults_the_anchor_when_none_is_given(self):
        self.assertEqual(
            self.adapter.simulated_now({"premises": {"time_ms": 1_500}}),
            "2026-01-01T00:00:01.500Z",
        )

    def test_never_falls_back_to_the_wall_clock(self):
        self.assertIsNone(self.adapter.simulated_now({"premises": {}}))


if __name__ == "__main__":
    unittest.main()
