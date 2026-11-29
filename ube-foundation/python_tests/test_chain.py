"""Delegation chains from Python: linking a child, and reading the chain report.

Mirrors `tests/ancestor_revocation.rs` for the cases a Python caller can reach,
so the binding and the core cannot drift apart on the vocabulary.
"""

import json
import unittest

import ube_foundation

ISSUER = "principal"
CAPABILITY = "payments:send"
NOW = "2026-01-01T00:10:00Z"


class ChainTest(unittest.TestCase):
    def setUp(self):
        self.issuer = ube_foundation.Ed25519KeyPair()
        self.engine = ube_foundation.TrustEngine()
        self.engine.grant(ISSUER, CAPABILITY)
        self.engine.register_issuer_key(ISSUER, self.issuer.public_key_bytes())

    def build_parent(self, requires_status_check=None):
        builder = ube_foundation.TokenBuilder("parent", ISSUER, CAPABILITY)
        if requires_status_check is not None:
            builder.requires_status_check(requires_status_check)
        return builder.sign(self.issuer.private_key_bytes())

    def build_child(self, parent_json, declare_parent=True):
        builder = ube_foundation.TokenBuilder("child", ISSUER, CAPABILITY)
        if declare_parent:
            builder.parent_from_json(parent_json)
        return builder.sign(self.issuer.private_key_bytes())

    def decide(self, child_json):
        request = {
            "id": "req-1",
            "actor": "sub_agent",
            "capability": CAPABILITY,
            "action": "execute",
            "input": {},
            "token": json.loads(child_json),
        }
        return json.loads(self.engine.evaluate_at(json.dumps(request), NOW))

    def test_a_child_without_a_parent_still_evaluates(self):
        child = self.build_child(None, declare_parent=False)
        decision = self.decide(child)
        self.assertEqual(decision["decision"], "Allow")
        self.assertEqual(decision["chain"]["authority_status"], "valid")

    def test_revoked_parent_denies_the_child(self):
        parent = self.build_parent()
        self.engine.register_parent_token(parent)
        child = self.build_child(parent)
        self.engine.revoke_token("parent")

        decision = self.decide(child)
        self.assertEqual(decision["decision"], "Deny")
        self.assertEqual(decision["reason"], "REVOKED@0")
        self.assertEqual(decision["chain"]["authority_status"], "invalid")
        self.assertFalse(decision["chain"]["cascade_complete"])

    def test_active_parent_is_allowed(self):
        parent = self.build_parent()
        self.engine.register_parent_token(parent)
        child = self.build_child(parent)
        self.engine.set_status_observation("parent", "active")

        decision = self.decide(child)
        self.assertEqual(decision["decision"], "Allow")
        self.assertEqual(decision["chain"]["authority_status"], "valid")

    def test_unestablished_status_is_denied_under_the_default_policy(self):
        parent = self.build_parent(requires_status_check=True)
        self.engine.register_parent_token(parent)
        child = self.build_child(parent)

        decision = self.decide(child)
        self.assertEqual(decision["decision"], "Deny")
        self.assertEqual(decision["reason"], "REVOCATION_UNVERIFIED@0")
        self.assertEqual(decision["chain"]["authority_status"], "indeterminate")

    def test_explicit_no_check_declaration_is_allowed_and_reported_unchecked(self):
        parent = self.build_parent(requires_status_check=False)
        self.engine.register_parent_token(parent)
        child = self.build_child(parent)
        self.engine.set_chain_policy("if_declared")

        decision = self.decide(child)
        self.assertEqual(decision["decision"], "Allow")
        ancestor = [
            link
            for link in decision["chain"]["links"]
            if link["role"] == "ancestor"
        ][0]
        self.assertFalse(ancestor["status_check_attempted"])
        self.assertFalse(ancestor["status_check_required"])
        self.assertIsNone(ancestor["status"])

    def test_never_still_honours_a_locally_known_revocation(self):
        """`never` means "consult no source", not "ignore what I know"."""
        parent = self.build_parent()
        self.engine.register_parent_token(parent)
        child = self.build_child(parent)
        self.engine.set_chain_policy("never")
        self.engine.revoke_token("parent")

        decision = self.decide(child)
        self.assertEqual(decision["decision"], "Deny")
        self.assertEqual(decision["reason"], "REVOKED@0")

    def test_the_control_bypass_is_reachable_only_by_name(self):
        """The conformance control exists, but only when asked for explicitly."""
        self.engine.set_chain_policy("skip_ancestor_status")
        parent = self.build_parent()
        self.engine.register_parent_token(parent)
        child = self.build_child(parent)
        self.engine.revoke_token("parent")

        # With the check bypassed, a revoked parent is no longer noticed. That
        # is what makes a passing suite meaningful, and why this is not a policy.
        decision = self.decide(child)
        self.assertEqual(decision["decision"], "Allow")

    def test_unknown_policy_name_is_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.set_chain_policy("sometimes")

    def test_unknown_status_name_is_rejected(self):
        with self.assertRaises(ValueError):
            self.engine.set_status_observation("parent", "probably-fine")


if __name__ == "__main__":
    unittest.main()
