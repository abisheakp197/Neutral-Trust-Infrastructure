"""Cross-signed key rotation."""

import unittest

from nti_neutral import transition

OLD = bytes.fromhex("11" * 32)
NEW = bytes.fromhex("22" * 32)
WHEN = "2027-05-18T00:00:00Z"


class AcceptTest(unittest.TestCase):
    def test_a_statement_signed_by_both_keys_is_accepted(self):
        result = transition.verify(transition.build(OLD, NEW, WHEN))
        self.assertEqual(result.verdict, "accept", result.reasons)

    def test_the_effective_date_is_part_of_what_was_signed(self):
        statement = transition.build(OLD, NEW, WHEN)
        statement["effective_at"] = "2027-01-01T00:00:00Z"
        self.assertEqual(transition.verify(statement).verdict, "reject")


class RejectTest(unittest.TestCase):
    def test_one_signature_is_not_a_transition(self):
        statement = transition.build(OLD, NEW, WHEN)
        del statement["new_signature"]
        result = transition.verify(statement)
        self.assertEqual(result.verdict, "reject")
        self.assertIn("did not endorse", " ".join(result.reasons))

    def test_a_signature_from_the_wrong_key_is_refused(self):
        statement = transition.build(OLD, NEW, WHEN)
        statement["new_signature"] = transition.build(NEW, OLD, WHEN)["old_signature"]
        self.assertEqual(transition.verify(statement).verdict, "reject")

    def test_a_swapped_new_key_invalidates_the_endorsement(self):
        statement = transition.build(OLD, NEW, WHEN)
        other = transition.build(OLD, bytes.fromhex("33" * 32), WHEN)
        statement["new"] = other["new"]
        self.assertEqual(transition.verify(statement).verdict, "reject")

    def test_migrating_a_key_to_itself_is_refused(self):
        statement = transition.build(OLD, OLD, WHEN)
        self.assertEqual(transition.verify(statement).verdict, "reject")

    def test_an_unknown_algorithm_is_undecidable_not_accepted(self):
        statement = transition.build(OLD, NEW, WHEN)
        statement["new"]["alg"] = "ml-dsa-87"
        result = transition.verify(statement)
        self.assertEqual(result.verdict, "undecidable")
        self.assertIn("cannot check", " ".join(result.reasons))

    def test_a_statement_that_is_not_an_object_is_refused(self):
        self.assertEqual(transition.verify(["not", "a", "statement"]).verdict, "reject")


if __name__ == "__main__":
    unittest.main()
