"""A crashed verifier is not a rejection."""

import unittest

from nti_neutral.adapters.base import ACCEPT, REJECT, UNDECIDABLE
from nti_neutral.adapters.nti_receipt import _exit_to_result


class MappingTest(unittest.TestCase):
    def test_a_pass_is_accepted(self):
        self.assertEqual(_exit_to_result(0, "verdict: PASS\n  integrity: PASS\n", "").verdict, ACCEPT)

    def test_the_typescript_shape_is_understood(self):
        self.assertEqual(_exit_to_result(1, "verdict: FAIL\n  integrity: FAIL\n", "").verdict, REJECT)

    def test_the_python_shape_is_understood(self):
        self.assertEqual(_exit_to_result(1, "FAIL: nti.wimse.interop/1 decision=Deny\n", "").verdict, REJECT)

    def test_inconclusive_stays_inconclusive(self):
        self.assertEqual(_exit_to_result(2, "verdict: INCONCLUSIVE\n", "").verdict, UNDECIDABLE)

    def test_a_crash_that_exits_one_is_not_a_rejection(self):
        crashed = "node:internal/modules/cjs/loader:1568\n  throw err;"
        result = _exit_to_result(1, "", crashed)
        self.assertEqual(result.verdict, UNDECIDABLE)
        self.assertIn("did not report a verdict", result.reasons[0])

    def test_a_usage_error_is_not_a_rejection(self):
        result = _exit_to_result(64, "", "nti-conformance: unknown argument")
        self.assertEqual(result.verdict, UNDECIDABLE)

    def test_a_pass_with_no_output_is_not_trusted(self):
        self.assertEqual(_exit_to_result(0, "", "").verdict, UNDECIDABLE)


if __name__ == "__main__":
    unittest.main()
