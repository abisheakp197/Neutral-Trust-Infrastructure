"""The report itself: mismatch, disagreement, gap, and the exit codes."""

import io
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PACKAGE = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(PACKAGE))
sys.path.insert(0, PACKAGE)

from nti_neutral import matrix  # noqa: E402
from nti_neutral.adapters.base import ACCEPT, REJECT, Adapter, Result  # noqa: E402

VECTORS = os.path.join(REPO, "interop", "neutral-vectors")


class Fixed(Adapter):
    def __init__(self, fmt, name, verdict):
        self.format = fmt
        self.name = name
        self.verdict = verdict

    def handles(self, document):
        return True

    def verify(self, document, context):
        return Result(self.verdict, [], "none", False)


def vector(fmt, expect, name="v"):
    return {"format": fmt, "expect": expect, "name": name, "document": {}}


class ReportTest(unittest.TestCase):
    def test_two_verifiers_that_agree_report_nothing(self):
        report = matrix.run([vector("a", ACCEPT)],
                            [Fixed("a", "one", ACCEPT), Fixed("a", "two", ACCEPT)])
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(report["findings"][matrix.MISMATCH], [])
        self.assertEqual(report["findings"][matrix.DISAGREEMENT], [])
        self.assertEqual(matrix.exit_code(report), 0)

    def test_a_verifier_that_contradicts_the_vector_is_a_mismatch(self):
        report = matrix.run([vector("a", REJECT)], [Fixed("a", "one", ACCEPT), Fixed("a", "two", REJECT)])
        self.assertEqual(len(report["findings"][matrix.MISMATCH]), 1)
        self.assertEqual(report["verdict"], "problems")
        self.assertEqual(matrix.exit_code(report), 1)

    def test_two_verifiers_that_disagree_are_reported_even_when_both_are_wrong(self):
        report = matrix.run([vector("a", ACCEPT)], [Fixed("a", "one", REJECT), Fixed("a", "two", ACCEPT)])
        self.assertEqual(len(report["findings"][matrix.DISAGREEMENT]), 1)
        self.assertEqual(matrix.exit_code(report), 1)

    def test_one_verifier_is_a_gap_and_not_a_pass(self):
        report = matrix.run([vector("a", ACCEPT)], [Fixed("a", "one", ACCEPT)])
        self.assertEqual(report["verdict"], "gaps")
        self.assertEqual(len(report["findings"][matrix.GAP]), 1)
        self.assertEqual(matrix.exit_code(report), 0, "a gap alone is not a failure")
        self.assertEqual(matrix.exit_code(report, fail_on_gap=True), 2)

    def test_a_format_with_no_verifier_is_a_gap(self):
        report = matrix.run([vector("unheard-of", ACCEPT)], [Fixed("a", "one", ACCEPT)])
        self.assertEqual(report["findings"][matrix.GAP][0]["verifier"], None)
        self.assertIn("nothing was checked", report["findings"][matrix.GAP][0]["why"])

    def test_an_uninstalled_verifier_is_not_agreement(self):
        report = matrix.run([vector("a", ACCEPT)], [Fixed("a", "one", ACCEPT), Fixed("a", "two", "unsupported")])
        self.assertEqual(report["findings"][matrix.DISAGREEMENT], [])
        self.assertEqual(len(report["findings"][matrix.GAP]), 1)

    def test_the_report_renders_without_crashing(self):
        report = matrix.run([vector("a", ACCEPT)], [Fixed("a", "one", ACCEPT), Fixed("a", "two", REJECT)])
        stream = io.StringIO()
        matrix.render(report, stream)
        self.assertIn("mismatch", stream.getvalue())


class VectorLoadingTest(unittest.TestCase):
    def test_a_vector_without_an_expectation_is_refused(self):
        import tempfile

        directory = tempfile.mkdtemp()
        with open(os.path.join(directory, "bad.json"), "w", encoding="utf-8") as handle:
            json.dump({"format": "a"}, handle)
        with self.assertRaises(ValueError):
            matrix.load_vectors(directory)


class LiveTest(unittest.TestCase):
    """The shipped vectors, against whatever verifiers the machine has."""

    def test_the_vector_directory_loads(self):
        vectors = matrix.load_vectors(VECTORS)
        formats = {item["format"] for item in vectors}
        self.assertEqual(
            formats,
            {
                # the name the first four were published under, still accepted
                "demo-jcs-ed25519",
                "demo-sorted-json-ed25519",
                "demo-rfc8785-ed25519",
                "demo-hmac-chain",
                "nti-wimse-receipt",
            },
        )
        for item in vectors:
            self.assertIn(item["expect"], ("accept", "reject", "undecidable"), item["name"])
            self.assertIn("why", item, "every vector says what it is for")

    def test_the_suite_agrees_with_every_documented_answer(self):
        vectors = matrix.load_vectors(VECTORS)
        report = matrix.run(vectors)
        self.assertEqual(report["findings"][matrix.MISMATCH], [], "a verifier contradicted a vector")
        self.assertEqual(report["findings"][matrix.DISAGREEMENT], [], "two verifiers of one format differ")

    def test_the_command_line_reports_the_same_thing(self):
        completed = subprocess.run(
            [sys.executable, "-m", "nti_neutral", "--vectors", VECTORS, "--json"],
            capture_output=True,
            text=True,
            cwd=REPO,
            env={**os.environ, "PYTHONPATH": PACKAGE},
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        report = json.loads(completed.stdout)
        self.assertEqual(report["findings"][matrix.MISMATCH], [])


if __name__ == "__main__":
    unittest.main()


class MissingDependencyTest(unittest.TestCase):
    """A verifier that cannot run is a gap in the suite, not a bad vector.

    The standalone CI job installs only what the repository contains, so the RFC
    8785 canonicaliser is absent by design. Reporting `undecidable` there would
    claim the vector was examined and did not settle, and the matrix would count
    it as a mismatch against the documented answer.
    """

    def test_a_missing_canonicaliser_is_unsupported_not_undecidable(self):
        from unittest import mock

        from nti_neutral.adapters import jcs_ed25519

        document = {"sig_alg": "Ed25519", "signature": "00" * 64, "payload": {"a": 1}}
        # `None` in sys.modules makes the import raise, which is what an absent
        # package does; patching only the submodule would still resolve through
        # the parent package's already-imported attribute.
        with mock.patch.dict(sys.modules, {"nti_conformance": None}):
            result = jcs_ed25519.Ed25519Adapter().verify(document, {"keys": {}})
        self.assertEqual(result.verdict, "unsupported")
        self.assertIn("canonicalisation is unavailable", result.reasons[0])
