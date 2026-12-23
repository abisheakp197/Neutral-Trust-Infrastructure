"""Completeness: the receipt log against the tool server's own log.

Run with: python -m unittest discover -s tests -v
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from ntiproxy import reconcile  # noqa: E402
from ntiproxy.redact import digest_of  # noqa: E402
from ntiproxy.receipts import NoSigner, Receipts  # noqa: E402

CALL_A = {"path": "/srv/data/a.txt"}
CALL_B = {"path": "/srv/data/b.txt"}
CALL_C = {"path": "/etc/shadow"}


def write_lines(path, lines):
    with open(path, "w", encoding="utf-8") as handle:
        for line in lines:
            handle.write((line if isinstance(line, str) else json.dumps(line, sort_keys=True)) + "\n")


class Harness(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.receipts_path = os.path.join(self.directory, "receipts.jsonl")
        self.ledger_path = os.path.join(self.directory, "server.jsonl")
        self.receipts = Receipts(self.receipts_path, NoSigner())

    def allow(self, tool, args):
        return self.receipts.append(tool, {"_redacted": "hash"}, digest_of(args), True, "granted", 1,
                                    args_merkle_root=None)

    def deny(self, tool, args):
        return self.receipts.append(tool, {"_redacted": "hash"}, digest_of(args), False, "explicitly denied", 2,
                                    args_merkle_root=None)

    def run_reconcile(self, ledger=None):
        write_lines(self.ledger_path, ledger if ledger is not None else [])
        return reconcile.reconcile(self.receipts_path, self.ledger_path)


class CleanTest(Harness):
    def test_every_allowed_call_appears_on_the_server(self):
        self.allow("read_file", CALL_A)
        self.allow("read_file", CALL_B)
        report = self.run_reconcile([{"tool": "read_file", "args": CALL_A},
                                     {"tool": "read_file", "args": CALL_B}])
        self.assertEqual(report["verdict"], reconcile.CLEAN)
        self.assertEqual(report["matched"], 2)
        self.assertEqual(reconcile.exit_code(report), 0)

    def test_a_refusal_that_never_reached_the_server_is_not_a_disagreement(self):
        self.allow("read_file", CALL_A)
        self.deny("read_file", CALL_C)
        report = self.run_reconcile([{"tool": "read_file", "args": CALL_A}])
        self.assertEqual(report["verdict"], reconcile.CLEAN)
        self.assertEqual(report["refused_never_forwarded"], 1)
        self.assertEqual(report["findings"][reconcile.UNEXPLAINED], [])

    def test_a_server_that_already_writes_digests_can_be_reconciled(self):
        self.allow("read_file", CALL_A)
        report = self.run_reconcile([{"tool": "read_file", "args_sha256": digest_of(CALL_A)}])
        self.assertEqual(report["verdict"], reconcile.CLEAN)


class BypassTest(Harness):
    def test_a_call_the_gate_never_saw_is_a_bypass(self):
        self.allow("read_file", CALL_A)
        report = self.run_reconcile([{"tool": "read_file", "args": CALL_A},
                                     {"tool": "read_file", "args": CALL_C}])
        self.assertEqual(report["verdict"], reconcile.BYPASS)
        self.assertEqual(len(report["findings"][reconcile.BYPASS]), 1)
        self.assertEqual(report["findings"][reconcile.BYPASS][0]["args_sha256"], digest_of(CALL_C))
        self.assertEqual(reconcile.exit_code(report), 1)

    def test_a_call_the_gate_refused_but_the_server_ran_is_a_bypass(self):
        self.deny("read_file", CALL_C)
        report = self.run_reconcile([{"tool": "read_file", "args": CALL_C}])
        self.assertEqual(report["verdict"], reconcile.BYPASS)
        self.assertEqual(len(report["findings"][reconcile.EXECUTED_AFTER_DENIAL]), 1)

    def test_the_same_arguments_under_another_tool_do_not_match(self):
        self.allow("read_file", CALL_A)
        report = self.run_reconcile([{"tool": "read_file", "args": CALL_A},
                                     {"tool": "delete_file", "args": CALL_A}])
        # The digest covers the arguments only, so the tool has to be part of the
        # join or a delete would inherit the read's authorisation.
        self.assertEqual(report["matched"], 1)
        self.assertEqual(len(report["findings"][reconcile.BYPASS]), 1)


class UnexplainedTest(Harness):
    def test_an_allowed_call_with_no_server_entry_is_reported(self):
        self.allow("read_file", CALL_A)
        report = self.run_reconcile([])
        self.assertEqual(report["verdict"], reconcile.UNEXPLAINED)
        self.assertEqual(len(report["findings"][reconcile.UNEXPLAINED]), 1)
        self.assertEqual(reconcile.exit_code(report), 2)

    def test_bypass_outranks_unexplained(self):
        self.allow("read_file", CALL_A)
        report = self.run_reconcile([{"tool": "read_file", "args": CALL_C}])
        self.assertEqual(report["verdict"], reconcile.BYPASS)


class InputTest(Harness):
    def test_repeated_arguments_are_counted_as_ambiguous_not_matched_twice(self):
        self.allow("read_file", CALL_A)
        report = self.run_reconcile([{"tool": "read_file", "args": CALL_A},
                                     {"tool": "read_file", "args": CALL_A}])
        self.assertEqual(len(report["repeated_argument_sets"]), 1)
        self.assertEqual(report["matched"], 2)

    def test_a_ledger_entry_without_arguments_is_refused(self):
        self.allow("read_file", CALL_A)
        write_lines(self.ledger_path, [{"tool": "read_file"}])
        with self.assertRaises(ValueError) as caught:
            reconcile.reconcile(self.receipts_path, self.ledger_path)
        self.assertIn("no args_sha256 and no args", str(caught.exception))

    def test_a_malformed_ledger_line_is_refused(self):
        self.allow("read_file", CALL_A)
        write_lines(self.ledger_path, ['{"tool": "read_file",'])
        with self.assertRaises(ValueError):
            reconcile.reconcile(self.receipts_path, self.ledger_path)


class CommandLineTest(Harness):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "proxy.py"), *args],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )

    def test_clean_logs_exit_zero(self):
        self.allow("read_file", CALL_A)
        write_lines(self.ledger_path, [{"tool": "read_file", "args": CALL_A}])
        result = self.run_cli("--receipts", self.receipts_path, "--reconcile", self.ledger_path)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("verdict: clean", result.stdout)

    def test_a_bypass_exits_one_and_names_the_call(self):
        self.allow("read_file", CALL_A)
        write_lines(self.ledger_path, [{"tool": "read_file", "args": CALL_C}])
        result = self.run_cli("--receipts", self.receipts_path, "--reconcile", self.ledger_path)
        self.assertEqual(result.returncode, 1)
        self.assertIn("bypass", result.stdout)

    def test_json_output_is_machine_readable(self):
        self.allow("read_file", CALL_A)
        write_lines(self.ledger_path, [{"tool": "read_file", "args": CALL_A}])
        result = self.run_cli("--receipts", self.receipts_path, "--reconcile", self.ledger_path, "--json")
        report = json.loads(result.stdout)
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(report["matched"], 1)


if __name__ == "__main__":
    unittest.main()
