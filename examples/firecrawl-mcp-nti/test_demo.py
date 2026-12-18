#!/usr/bin/env python3
"""Checks the demo against cases.json.

    python -m unittest -v test_demo
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import demo

HERE = Path(__file__).resolve().parent
CASES = json.loads((HERE / "cases.json").read_text())


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *args], cwd=HERE, capture_output=True, text=True)


class DemoTest(unittest.TestCase):
    def test_demo_emits_a_passing_receipt(self) -> None:
        work = Path(tempfile.mkdtemp())
        proc = run("demo.py", "--work", str(work))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        code, verdict = demo.verify(work / "receipt.json", work / "signer.pub")
        expected = CASES["clean"]
        self.assertEqual(verdict["final_verdict"], expected["final_verdict"])
        self.assertEqual(verdict["integrity_verdict"], expected["integrity_verdict"])
        self.assertEqual(verdict["authority_verdict"], expected["authority_verdict"])
        self.assertEqual(code, expected["exit"])

    def test_receipt_binds_the_response_it_returned(self) -> None:
        work = Path(tempfile.mkdtemp())
        proc = run("demo.py", "--work", str(work))
        self.assertEqual(proc.returncode, 0, proc.stderr)

        receipt = json.loads((work / "receipt.json").read_text())
        response = json.loads((work / "proxy-receipts.jsonl").read_text().splitlines()[0])
        self.assertEqual(response["decision"], "Allow")
        self.assertEqual(receipt["receiver_observation"]["attempt_id"], demo.CALL_ID)
        self.assertEqual(receipt["receiver_observation"]["source_id"], demo.SOURCE_ID)
        self.assertEqual(len(receipt["merkle_root"]), 64)

    def test_negative_cases_match_the_table(self) -> None:
        work = Path(tempfile.mkdtemp())
        proc = run("negative_cases.py", "--json", "--work", str(work))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        results = json.loads(proc.stdout)

        self.assertEqual(set(results), set(CASES) - {"_comment"})
        for name, row in results.items():
            expected = CASES[name]
            with self.subTest(case=name):
                self.assertTrue(row["separate_verdict_keys"])
                self.assertEqual(row["final_verdict"], expected["final_verdict"])
                self.assertEqual(row["integrity_verdict"], expected["integrity_verdict"])
                self.assertEqual(row["authority_verdict"], expected["authority_verdict"])
                self.assertEqual(row["exit"], expected["exit"])

    def test_no_api_key_in_the_tree(self) -> None:
        pattern = re.compile(r"\bfc-[0-9a-zA-Z]{16,}\b")
        for path in HERE.rglob("*"):
            if not path.is_file() or "demo-out" in path.parts or "__pycache__" in path.parts:
                continue
            self.assertIsNone(pattern.search(path.read_text(errors="ignore")),
                              f"a key-shaped string is in {path}")

    def test_readme_states_the_boundary(self) -> None:
        readme = (HERE / "README.md").read_text()
        self.assertIn("does not prove", readme)
        self.assertIn("integration demo", readme)


if __name__ == "__main__":
    unittest.main()
