"""Selective disclosure: reveal one field, prove it belongs to the signed call.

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

from ntiproxy import commit  # noqa: E402
from ntiproxy.gate import Gate  # noqa: E402
from ntiproxy.policy import load_policy  # noqa: E402
from ntiproxy.receipts import HmacSigner, NoSigner, Receipts, verify_receipts  # noqa: E402
from ntiproxy.redact import Redactor  # noqa: E402

CALL = {
    "ticket_id": "T-4711",
    "customer": {"name": "A. Rao", "card": "4111 1111 1111 1111"},
    "items": [{"sku": "sku-1", "qty": 2}, {"sku": "sku-2", "qty": 1}],
    "note": None,
}


def make_gate(redaction=None):
    policy_path = os.path.join(tempfile.mkdtemp(), "policy.json")
    document = {"default": "deny", "allow": ["authorize_action"], "deny": ["delete_database"], "rules": []}
    if redaction is not None:
        document["receipts"] = {"redaction": redaction}
    with open(policy_path, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    receipts_path = os.path.join(tempfile.mkdtemp(), "receipts.jsonl")
    receipts = Receipts(receipts_path, NoSigner())
    gate = Gate(load_policy(policy_path), receipts, Redactor.from_policy(load_policy(policy_path)))
    return gate, receipts_path


class LeafTest(unittest.TestCase):
    def test_every_leaf_is_named_by_its_path(self):
        paths = [name for _segments, name, _value in commit.leaf_paths(CALL)]
        self.assertEqual(
            paths,
            [
                "customer.card",
                "customer.name",
                "items[0].qty",
                "items[0].sku",
                "items[1].qty",
                "items[1].sku",
                "note",
                "ticket_id",
            ],
        )

    def test_a_dotted_key_is_escaped_so_it_cannot_look_nested(self):
        self.assertEqual(commit.render(("a.b",)), "a\\.b")
        self.assertEqual(commit.render(("a", "b")), "a.b")
        self.assertNotEqual(commit.field_root({"a.b": 1}), commit.field_root({"a": {"b": 1}}))

    def test_an_array_index_is_written_in_brackets(self):
        self.assertEqual(commit.render(("items", 0, "sku")), "items[0].sku")

    def test_a_container_with_one_field_is_not_confused_with_the_field(self):
        nested = commit.field_root({"a": {"b": 1}})
        flat = commit.field_root({"a.b": 1})
        self.assertNotEqual(nested, flat)

    def test_a_null_value_and_a_missing_key_differ(self):
        self.assertNotEqual(commit.field_root({"a": None}), commit.field_root({"b": None}))

    def test_a_container_with_two_fields_differs_from_one_field(self):
        two = commit.field_root({"a": {"b": 1, "c": 2}})
        one = commit.field_root({"a": {"b": 1}})
        self.assertNotEqual(two, one)

    def test_field_order_does_not_change_the_root(self):
        left = commit.field_root({"a": 1, "b": 2})
        right = commit.field_root({"b": 2, "a": 1})
        self.assertEqual(left, right)

    def test_changing_one_value_changes_the_root(self):
        changed = json.loads(json.dumps(CALL))
        changed["ticket_id"] = "T-4712"
        self.assertNotEqual(commit.field_root(CALL), commit.field_root(changed))

    def test_an_array_index_is_part_of_the_leaf(self):
        swapped = {"items": [1, 2]}
        reordered = {"items": [2, 1]}
        self.assertNotEqual(commit.field_root(swapped), commit.field_root(reordered))

    def test_empty_arguments_still_commit(self):
        self.assertEqual(len(commit.field_root({})), 64)


class BundleTest(unittest.TestCase):
    def test_a_bundle_reveals_only_the_fields_asked_for(self):
        bundle = commit.build(CALL, ["ticket_id"])
        self.assertEqual(len(bundle["fields"]), 1)
        self.assertEqual(bundle["fields"][0], {"path": "ticket_id", "segments": ["ticket_id"], "value": "T-4711"})
        self.assertNotIn("4111", json.dumps(bundle))

    def test_the_root_rebuilds_from_the_proof(self):
        bundle = commit.build(CALL, ["ticket_id", "items[1].sku"])
        ok, problems = commit.verify(bundle, commit.field_root(CALL))
        self.assertTrue(ok, problems)

    def test_the_bundle_carries_the_arguments_digest_when_given(self):
        bundle = commit.build(CALL, ["ticket_id"], "ab" * 32)
        self.assertEqual(bundle["args_sha256"], "ab" * 32)
        ok, problems = commit.verify(bundle)
        self.assertTrue(ok, problems)

    def test_an_edited_value_breaks_the_root(self):
        bundle = commit.build(CALL, ["ticket_id"])
        bundle["fields"][0]["value"] = "T-9999"
        ok, problems = commit.verify(bundle)
        self.assertFalse(ok)
        self.assertTrue(any("does not rebuild the root" in problem for problem in problems))

    def test_an_edited_sibling_breaks_the_root(self):
        bundle = commit.build(CALL, ["ticket_id"])
        if not bundle["proofs"][0]["siblings"]:
            self.skipTest("single-leaf tree has no sibling to edit")
        first = bundle["proofs"][0]["siblings"][0]
        bundle["proofs"][0]["siblings"][0] = ("0" if first[0] != "0" else "1") + first[1:]
        ok, _problems = commit.verify(bundle)
        self.assertFalse(ok)

    def test_a_proof_from_another_call_fails(self):
        other = json.loads(json.dumps(CALL))
        other["ticket_id"] = "T-0000"
        bundle = commit.build(other, ["ticket_id"])
        ok, problems = commit.verify(bundle, commit.field_root(CALL))
        self.assertFalse(ok)
        self.assertTrue(any("not the root this receipt signs" in problem for problem in problems))

    def test_a_truncated_proof_is_refused(self):
        bundle = commit.build(CALL, ["ticket_id"])
        bundle["proofs"][0]["siblings"] = bundle["proofs"][0]["siblings"][:-1]
        ok, problems = commit.verify(bundle)
        self.assertFalse(ok)
        self.assertTrue(any("ends before the tree does" in problem for problem in problems))

    def test_a_padded_proof_is_refused(self):
        bundle = commit.build(CALL, ["ticket_id"])
        bundle["proofs"][0]["siblings"].append("11" * 32)
        ok, problems = commit.verify(bundle)
        self.assertFalse(ok)
        self.assertTrue(any("hashes the tree does not use" in problem for problem in problems))

    def test_a_bundle_with_no_fields_proves_nothing(self):
        ok, problems = commit.verify({"v": 1, "root": "00" * 32, "tree_size": 3, "fields": [], "proofs": []})
        self.assertFalse(ok)
        self.assertTrue(any("proves nothing" in problem for problem in problems))

    def test_two_fields_with_one_proof_is_refused(self):
        bundle = commit.build(CALL, ["ticket_id"])
        bundle["fields"].append({"path": "customer.card", "segments": ["customer", "card"],
                                 "value": "4111 1111 1111 1111"})
        ok, problems = commit.verify(bundle)
        self.assertFalse(ok)
        self.assertTrue(any("different number of fields and proofs" in problem for problem in problems))

    def test_a_proof_for_a_field_that_is_not_revealed_is_refused(self):
        bundle = commit.build(CALL, ["ticket_id", "customer.card"])
        bundle["proofs"][1]["path"] = "customer.name"
        ok, problems = commit.verify(bundle)
        self.assertFalse(ok)
        self.assertTrue(any("reveals no field" in problem for problem in problems))
        self.assertTrue(any("no inclusion proof" in problem for problem in problems))

    def test_a_label_that_does_not_match_its_segments_is_refused(self):
        bundle = commit.build(CALL, ["ticket_id"])
        bundle["fields"][0]["path"] = "customer.card"
        ok, problems = commit.verify(bundle)
        self.assertFalse(ok)
        self.assertTrue(any("render to" in problem for problem in problems))

    def test_a_field_without_segments_is_refused(self):
        bundle = commit.build(CALL, ["ticket_id"])
        del bundle["fields"][0]["segments"]
        ok, problems = commit.verify(bundle)
        self.assertFalse(ok)
        self.assertTrue(any("does not name its segments" in problem for problem in problems))

    def test_a_non_object_bundle_is_refused(self):
        ok, problems = commit.verify(["not", "a", "bundle"])
        self.assertFalse(ok)
        self.assertEqual(problems, ["bundle is not an object"])


class GateTest(unittest.TestCase):
    def test_a_recorded_call_carries_the_field_root(self):
        gate, _path = make_gate()
        gate.tools_call({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": "authorize_action", "arguments": CALL}})
        record = gate.receipts.last_record() if hasattr(gate.receipts, "last_record") else None
        if record is None:
            with open(gate.receipts.path, encoding="utf-8") as handle:
                record = json.loads(handle.readline())
        self.assertEqual(record["v"], 3, "current receipts are version 3")
        self.assertEqual(record["args_merkle_root"], commit.field_root(CALL))
        self.assertNotIn("4111", json.dumps(record), "the receipt must not carry the card number")

    def test_an_oversized_argument_document_falls_back_to_version_2(self):
        gate, _path = make_gate()
        wide = {f"k{index}": index for index in range(commit.MAX_FIELDS + 1)}
        gate.tools_call({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": "authorize_action", "arguments": wide}})
        with open(gate.receipts.path, encoding="utf-8") as handle:
            record = json.loads(handle.readline())
        self.assertEqual(record["v"], 2)
        self.assertNotIn("args_merkle_root", record)
        ok, message = verify_receipts(gate.receipts.path)
        self.assertTrue(ok, message)


class CommandLineTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.receipts = os.path.join(self.directory, "receipts.jsonl")
        self.args = os.path.join(self.directory, "call.json")
        with open(self.args, "w", encoding="utf-8") as handle:
            json.dump(CALL, handle)
        receipts = Receipts(self.receipts, HmacSigner(bytes.fromhex("ab" * 32)))
        self.receipts_writer = receipts
        self.hash = receipts.append("authorize_action", {"_redacted": "hash"}, "cd" * 32, True, "granted", 1,
                                    args_merkle_root=commit.field_root(CALL))

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "proxy.py"), *args],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )

    def test_disclose_then_verify(self):
        result = self.run_cli("--disclose", self.receipts, "--hash", self.hash, "--args", self.args,
                              "--paths", "ticket_id")
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = json.loads(result.stdout)
        path = os.path.join(self.directory, "bundle.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(bundle, handle)
        verified = self.run_cli("--verify-disclosure", path, "--root", commit.field_root(CALL))
        self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
        self.assertIn("disclosure ok", verified.stdout)

    def test_verifying_against_the_wrong_root_fails(self):
        result = self.run_cli("--disclose", self.receipts, "--hash", self.hash, "--args", self.args,
                              "--paths", "ticket_id")
        bundle_path = os.path.join(self.directory, "bundle.json")
        with open(bundle_path, "w", encoding="utf-8") as handle:
            handle.write(result.stdout)
        verified = self.run_cli("--verify-disclosure", bundle_path, "--root", "00" * 32)
        self.assertEqual(verified.returncode, 1)
        self.assertIn("not the root this receipt signs", verified.stdout)

    def test_arguments_that_are_not_the_signed_ones_are_refused(self):
        other = os.path.join(self.directory, "other.json")
        with open(other, "w", encoding="utf-8") as handle:
            json.dump({"ticket_id": "T-9999"}, handle)
        result = self.run_cli("--disclose", self.receipts, "--hash", self.hash, "--args", other,
                              "--paths", "ticket_id")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not the ones this receipt commits to", result.stderr)

    def test_a_receipt_with_no_field_root_is_refused(self):
        plain = self.receipts_writer.append("authorize_action", {"_redacted": "hash"}, "cd" * 32, True, "granted", 2)
        result = self.run_cli("--disclose", self.receipts, "--hash", plain, "--args", self.args,
                              "--paths", "ticket_id")
        self.assertEqual(result.returncode, 1)
        self.assertIn("commits to no field root", result.stderr)

    def test_editing_the_root_in_the_log_breaks_the_chain(self):
        with open(self.receipts, encoding="utf-8") as handle:
            line = handle.readline()
        record = json.loads(line)
        record["args_merkle_root"] = "00" * 32
        with open(self.receipts, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        ok, message = verify_receipts(self.receipts)
        self.assertFalse(ok, message)
        self.assertIn("hash", message)


if __name__ == "__main__":
    unittest.main()
