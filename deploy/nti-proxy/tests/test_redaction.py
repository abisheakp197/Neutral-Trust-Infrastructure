"""Redaction, chain integrity and the verifier's refusal cases.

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

from ntiproxy.gate import Gate  # noqa: E402
from ntiproxy.jsonstrict import canonical_bytes, loads_strict  # noqa: E402
from ntiproxy.policy import load_policy  # noqa: E402
from ntiproxy.receipts import HmacSigner, NoSigner, Receipts, verify_receipts  # noqa: E402
from ntiproxy.redact import Redactor, digest_of  # noqa: E402

SECRET = "4111 1111 1111 1111 please do not store me"


def policy_file(redaction=None, extra=None):
    directory = tempfile.mkdtemp()
    document = {"default": "deny", "allow": ["authorize_action"], "deny": ["delete_database"], "rules": []}
    if redaction is not None:
        document["receipts"] = {"redaction": redaction}
    document.update(extra or {})
    path = os.path.join(directory, "policy.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    return path


def make_gate(redaction=None):
    policy = load_policy(policy_file(redaction))
    path = os.path.join(tempfile.mkdtemp(), "receipts.jsonl")
    receipts = Receipts(path, NoSigner())
    return Gate(policy, receipts, Redactor.from_policy(policy)), path


def call(gate, name="authorize_action", arguments=None, call_id=1, caller=None):
    message = {"jsonrpc": "2.0", "id": call_id, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}}
    return gate.tools_call(message, caller=caller)


def records(path):
    with open(path, encoding="utf-8") as handle:
        return [loads_strict(line) for line in handle if line.strip()]


class HashMode(unittest.TestCase):
    def test_arguments_are_not_stored(self):
        gate, path = make_gate()
        call(gate, arguments={"to": "acct-9", "note": SECRET, "amount": 5})
        raw = open(path, encoding="utf-8").read()
        self.assertNotIn(SECRET, raw)
        self.assertNotIn("acct-9", raw)
        record = records(path)[0]
        self.assertEqual(record["args"]["_redacted"], "hash")
        self.assertEqual(record["args"]["_keys"], ["amount", "note", "to"])
        self.assertEqual(record["args"]["_bytes"], len(canonical_bytes({"to": "acct-9", "note": SECRET, "amount": 5})))

    def test_args_sha256_binds_the_real_arguments(self):
        gate, path = make_gate()
        arguments = {"to": "acct-9", "note": SECRET}
        call(gate, arguments=arguments)
        record = records(path)[0]
        self.assertEqual(record["args_sha256"], digest_of(arguments))
        self.assertEqual(record["args"]["_sha256"], record["args_sha256"])

    def test_names_can_be_hidden_too(self):
        gate, path = make_gate({"mode": "hash", "keys": "none"})
        call(gate, arguments={"customer_ssn": "123-45-6789"})
        record = records(path)[0]
        self.assertNotIn("_keys", record["args"])
        self.assertNotIn("customer_ssn", open(path, encoding="utf-8").read())

    def test_chain_verifies(self):
        gate, path = make_gate()
        for index in range(5):
            call(gate, arguments={"n": index}, call_id=index)
        ok, message = verify_receipts(path)
        self.assertTrue(ok, message)
        self.assertIn("5 receipts", message)


class KeepMode(unittest.TestCase):
    def test_kept_paths_stay_verbatim_and_the_rest_is_hashed(self):
        gate, path = make_gate({"mode": "keep", "keep": ["to", "meta.trace"]})
        arguments = {"to": "acct-9", "note": SECRET, "meta": {"trace": "t-1", "secret": SECRET}}
        call(gate, arguments=arguments)
        record = records(path)[0]
        self.assertEqual(record["args"]["to"], "acct-9")
        self.assertEqual(record["args"]["meta"]["trace"], "t-1")
        self.assertIn("_sha256", record["args"]["note"])
        self.assertIn("_sha256", record["args"]["meta"]["secret"])
        self.assertNotIn(SECRET, open(path, encoding="utf-8").read())
        self.assertEqual(record["args_sha256"], digest_of(arguments))

    def test_wildcard_keeps_array_elements(self):
        gate, path = make_gate({"mode": "keep", "keep": ["items.*"]})
        call(gate, arguments={"items": ["a", "b"], "other": "x"})
        record = records(path)[0]
        self.assertEqual(record["args"]["items"], ["a", "b"])
        self.assertIn("_sha256", record["args"]["other"])

    def test_kept_value_tampering_breaks_the_chain(self):
        gate, path = make_gate({"mode": "keep", "keep": ["to"]})
        call(gate, arguments={"to": "acct-9", "note": "x"})
        lines = open(path, encoding="utf-8").read().splitlines()
        line = json.loads(lines[0])
        line["args"]["to"] = "acct-attacker"
        lines[0] = json.dumps(line, sort_keys=True)
        open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        ok, message = verify_receipts(path)
        self.assertFalse(ok)
        self.assertIn("hash mismatch", message)


class OffMode(unittest.TestCase):
    def test_off_is_opt_in_and_verifies(self):
        gate, path = make_gate({"mode": "off"})
        call(gate, arguments={"note": "hello"})
        record = records(path)[0]
        self.assertEqual(record["args"], {"note": "hello"})
        ok, message = verify_receipts(path)
        self.assertTrue(ok, message)


class HostileArguments(unittest.TestCase):
    def test_deep_nesting_is_cut_at_the_depth_cap_and_still_verifies(self):
        gate, path = make_gate({"mode": "keep", "keep": []})
        node = "leaf"
        for _ in range(400):
            node = {"a": node}
        call(gate, arguments={"deep": node})
        walked = records(path)[0]["args"]["deep"]
        depth = 0
        while isinstance(walked, dict) and "a" in walked and depth < 100:
            walked = walked["a"]
            depth += 1
        self.assertLess(depth, 64)
        self.assertIn("_sha256", walked)
        self.assertTrue(verify_receipts(path)[0])

    def test_huge_argument_maps_fall_back_to_hash_mode(self):
        gate, path = make_gate({"mode": "keep", "keep": []})
        arguments = {f"k{i}": i for i in range(30000)}
        call(gate, arguments=arguments)
        record = records(path)[0]
        self.assertEqual(record["args"]["_redacted"], "hash")
        self.assertEqual(record["args"]["_truncated"], "kept structure exceeded the size cap")
        self.assertEqual(record["args_sha256"], digest_of(arguments))
        line_bytes = len(open(path, "rb").read())
        self.assertLess(line_bytes, 4096)
        self.assertTrue(verify_receipts(path)[0])

    def test_non_object_arguments_are_wrapped_not_dropped(self):
        gate, path = make_gate()
        call(gate, arguments="just a string")
        record = records(path)[0]
        self.assertEqual(record["args_sha256"], digest_of({"_value": "just a string"}))


class VerifierRefusals(unittest.TestCase):
    def _tamper(self, path, mutator):
        lines = open(path, encoding="utf-8").read().splitlines()
        document = json.loads(lines[0])
        mutator(document)
        lines[0] = json.dumps(document, sort_keys=True)
        open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

    def test_edited_decision_is_caught(self):
        gate, path = make_gate()
        call(gate, name="delete_database")
        self._tamper(path, lambda doc: doc.update({"decision": "Allow"}))
        ok, message = verify_receipts(path)
        self.assertFalse(ok)
        self.assertIn("hash mismatch", message)

    def test_duplicate_key_in_the_log_is_refused(self):
        gate, path = make_gate()
        call(gate)
        text = open(path, encoding="utf-8").read().strip()
        enumerated = text[:-1] + ', "decision": "Allow"}'
        open(path, "w", encoding="utf-8").write(enumerated + "\n")
        ok, message = verify_receipts(path)
        self.assertFalse(ok)
        self.assertIn("duplicate_key", message)

    def test_field_outside_the_signed_set_is_refused(self):
        gate, path = make_gate()
        call(gate)
        self._tamper(path, lambda doc: doc.update({"approver": "alice"}))
        ok, message = verify_receipts(path)
        self.assertFalse(ok)
        self.assertIn("not covered by the signature", message)

    def test_deleted_line_breaks_the_chain(self):
        gate, path = make_gate()
        call(gate, call_id=1)
        call(gate, call_id=2)
        lines = open(path, encoding="utf-8").read().splitlines()
        open(path, "w", encoding="utf-8").write(lines[1] + "\n")
        ok, message = verify_receipts(path)
        self.assertFalse(ok)
        self.assertIn("prev does not match", message)

    def test_require_signature_rejects_an_unsigned_log(self):
        gate, path = make_gate()
        call(gate)
        ok, message = verify_receipts(path, require_signature=True)
        self.assertFalse(ok)
        self.assertIn("not signed", message)

    def test_hmac_log_verifies_and_a_wrong_key_does_not(self):
        policy = load_policy(policy_file())
        path = os.path.join(tempfile.mkdtemp(), "receipts.jsonl")
        key = "aa" * 32
        gate = Gate(policy, Receipts(path, HmacSigner(bytes.fromhex(key))), Redactor.from_policy(policy))
        call(gate)
        ok, message = verify_receipts(path, require_signature=True, hmac_key_hex=key)
        self.assertTrue(ok, message)
        ok, message = verify_receipts(path, require_signature=True, hmac_key_hex="bb" * 32)
        self.assertFalse(ok)
        self.assertIn("HMAC mismatch", message)

    def test_truncated_log_is_not_evidence(self):
        gate, path = make_gate()
        call(gate)
        open(path, "w", encoding="utf-8").write("")
        ok, message = verify_receipts(path)
        self.assertFalse(ok)
        self.assertIn("no receipts", message)

    def test_version_one_records_still_verify(self):
        path = os.path.join(tempfile.mkdtemp(), "receipts.jsonl")
        record = {
            "v": 1,
            "tool": "authorize_action",
            "args": {"a": 1},
            "decision": "Allow",
            "reason": "granted",
            "call_id": 7,
            "ts": "2026-12-23T00:00:00Z",
            "prev": "0" * 64,
        }
        record["hash"] = __import__("hashlib").sha256(canonical_bytes(record)).hexdigest()
        record["alg"] = "sha256"
        open(path, "w", encoding="utf-8").write(json.dumps(record, sort_keys=True) + "\n")
        ok, message = verify_receipts(path)
        self.assertTrue(ok, message)


class EndToEnd(unittest.TestCase):
    def test_default_policy_redacts_through_the_running_proxy(self):
        directory = tempfile.mkdtemp()
        policy_path = os.path.join(directory, "policy.json")
        receipts_path = os.path.join(directory, "receipts.jsonl")
        with open(policy_path, "w", encoding="utf-8") as handle:
            json.dump({"default": "deny", "allow": ["authorize_action"], "rules": []}, handle)
        message = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "authorize_action", "arguments": {"note": SECRET}},
        }
        env = dict(os.environ, NTI_DOWNSTREAM=f"{sys.executable} {os.path.join(HERE, 'fake_server.py')}",
                   NTI_POLICY=policy_path, NTI_RECEIPTS=receipts_path)
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "proxy.py")],
            input=json.dumps(message) + "\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertIn("ok:authorize_action", proc.stdout)
        raw = open(receipts_path, encoding="utf-8").read()
        self.assertNotIn(SECRET, raw)
        self.assertTrue(verify_receipts(receipts_path)[0])

    def test_duplicate_key_in_a_request_is_never_forwarded(self):
        directory = tempfile.mkdtemp()
        policy_path = os.path.join(directory, "policy.json")
        receipts_path = os.path.join(directory, "receipts.jsonl")
        calls_path = os.path.join(directory, "calls.log")
        with open(policy_path, "w", encoding="utf-8") as handle:
            json.dump({"default": "allow", "allow": [], "rules": []}, handle)
        line = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"authorize_action"},"method":"tools/list"}'
        env = dict(os.environ, NTI_DOWNSTREAM=f"{sys.executable} {os.path.join(HERE, 'fake_server.py')}",
                   NTI_POLICY=policy_path, NTI_RECEIPTS=receipts_path, FAKE_CALLS=calls_path)
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "proxy.py")],
            input=line + "\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.stdout.strip(), "")
        self.assertIn("duplicate key", proc.stderr)
        self.assertFalse(os.path.exists(calls_path) and open(calls_path).read().strip())
        self.assertTrue(any("malformed" in record["reason"] for record in records(receipts_path)))


if __name__ == "__main__":
    unittest.main()
