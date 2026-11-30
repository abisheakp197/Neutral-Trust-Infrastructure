"""Tests for nti-proxy. Run with: python -m unittest discover -s tests -v"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PROXY = os.path.join(HERE, "..", "proxy.py")
FAKE = os.path.join(HERE, "fake_server.py")

try:
    import ube_foundation  # noqa: F401

    HAVE_PQ = True
except ImportError:
    HAVE_PQ = False


def build_env(policy, env=None):
    directory = tempfile.mkdtemp()
    policy_path = os.path.join(directory, "policy.json")
    receipts_path = os.path.join(directory, "receipts.jsonl")
    calls_path = os.path.join(directory, "calls.log")
    with open(policy_path, "w", encoding="utf-8") as handle:
        json.dump(policy, handle)

    base = {
        "NTI_DOWNSTREAM": f"{sys.executable} {FAKE}",
        "NTI_POLICY": policy_path,
        "NTI_RECEIPTS": receipts_path,
        "FAKE_CALLS": calls_path,
        "PATH": os.environ.get("PATH", ""),
    }
    base.update(env or {})
    return base, policy_path, receipts_path, calls_path


class Harness:
    def __init__(self, policy, env=None):
        self.env, self.policy_path, self.receipts_path, self.calls_path = build_env(policy, env)
        self.proc = subprocess.Popen(
            [sys.executable, PROXY],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self.env,
        )
        self.next_id = 0
        self.initialize()

    def _send(self, message):
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def _read_until(self, wanted_id):
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise AssertionError("proxy closed stdout")
            message = json.loads(line)
            if message.get("id") == wanted_id:
                return message

    def request(self, method, params=None):
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            message["params"] = params
        self._send(message)
        return self._read_until(self.next_id)

    def initialize(self):
        self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"},
            },
        )
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, tool, arguments):
        return self.request("tools/call", {"name": tool, "arguments": arguments})

    def forwarded(self):
        if not os.path.exists(self.calls_path):
            return []
        with open(self.calls_path, encoding="utf-8") as handle:
            return [line.strip() for line in handle if line.strip()]

    def receipts(self):
        with open(self.receipts_path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=5)


class ProxyTests(unittest.TestCase):
    def make(self, policy, env=None):
        harness = Harness(policy, env)
        self.addCleanup(harness.close)
        return harness

    def test_allowed_call_is_forwarded(self):
        h = self.make({"default": "deny", "allow": ["read_file"]})
        result = h.call("read_file", {"path": "/tmp/x"})
        self.assertEqual(result["result"]["content"][0]["text"], "ok:read_file")
        self.assertEqual(h.forwarded(), ["read_file"])

    def test_denied_call_never_reaches_the_server(self):
        h = self.make({"default": "deny", "allow": ["read_file"]})
        result = h.call("write_file", {"path": "/tmp/x"})
        self.assertTrue(result["result"]["isError"])
        self.assertIn("Denied by NTI", result["result"]["content"][0]["text"])
        self.assertEqual(h.forwarded(), [])

    def test_argument_rule_blocks_outside_root(self):
        h = self.make(
            {
                "default": "deny",
                "allow": ["read_file"],
                "rules": [{"tool": "read_file", "arg": "path", "match": "prefix", "value": "/srv"}],
            }
        )
        inside = h.call("read_file", {"path": "/srv/data.txt"})
        outside = h.call("read_file", {"path": "/etc/passwd"})
        self.assertFalse(inside["result"]["isError"])
        self.assertTrue(outside["result"]["isError"])
        self.assertIn("failed prefix rule", outside["result"]["content"][0]["text"])
        self.assertEqual(h.forwarded(), ["read_file"])

    def test_argument_rule_one_of(self):
        h = self.make(
            {
                "default": "deny",
                "allow": ["run_command"],
                "rules": [
                    {
                        "tool": "run_command",
                        "arg": "command",
                        "match": "one_of",
                        "value": ["ls", "cat"],
                    }
                ],
            }
        )
        self.assertFalse(h.call("run_command", {"command": "ls"})["result"]["isError"])
        self.assertTrue(h.call("run_command", {"command": "rm"})["result"]["isError"])

    def test_missing_argument_fails_closed(self):
        h = self.make(
            {
                "default": "deny",
                "allow": ["read_file"],
                "rules": [{"tool": "read_file", "arg": "path", "match": "prefix", "value": "/srv"}],
            }
        )
        result = h.call("read_file", {})
        self.assertTrue(result["result"]["isError"])
        self.assertIn("is missing", result["result"]["content"][0]["text"])

    def test_receipts_form_a_chain(self):
        h = self.make({"default": "deny", "allow": ["read_file"]})
        h.call("read_file", {"path": "/tmp/x"})
        h.call("write_file", {"path": "/tmp/x"})
        records = h.receipts()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["prev"], "0" * 64)
        self.assertEqual(records[1]["prev"], records[0]["hash"])
        self.assertEqual([r["decision"] for r in records], ["Allow", "Deny"])

    def test_edited_receipt_is_detected(self):
        h = self.make({"default": "deny", "allow": ["read_file"]})
        h.call("read_file", {"path": "/tmp/x"})
        with open(h.receipts_path, encoding="utf-8") as handle:
            record = json.loads(handle.readline())
        record["decision"] = "Deny"
        with open(h.receipts_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        verify = subprocess.run(
            [sys.executable, PROXY, "--verify", h.receipts_path],
            capture_output=True,
            text=True,
            env=h.env,
        )
        self.assertEqual(verify.returncode, 1)
        self.assertIn("hash mismatch", verify.stdout)

    @unittest.skipUnless(HAVE_PQ, "ube-foundation is not installed")
    def test_receipts_are_signed_with_ml_dsa_87(self):
        key = os.path.join(tempfile.mkdtemp(), "agent.key")
        h = self.make({"default": "deny", "allow": ["read_file"]}, {"NTI_PQ_KEY": key})
        h.call("read_file", {"path": "/tmp/x"})
        h.close()
        record = h.receipts()[0]
        self.assertEqual(record["alg"], "ml-dsa-87")
        self.assertGreaterEqual(len(record["sig"]), 9000)
        verify = subprocess.run(
            [sys.executable, PROXY, "--verify", h.receipts_path],
            capture_output=True,
            text=True,
            env=h.env,
        )
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
        self.assertIn("1 receipts verified", verify.stdout)

    def test_oversized_message_is_dropped(self):
        h = self.make({"default": "deny", "allow": ["read_file"]}, {"NTI_MAX_MESSAGE_BYTES": "512"})
        h.proc.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "a" * 2000}},
                }
            )
            + "\n"
        )
        h.proc.stdin.flush()
        result = h.call("read_file", {"path": "/tmp/x"})
        self.assertEqual(result["result"]["content"][0]["text"], "ok:read_file")
        self.assertEqual(h.receipts()[0]["reason"], "message too large")

    def test_denied_tools_can_be_hidden_from_tools_list(self):
        h = self.make({"default": "deny", "allow": ["read_file"]}, {"NTI_HIDE_DENIED_TOOLS": "1"})
        tools = h.request("tools/list")["result"]["tools"]
        self.assertEqual([tool["name"] for tool in tools], ["read_file"])

    def test_tools_list_is_untouched_by_default(self):
        h = self.make({"default": "deny", "allow": ["read_file"]})
        tools = h.request("tools/list")["result"]["tools"]
        self.assertEqual(len(tools), 4)

    def test_invalid_policy_is_rejected(self):
        env, *_ = build_env(
            {
                "default": "deny",
                "allow": ["read_file"],
                "rules": [{"tool": "read_file", "arg": "path", "match": "nonsense", "value": 1}],
            }
        )
        check = subprocess.run(
            [sys.executable, PROXY, "--check"], capture_output=True, text=True, env=env
        )
        self.assertEqual(check.returncode, 1)
        self.assertIn("unknown match", check.stderr)

    def test_policy_check_passes_for_valid_policy(self):
        h = self.make({"default": "deny", "allow": ["read_file"]})
        check = subprocess.run(
            [sys.executable, PROXY, "--check"], capture_output=True, text=True, env=h.env
        )
        self.assertEqual(check.returncode, 0)
        self.assertIn("policy ok", check.stdout)

    def test_downstream_exit_is_reported(self):
        h = self.make({"default": "allow"})
        h.proc.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 90,
                    "method": "tools/call",
                    "params": {"name": "crash", "arguments": {}},
                }
            )
            + "\n"
        )
        h.proc.stdin.flush()
        h.proc.stdin.close()
        self.assertEqual(h.proc.wait(timeout=10), 1)


if __name__ == "__main__":
    unittest.main()
