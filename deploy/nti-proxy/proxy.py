#!/usr/bin/env python3
"""nti-proxy: a deny-by-default gate for MCP tool calls.

Sits between any MCP client and any MCP server. Every tools/call is checked
against a policy before it reaches the server, and every decision is written to
a hash-chained receipt log, signed when a key is configured.

    NTI_DOWNSTREAM="npx -y @modelcontextprotocol/server-filesystem /srv" \
    NTI_POLICY=policy.json \
    NTI_PQ_KEY=~/.nti/agent.key \
    python proxy.py

    python proxy.py --check                 # validate the policy
    python proxy.py --verify receipts.jsonl # verify chain and signatures

Environment:
    NTI_DOWNSTREAM          command that starts the real MCP server (required)
    NTI_POLICY              policy file (default: policy.json)
    NTI_RECEIPTS            receipt log (default: receipts.jsonl)
    NTI_PQ_KEY              ML-DSA-87 key file; generated on first use
    NTI_HMAC_KEY            hex key for HMAC receipts when NTI_PQ_KEY is unset
    NTI_MAX_MESSAGE_BYTES   largest accepted JSON-RPC line (default 4 MiB)
    NTI_HIDE_DENIED_TOOLS   "1" removes refused tools from tools/list
"""
import hashlib
import hmac
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time

VERSION = "0.1.0"
DEFAULT_MAX_MESSAGE_BYTES = 4 * 1024 * 1024
_RECEIPT_KEYS = ("v", "tool", "args", "decision", "reason", "call_id", "ts", "prev")
_MISSING = object()


def log(message):
    sys.stderr.write(f"nti-proxy: {message}\n")
    sys.stderr.flush()


class PolicyError(Exception):
    pass


MATCHERS = {
    "prefix": lambda value, ref: isinstance(value, str) and value.startswith(ref),
    "suffix": lambda value, ref: isinstance(value, str) and value.endswith(ref),
    "equals": lambda value, ref: value == ref,
    "one_of": lambda value, ref: value in ref,
    "regex": lambda value, ref: isinstance(value, str) and re.search(ref, value) is not None,
    "max_len": lambda value, ref: isinstance(value, (str, list, dict)) and len(value) <= ref,
}


def load_policy(path):
    try:
        with open(path, encoding="utf-8") as handle:
            policy = json.load(handle)
    except OSError as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise PolicyError(f"policy {path} is not valid JSON: {exc}") from exc

    if not isinstance(policy, dict):
        raise PolicyError("policy must be a JSON object")
    policy.setdefault("default", "deny")
    if policy["default"] not in ("allow", "deny"):
        raise PolicyError("default must be 'allow' or 'deny'")
    for key in ("allow", "deny"):
        policy.setdefault(key, [])
        if not isinstance(policy[key], list) or not all(isinstance(t, str) for t in policy[key]):
            raise PolicyError(f"{key} must be a list of tool names")
    policy.setdefault("rules", [])
    if not isinstance(policy["rules"], list):
        raise PolicyError("rules must be a list")

    for rule in policy["rules"]:
        if not isinstance(rule, dict):
            raise PolicyError("each rule must be an object")
        for field in ("tool", "arg", "match", "value"):
            if field not in rule:
                raise PolicyError(f"rule is missing '{field}': {rule}")
        if rule["match"] not in MATCHERS:
            raise PolicyError(
                f"unknown match '{rule['match']}' in rule {rule}; use one of {sorted(MATCHERS)}"
            )
    return policy


def get_arg(args, path):
    node = args
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


def evaluate(policy, tool, args):
    if tool in policy["deny"]:
        return False, "explicitly denied"
    if tool in policy["allow"]:
        for rule in policy["rules"]:
            if rule["tool"] != tool:
                continue
            value = get_arg(args, rule["arg"])
            if value is _MISSING:
                return False, f"{rule['arg']} is missing"
            if not MATCHERS[rule["match"]](value, rule["value"]):
                return False, f"{rule['arg']} failed {rule['match']} rule"
        return True, "granted"
    if policy["default"] == "allow":
        return True, "default allow"
    return False, "not granted"


def name_allowed(policy, tool):
    if tool in policy["deny"]:
        return False
    if tool in policy["allow"]:
        return True
    return policy["default"] == "allow"


def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")


class NoSigner:
    alg = "sha256"

    def sign(self, blob):
        return None, None


class HmacSigner:
    alg = "hmac-sha256"

    def __init__(self, key):
        self.key = key

    def sign(self, blob):
        return hmac.new(self.key, blob, hashlib.sha256).hexdigest(), None


class PqSigner:
    alg = "ml-dsa-87"

    def __init__(self, keypair):
        self.keypair = keypair

    def sign(self, blob):
        return self.keypair.sign(blob), self.keypair.public_key_hex()


def load_signer():
    pq_path = os.environ.get("NTI_PQ_KEY")
    hmac_hex = os.environ.get("NTI_HMAC_KEY")

    if pq_path:
        try:
            from ube_foundation import PqcKeyPair
        except ImportError:
            raise SystemExit("NTI_PQ_KEY is set but ube-foundation is not installed")
        path = os.path.expanduser(pq_path)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                keypair = PqcKeyPair.from_json(handle.read())
        else:
            keypair = PqcKeyPair()
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(keypair.to_json())
            log(f"generated ML-DSA-87 signing key at {path}")
        return PqSigner(keypair)

    if hmac_hex:
        return HmacSigner(bytes.fromhex(hmac_hex))

    return NoSigner()


class Receipts:
    def __init__(self, path, signer):
        self.path = path
        self.signer = signer
        self.prev = "0" * 64
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)

    def append(self, tool, args, allowed, reason, call_id):
        record = {
            "v": 1,
            "tool": tool,
            "args": args,
            "decision": "Allow" if allowed else "Deny",
            "reason": reason,
            "call_id": call_id,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "prev": self.prev,
        }
        blob = canonical(record)
        digest = hashlib.sha256(blob).hexdigest()
        record["hash"] = digest
        record["alg"] = self.signer.alg
        signature, public_key = self.signer.sign(blob)
        if signature:
            record["sig"] = signature
        if public_key:
            record["pk"] = public_key
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        self.prev = digest
        return digest


def verify_receipts(path):
    prev = "0" * 64
    checked = 0
    verifiers = {}
    for number, line in enumerate(open(path, encoding="utf-8"), start=1):
        line = line.strip()
        if not line:
            continue
        record = json.loads(line)
        if record.get("prev") != prev:
            return False, f"line {number}: prev does not match the previous hash"
        base = {key: record.get(key) for key in _RECEIPT_KEYS}
        blob = canonical(base)
        if hashlib.sha256(blob).hexdigest() != record.get("hash"):
            return False, f"line {number}: hash mismatch, record was edited"
        alg = record.get("alg", "sha256")
        if alg == "ml-dsa-87":
            from ube_foundation import PqcVerifier

            public_key = record["pk"]
            if public_key not in verifiers:
                verifiers[public_key] = PqcVerifier.from_public_key_hex(public_key)
            if not verifiers[public_key].verify(blob, record["sig"]):
                return False, f"line {number}: ML-DSA-87 signature is invalid"
        elif alg == "hmac-sha256":
            key_hex = os.environ.get("NTI_HMAC_KEY")
            if not key_hex:
                return False, f"line {number}: HMAC receipt but NTI_HMAC_KEY is unset"
            expected = hmac.new(bytes.fromhex(key_hex), blob, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, record["sig"]):
                return False, f"line {number}: HMAC mismatch"
        prev = record["hash"]
        checked += 1
    return True, f"{checked} receipts verified"


def run():
    downstream = os.environ.get("NTI_DOWNSTREAM")
    if not downstream:
        log("NTI_DOWNSTREAM is required")
        return 2

    max_bytes = int(os.environ.get("NTI_MAX_MESSAGE_BYTES", DEFAULT_MAX_MESSAGE_BYTES))
    hide_denied = os.environ.get("NTI_HIDE_DENIED_TOOLS", "0") == "1"

    try:
        policy = load_policy(os.environ.get("NTI_POLICY", "policy.json"))
    except PolicyError as exc:
        log(str(exc))
        return 2

    receipts = Receipts(os.environ.get("NTI_RECEIPTS", "receipts.jsonl"), load_signer())

    try:
        proc = subprocess.Popen(
            shlex.split(downstream),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
    except OSError as exc:
        log(f"cannot start downstream: {exc}")
        return 2

    list_ids = set()
    stopped = threading.Event()
    terminating = threading.Event()

    def stop(*_):
        terminating.set()
        stopped.set()
        try:
            proc.terminate()
        except OSError:
            pass

    for signal_name in ("SIGTERM", "SIGINT"):
        if hasattr(signal, signal_name):
            signal.signal(getattr(signal, signal_name), stop)

    def write(message):
        sys.stdout.write(json.dumps(message) + "\n")
        sys.stdout.flush()

    def pump():
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            if hide_denied:
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    message = None
                if message and message.get("id") in list_ids and "result" in message:
                    list_ids.discard(message["id"])
                    tools = message["result"].get("tools")
                    if isinstance(tools, list):
                        message["result"]["tools"] = [
                            tool for tool in tools if name_allowed(policy, tool.get("name", ""))
                        ]
                    line = json.dumps(message)
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        stopped.set()

    thread = threading.Thread(target=pump, daemon=True)
    thread.start()

    stdin = sys.stdin.buffer
    while not stopped.is_set():
        raw = stdin.readline(max_bytes + 1)
        if not raw:
            break
        if len(raw) > max_bytes:
            if not raw.endswith(b"\n"):
                while True:
                    chunk = stdin.readline(max_bytes + 1)
                    if not chunk or chunk.endswith(b"\n"):
                        break
            log(f"dropped a message larger than {max_bytes} bytes")
            receipts.append("", {}, False, "message too large", None)
            continue

        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            log("dropped a line that is not JSON")
            continue
        if not isinstance(message, dict):
            log("dropped a JSON-RPC message that is not an object")
            continue

        method = message.get("method")
        if method == "tools/list" and "id" in message:
            list_ids.add(message["id"])

        if method == "tools/call":
            params = message.get("params") or {}
            tool = params.get("name", "")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                args = {"_value": args}
            allowed, reason = evaluate(policy, tool, args)
            digest = receipts.append(tool, args, allowed, reason, message.get("id"))
            if not allowed:
                write(
                    {
                        "jsonrpc": "2.0",
                        "id": message.get("id"),
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": f"Denied by NTI: {reason} (receipt {digest[:16]})",
                                }
                            ],
                            "isError": True,
                        },
                    }
                )
                continue

        if proc.poll() is not None:
            log("downstream exited, stopping")
            return 1
        try:
            proc.stdin.write(line + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, ValueError):
            log("downstream closed its input, stopping")
            return 1

    try:
        proc.stdin.close()
    except (OSError, ValueError):
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    thread.join(timeout=5)
    if terminating.is_set():
        return 0
    return 0 if proc.returncode == 0 else 1


def main(argv):
    if "--version" in argv:
        print(VERSION)
        return 0
    if "--check" in argv:
        try:
            policy = load_policy(os.environ.get("NTI_POLICY", "policy.json"))
        except PolicyError as exc:
            log(str(exc))
            return 1
        print(
            f"policy ok: default={policy['default']} "
            f"allow={len(policy['allow'])} deny={len(policy['deny'])} rules={len(policy['rules'])}"
        )
        return 0
    if "--verify" in argv:
        index = argv.index("--verify")
        if index + 1 >= len(argv):
            log("--verify needs a receipt log path")
            return 2
        ok, message = verify_receipts(argv[index + 1])
        print(message)
        return 0 if ok else 1
    return run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
