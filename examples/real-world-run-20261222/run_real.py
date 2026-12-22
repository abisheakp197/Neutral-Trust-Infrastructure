#!/usr/bin/env python3
"""One real public call, one receipt, three verdicts.

The call is a plain GET to https://api.github.com/zen, no auth, no key. It goes
through a local MCP stdio server (the JSON-RPC shape in
`examples/firecrawl-mcp-nti/`), so the response travels the same path a tool
response would. The raw bytes are kept, hashed, and bound into an
`nti.receipt.pq/4` receipt under profile `nti.wimse.interop/2`, signed with
ML-DSA-87 using a key generated for this run and never written anywhere.

    python run_real.py                      # call, mint receipt.json, signer.pub
    python run_real.py --negatives /tmp/neg # also write the two negative copies

The two negatives are the clean receipt with one thing changed and the signature
left alone, which is what someone without the key can do:

    tampered.json             response_digest altered after signing  -> FAIL
    missing-observation.json  receiver_observation removed           -> INCONCLUSIVE

The private key exists only in this process. `signer.pub` is the public half.
"""
from __future__ import annotations

import argparse
import base64
import copy
import json
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen

from nti_conformance.canonical import canonical_bytes, key_id, merkle_root, sha256_hex
from ube_foundation import PqcKeyPair

HERE = Path(__file__).resolve().parent
URL = "https://api.github.com/zen"
TOOL = "http_get"
CAPABILITY_ID = "policy:local-allow"
CAPABILITY_TOKEN_REF = "grant:local:api-github-com-zen"
SIGNER_ID = "org:nti-real-world-run"
LOG_ID = "log:local-mcp:real-world-run"
SOURCE_ID = "api.github.com"
SOURCE_VERSION = "2026-12-22"
PROFILE = "nti.wimse.interop/2"
SCHEMA = "nti.receipt.pq/4"
CALL_ID = "call-real-0001"


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def reply(id_, result):
    return {"jsonrpc": "2.0", "id": id_, "result": result}


# --- the MCP server side: one tool, one real HTTP GET ------------------------
def serve() -> int:
    """stdio JSON-RPC server exposing `http_get`. Bytes leave base64-encoded."""
    for line in sys.stdin:
        if not line.strip():
            continue
        message = json.loads(line)
        method = message.get("method")
        if method == "initialize":
            out = reply(message["id"], {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "real-world-http", "version": "1"},
            })
        elif method == "tools/list":
            out = reply(message["id"], {"tools": [{
                "name": TOOL,
                "description": "GET a public URL and return the exact response bytes.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"url": {"type": "string"}},
                    "required": ["url"],
                },
            }]})
        elif method == "tools/call":
            arguments = message["params"]["arguments"]
            request = Request(arguments["url"], headers={"User-Agent": "nti-real-world-run/1"})
            with urlopen(request, timeout=30) as response:
                body = response.read()
                payload = {
                    "status": response.status,
                    "content_type": response.headers.get("Content-Type"),
                    "byte_length": len(body),
                    "body_b64": base64.b64encode(body).decode("ascii"),
                }
            out = reply(message["id"], {"content": [{"type": "text", "text": json.dumps(payload)}]})
        else:
            out = {"jsonrpc": "2.0", "id": message.get("id"),
                   "error": {"code": -32601, "message": f"no method {method}"}}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


# --- the client side: drive the server over stdio ----------------------------
def mcp_call(url: str) -> dict:
    proc = subprocess.Popen([sys.executable, __file__, "--serve-mcp"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        def send(message: dict) -> dict:
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())

        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        result = send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                       "params": {"name": TOOL, "arguments": {"url": url}}})
    finally:
        proc.stdin.close()
        proc.wait(timeout=30)
    payload = json.loads(result["result"]["content"][0]["text"])
    payload["body"] = base64.b64decode(payload.pop("body_b64"))
    return payload


# --- the receipt -------------------------------------------------------------
def build_receipt(*, response_digest: str, url: str, key: PqcKeyPair,
                  now: datetime | None = None) -> dict:
    """nti.receipt.pq/4 under nti.wimse.interop/2: five Merkle slots, one signature.

    `response_digest` is SHA-256 over the exact response bytes, before any
    parsing. `payload_hash` is over the request the agent intended, so the
    receipt names both ends of the call.
    """
    now = now or datetime.now(timezone.utc)
    receipt_id = str(uuid.uuid4())
    payload_hash = sha256_hex(canonical_bytes({"tool": TOOL, "url": url}))
    action = {
        "actor": "agent:real-world-run@org:nti-real-world-run",
        "capability_id": CAPABILITY_ID,
        "capability_token_ref": CAPABILITY_TOKEN_REF,
        "payload_hash": payload_hash,
    }
    observation = {
        "arrivals": 1,
        "attempt_id": CALL_ID,
        "log_id": LOG_ID,
        "observation_id": f"obs-{CALL_ID}",
        "observed_through": iso(now),
        "reason_code": "executed",
        "receipt_id": receipt_id,
        "recorded_at": iso(now),
        "response_digest": response_digest,
        "revoked_at": None,
        "source_id": SOURCE_ID,
        "source_version": SOURCE_VERSION,
        "submission_sealed": True,
    }
    issued_at = iso(now + timedelta(seconds=1))
    signing_key_id = key_id(bytes.fromhex(key.public_key_hex()))
    slots = [
        sha256_hex(canonical_bytes(action)),
        sha256_hex(canonical_bytes({"decision": "Allow"})),
        sha256_hex(canonical_bytes(observation)),
        sha256_hex(canonical_bytes({"receipt_id": receipt_id, "issued_at": issued_at})),
        sha256_hex(canonical_bytes({"signing_key_id": signing_key_id})),
    ]
    body = {
        "schema": SCHEMA,
        "profile": PROFILE,
        "receipt_id": receipt_id,
        "issued_at": issued_at,
        "action": action,
        "decision": "Allow",
        "receiver_observation": observation,
        "merkle_root": merkle_root(slots),
        "signer_id": SIGNER_ID,
        "signing_key_id": signing_key_id,
    }
    body["signature"] = {"alg": "ML-DSA-87", "value": key.sign(canonical_bytes(body))}
    return body


def negatives(base: dict) -> dict[str, dict]:
    tampered = copy.deepcopy(base)
    tampered["receiver_observation"]["response_digest"] = sha256_hex(
        b"a response the observer never saw")
    missing = copy.deepcopy(base)
    missing.pop("receiver_observation", None)
    return {"tampered": tampered, "missing-observation": missing}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=URL)
    parser.add_argument("--out", default=str(HERE))
    parser.add_argument("--negatives", default=None,
                        help="directory for tampered.json and missing-observation.json")
    args = parser.parse_args(argv)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    response = mcp_call(args.url)
    raw = response["body"]
    (out / "raw-response.txt").write_bytes(raw)

    # The rule: SHA-256 over the bytes as received, no parsing, no normalisation.
    response_digest = sha256_hex(raw)

    key = PqcKeyPair()
    receipt = build_receipt(response_digest=response_digest, url=args.url, key=key)
    (out / "signer.pub").write_text(key.public_key_hex() + "\n")
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")

    print(f"url             {args.url}")
    print(f"http status     {response['status']}  {response['content_type']}")
    print(f"bytes           {len(raw)}")
    print(f"raw body        {raw.decode('utf-8', 'replace').strip()!r}")
    print(f"response_digest sha256 {response_digest}")
    print(f"payload_hash    {receipt['action']['payload_hash']}")
    print(f"merkle_root     {receipt['merkle_root']}")
    print(f"receipt_id      {receipt['receipt_id']}")
    print(f"issued_at       {receipt['issued_at']}")
    print(f"signing_key_id  {receipt['signing_key_id']}")

    if args.negatives:
        directory = Path(args.negatives)
        directory.mkdir(parents=True, exist_ok=True)
        for name, variant in negatives(receipt).items():
            (directory / f"{name}.json").write_text(
                json.dumps(variant, indent=2, sort_keys=True) + "\n")
        print(f"negatives       {directory}/tampered.json, {directory}/missing-observation.json")
    return 0


if __name__ == "__main__":
    if "--serve-mcp" in sys.argv:
        raise SystemExit(serve())
    raise SystemExit(main())
