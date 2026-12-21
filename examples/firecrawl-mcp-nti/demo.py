#!/usr/bin/env python3
"""Wrap one Firecrawl MCP tool call with nti-proxy and mint an NTI receipt.

    python demo.py                    # stand-in server, no key, no network
    FIRECRAWL_MCP_CMD="npx -y firecrawl-mcp" FIRECRAWL_API_KEY=... python demo.py

The call path is: this script -> nti-proxy -> Firecrawl MCP server. The proxy
decides whether the call is allowed and writes its decision to a hash-chained
log. This script then mints an nti.receipt.pq/4 receipt that binds that decision
to the bytes the server actually returned, signs it with ML-DSA-87, and checks
it with nti-conformance.

What the receipt adds to the proxy log: the log records what was permitted, the
receipt records what came back, and the response digest cannot be changed after
the fact without breaking the Merkle root and the signature.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from nti_conformance.canonical import canonical_bytes, key_id, merkle_root, sha256_hex
from ube_foundation import PqcKeyPair

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PROXY = REPO / "deploy" / "nti-proxy" / "proxy.py"
STAND_IN = HERE / "firecrawl_mcp_server.py"
POLICY = HERE / "policy.json"
WORK = HERE / "demo-out"

URL = "https://example.com"
TOOL = "firecrawl_scrape"
CAPABILITY_ID = "policy:firecrawl-scrape"
CAPABILITY_TOKEN_REF = "grant:firecrawl:scrape-example-com"
SIGNER_ID = "org:nti-demo"
LOG_ID = "log:nti-proxy:firecrawl-demo"
SOURCE_ID = "firecrawl-mcp"
PROFILE = "nti.wimse.interop/2"
SCHEMA = "nti.receipt.pq/4"
CALL_ID = "call-0001"


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mcp_call(*, url: str, downstream: str | None, work: Path) -> dict:
    """One tools/call through the proxy. Returns the response and the proxy record."""
    work.mkdir(parents=True, exist_ok=True)
    receipts_path = work / "proxy-receipts.jsonl"
    if receipts_path.exists():
        receipts_path.unlink()

    env = dict(os.environ)
    env["NTI_DOWNSTREAM"] = downstream or f"{sys.executable} {shlex.quote(str(STAND_IN))}"
    env["NTI_POLICY"] = str(POLICY)
    env["NTI_RECEIPTS"] = str(receipts_path)
    env["NTI_PQ_KEY"] = str(work / "proxy.key")

    proxy = subprocess.Popen(
        [sys.executable, str(PROXY)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env,
    )

    def send(message: dict) -> dict:
        proxy.stdin.write(json.dumps(message) + "\n")
        proxy.stdin.flush()
        while True:
            line = proxy.stdout.readline()
            if not line:
                raise SystemExit(f"proxy closed the stream: {proxy.stderr.read()[-400:]}")
            incoming = json.loads(line)
            if incoming.get("id") == message.get("id"):
                return incoming

    try:
        init = send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                     "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "firecrawl-nti-demo", "version": "1"}}})
        proxy.stdin.write(json.dumps({"jsonrpc": "2.0",
                                      "method": "notifications/initialized"}) + "\n")
        proxy.stdin.flush()
        answer = send({"jsonrpc": "2.0", "id": CALL_ID, "method": "tools/call",
                       "params": {"name": TOOL, "arguments": {"url": url,
                                                              "formats": ["markdown"]}}})
    finally:
        proxy.kill()
        proxy.wait(timeout=10)

    result = answer.get("result") or {}
    text = (result.get("content") or [{}])[0].get("text", "")
    if text.startswith("Denied by NTI"):
        raise SystemExit(f"the proxy refused the call: {text}")

    record = None
    for line in receipts_path.read_text().splitlines():
        candidate = json.loads(line)
        if str(candidate.get("call_id")) == CALL_ID:
            record = candidate
    if record is None:
        raise SystemExit("the proxy wrote no receipt for the call")
    if record["decision"] != "Allow":
        raise SystemExit(f"the proxy decided {record['decision']}: {record['reason']}")

    return {
        "response": json.loads(text),
        "proxy_record": record,
        "server_info": init["result"]["serverInfo"],
    }


def build_receipt(*, response: dict, call_id: str, url: str, key: PqcKeyPair,
                  source_version: str, now: datetime | None = None,
                  receipt_id: str | None = None, tool: str | None = None) -> dict:
    """The nti.receipt.pq/4 body: action, decision, observation, root, signature.

    `receipt_id` is the caller's correlation identifier when one is supplied. It is
    committed by slot 4 of the Merkle root, so a reader can join the receipt to an
    external record without the ID being changeable after signing.
    """
    now = now or datetime.now(timezone.utc)
    receipt_id = receipt_id or str(uuid.uuid4())
    payload_hash = sha256_hex(canonical_bytes({"tool": tool or TOOL, "url": url}))
    response_digest = sha256_hex(canonical_bytes(response))

    action = {
        "actor": "agent:firecrawl-demo@org:nti-demo",
        "capability_id": CAPABILITY_ID,
        "capability_token_ref": CAPABILITY_TOKEN_REF,
        "payload_hash": payload_hash,
    }
    observation = {
        "arrivals": 1,
        "attempt_id": call_id,
        "log_id": LOG_ID,
        "observation_id": f"obs-{call_id}",
        "observed_through": iso(now),
        "reason_code": "executed",
        "receipt_id": receipt_id,
        "recorded_at": iso(now),
        "response_digest": response_digest,
        "revoked_at": None,
        "source_id": SOURCE_ID,
        "source_version": source_version,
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


def verifier_command() -> list[str]:
    found = shutil.which("nti-conformance")
    return [found] if found else [sys.executable, "-m", "nti_conformance.cli"]


def verify(receipt_path: Path, public_key_path: Path) -> tuple[int, dict]:
    proc = subprocess.run(
        [*verifier_command(), "--receipt", str(receipt_path),
         "--public-key", str(public_key_path), "--json"],
        capture_output=True, text=True,
    )
    try:
        return proc.returncode, json.loads(proc.stdout)
    except json.JSONDecodeError:
        return proc.returncode, {"error": proc.stdout + proc.stderr}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=URL, help=f"page to scrape (default {URL})")
    parser.add_argument("--downstream", default=os.environ.get("FIRECRAWL_MCP_CMD"),
                        help="command that starts the MCP server (default: the stand-in)")
    parser.add_argument("--work", default=str(WORK), help="directory for receipts and keys")
    args = parser.parse_args(argv)

    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=True)

    key = PqcKeyPair()
    public_key_path = work / "signer.pub"
    public_key_path.write_text(key.public_key_hex() + "\n")

    call = mcp_call(url=args.url, downstream=args.downstream, work=work)
    server = call["server_info"]
    receipt = build_receipt(
        response=call["response"], call_id=CALL_ID, url=args.url, key=key,
        source_version=f"{server['name']}/{server['version']}",
    )
    receipt_path = work / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")

    code, verdict = verify(receipt_path, public_key_path)

    observation = receipt["receiver_observation"]
    print(f"downstream : {args.downstream or str(STAND_IN)}")
    print(f"server     : {server}")
    print(f"call       : {TOOL} url={args.url}")
    print(f"proxy      : {call['proxy_record']['decision']} "
          f"({call['proxy_record']['reason']}, chain hash {call['proxy_record']['hash'][:16]}…)")
    print(f"payload    : sha256 {receipt['action']['payload_hash']}")
    print(f"response   : sha256 {observation['response_digest']}")
    print(f"receipt    : {receipt_path}")
    print(f"public key : {public_key_path}")
    print(f"verify     : {verdict.get('final_verdict')} "
          f"(integrity {verdict.get('integrity_verdict')}, "
          f"authority {verdict.get('authority_verdict')}) exit {code}")
    return 0 if verdict.get("final_verdict") == "PASS" else code or 1


if __name__ == "__main__":
    sys.exit(main())
