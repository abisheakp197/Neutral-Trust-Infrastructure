"""nti-verify: one command that shows what NTI decides, and why.

    python verify.py demo
    python verify.py check request.json --grant agent_finance:transfer_funds
"""
from __future__ import annotations

import argparse
import json
import sys

from ube_foundation import PqcKeyPair, PqcVerifier, TokenBuilder, TrustEngine


def _request(actor: str, capability: str, payload: dict) -> str:
    return json.dumps(
        {
            "id": "req-1",
            "actor": actor,
            "capability": capability,
            "action": "execute",
            "input": payload,
            "signature": None,
            "pqc_signature": None,
            "public_key": None,
            "pqc_public_key": None,
            "token": None,
            "identity_claim": None,
        }
    )


def demo() -> int:
    engine = TrustEngine()
    engine.grant("agent_finance", "transfer_funds")

    allowed = json.loads(
        engine.evaluate(_request("agent_finance", "transfer_funds", {"amount": 500}))
    )
    denied = json.loads(
        engine.evaluate(_request("agent_finance", "delete_database", {"db": "prod"}))
    )
    print("allow  ->", allowed)
    print("deny   ->", denied)

    key = PqcKeyPair()
    message = b"transfer 500 USD from ops to payroll"
    signature = key.sign(message)
    verifier = PqcVerifier.from_public_key_hex(key.public_key_hex())
    print("verify ->", verifier.verify(message, signature))
    print("key id ->", verifier.key_id())

    token = TokenBuilder("tok-1", "agent_finance", "transfer_funds")
    token.expires("2027-01-01T00:00:00Z")
    token.max_executions(1)
    token.value_limit(1000, "USD")
    print("token  ->", token.build_json())

    return 0 if allowed.get("decision") == "Allow" and denied.get("decision") != "Allow" else 1


def check(path: str, grants: list[str]) -> int:
    engine = TrustEngine()
    for grant in grants:
        actor, _, capability = grant.partition(":")
        engine.grant(actor, capability)
    with open(path) as handle:
        decision = json.loads(engine.evaluate(handle.read()))
    print(json.dumps(decision, indent=2))
    return 0 if decision.get("decision") == "Allow" else 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nti-verify")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("demo", help="run the allow/deny/signature/token walkthrough")
    check_parser = sub.add_parser("check", help="decide a request JSON file")
    check_parser.add_argument("path")
    check_parser.add_argument("--grant", action="append", default=[], metavar="ACTOR:CAPABILITY")
    args = parser.parse_args(argv)

    if args.command == "check":
        return check(args.path, args.grant)
    return demo()


if __name__ == "__main__":
    sys.exit(main())
