"""MCP server exposing NTI decisions to any agent that speaks MCP.

    NTI_GRANTS=agent_finance:transfer_funds python mcp_server.py
"""
from __future__ import annotations

import json
import os

from mcp.server.mcpserver import MCPServer
from ube_foundation import PqcVerifier, TrustEngine

server = MCPServer(
    name="nti",
    version="0.4.3",
    instructions="Authorize agent actions, and verify ML-DSA-87 signatures.",
)

_engine = TrustEngine()


def _load_grants() -> None:
    for pair in filter(None, (p.strip() for p in os.environ.get("NTI_GRANTS", "").split(","))):
        actor, _, capability = pair.partition(":")
        _engine.grant(actor, capability)


def _decision(actor: str, capability: str, payload: dict) -> dict:
    request = {
        "id": "mcp-1",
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
    return json.loads(_engine.evaluate(json.dumps(request)))


@server.tool(description="Ask NTI whether an actor may perform a capability.")
def authorize_action(actor: str, capability: str, payload_json: str = "{}") -> dict:
    """Return the NTI decision for one action. Deny is the default."""
    try:
        payload = json.loads(payload_json or "{}")
    except json.JSONDecodeError as exc:
        return {"decision": "Deny", "reason": f"invalid payload_json: {exc}"}
    return _decision(actor, capability, payload)


@server.tool(description="Grant a capability to an actor in this server's memory.")
def grant_capability(actor: str, capability: str) -> dict:
    """Grant a capability. Grants are process-local and lost on restart."""
    _engine.grant(actor, capability)
    return {"granted": True, "actor": actor, "capability": capability}


@server.tool(description="Verify an ML-DSA-87 (Dilithium5) signature against a public key.")
def verify_signature(message: str, signature_hex: str, public_key_hex: str) -> dict:
    """Return whether the signature is valid for the message.

    signature_hex is the string PqcKeyPair.sign() returns, which is hex.
    """
    verifier = PqcVerifier.from_public_key_hex(public_key_hex)
    try:
        valid = verifier.verify(message.encode(), signature_hex)
    except Exception as exc:  # malformed hex surfaces as a binding-specific error
        return {"valid": False, "reason": str(exc)}
    return {"valid": valid, "key_id": verifier.key_id()}


if __name__ == "__main__":
    _load_grants()
    server.run("stdio")
