## What this adds

An MCP server that answers one question for an agent: may this actor perform this capability?

It is deny-by-default. A capability must be granted explicitly, so an agent asking about something nobody granted gets `Deny` with `reason: "no cap"`.

Three tools:

| Tool | What it does |
|---|---|
| `authorize_action` | `actor`, `capability`, optional `payload_json` -> `{"decision": "Allow" or "Deny", "reason": ...}` |
| `grant_capability` | grants a capability to an actor for this process |
| `verify_signature` | verifies an ML-DSA-87 (Dilithium5, NIST FIPS 204) signature against a hex public key |

Signing uses post-quantum ML-DSA-87 through a Rust core, so verification survives the move away from classical signatures.

## Source

- Project: https://github.com/abisheakp197/Neutral-Trust-Infrastructure
- Dockerfile: `deploy/nti-verify/Dockerfile` (pinned commit above)
- License: Apache-2.0

The same image is also published at `ghcr.io/abisheakp197/nti-verify`, but this entry builds from source so the catalog image gets Docker's signatures, provenance, and SBOMs.

## Configuration

One parameter, `grants`, a comma separated list of `actor:capability`. It is passed as `NTI_GRANTS`. Without it the server runs and denies everything, which is the intended default.

## Verification

Built and run locally at the pinned commit:

```
$ docker run -i --rm -e NTI_GRANTS=agent_finance:transfer_funds <image> mcp_server.py
initialize   -> serverInfo {"name": "nti", "version": "0.4.3"}, protocol 2025-06-18
tools/list   -> authorize_action, grant_capability, verify_signature
tools/call   authorize_action {agent_finance, transfer_funds} -> {"decision": "Allow", "reason": "granted"}
tools/call   authorize_action {agent_finance, delete_database} -> {"decision": "Deny", "reason": "no cap"}
```

The server starts with no environment variables, so `task build -- --tools nti` can list its tools without configuration.

---

_This PR was prepared by an AI agent (OpenHands) on behalf of @abisheakp197._
