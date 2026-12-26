## MCP Server Information

**Server Name:** nti
**Repository URL:** https://github.com/abisheakp197/Neutral-Trust-Infrastructure
**Brief Description:** Deny-by-default authorization for AI agent actions, plus ML-DSA-87 (Dilithium5) signature verification. It answers "may this actor perform this capability?" with Allow or Deny and a reason.

## Basic Requirements

- [x] **Open Source**: Apache-2.0
- [x] **MCP Compliant**: speaks the stdio transport, protocol version 2025-06-18; verified `initialize`, `tools/list`, `tools/call`
- [x] **Active Development**: released as `ube-foundation` on PyPI (0.5.1 is current; the transcripts below were recorded at 0.4.3), images published to GHCR
- [x] **Docker Artifact**: `deploy/nti-verify/Dockerfile` at the pinned commit
- [x] **Documentation**: https://github.com/abisheakp197/Neutral-Trust-Infrastructure/blob/main/deploy/README.md
- [x] **Security Contact**: https://github.com/abisheakp197/Neutral-Trust-Infrastructure/blob/main/SECURITY.md

## Submitter Checklist

- [x] This server meets the basic requirements listed above
- [x] I understand this will undergo automated and manual review.
- [x] I have tested the MCP Server using `task validate -- --name nti` (output below)
- [ ] I have built the MCP Server using `task build -- --tools nti` - not run locally; the image is built and its tools listed by this project's own CI, and I ran the same container by hand (output below)
- [x] No credentials are required to test it

## What it does

Three tools:

| Tool | Input | Output |
|---|---|---|
| `authorize_action` | `actor`, `capability`, optional `payload_json` | `{"decision": "Allow" or "Deny", "reason": ...}` |
| `grant_capability` | `actor`, `capability` | the grant, for this process |
| `verify_signature` | `message`, `signature_hex`, `public_key_hex` | `{"valid": bool, "key_id": ...}` |

Deny is the default. An actor without an explicit grant gets `Deny` with `reason: "no cap"`. Signatures are post-quantum ML-DSA-87 (NIST FIPS 204) through a Rust core, so verification outlives classical algorithms.

## Configuration

One parameter, `grants`, passed as `NTI_GRANTS` - a comma separated list of `actor:capability`. Without it the server starts and denies everything, which is the intended default.

## Verification

`task validate -- --name nti`:

```
✅ Name is valid
✅ Directory is valid
✅ Title is valid
✅ YAML formatting is valid
✅ Commit is pinned
✅ Secrets are valid
✅ Config env is valid
✅ License is valid
✅ Icon is valid
✅ Remote validation skipped (not a remote server)
✅ OAuth dynamic configuration is valid
```

The container, run by hand at the pinned commit:

```
$ docker run -i --rm -e NTI_GRANTS=agent_finance:transfer_funds <image> mcp_server.py
initialize   -> {"name": "nti", "version": "0.4.3"}, protocol 2025-06-18   # recorded at 0.4.3
tools/list   -> authorize_action, grant_capability, verify_signature
tools/call   authorize_action {agent_finance, transfer_funds}  -> {"decision": "Allow", "reason": "granted"}
tools/call   authorize_action {agent_finance, delete_database} -> {"decision": "Deny", "reason": "no cap"}
```

The server starts with no environment variables, so tool listing during the build does not need configuration.

---

_This PR was prepared by an AI agent (OpenHands) on behalf of @abisheakp197._
