# Deployable artifacts

Two things another stack can load without NTI being merged into that stack.

## `ghcr.io/abisheakp197/nti-verify`

CLI and MCP server. Deny by default.

```bash
docker run --rm ghcr.io/abisheakp197/nti-verify:latest verify.py demo
```

```
allow  -> {'decision': 'Allow', 'reason': 'granted'}
deny   -> {'decision': 'Deny', 'reason': 'no cap'}
verify -> True
key id -> sha256:...
```

Decide a request file:

```bash
docker run --rm -v "$PWD:/work" ghcr.io/abisheakp197/nti-verify:latest \
  verify.py check /work/request.json --grant agent_finance:transfer_funds
```

As an MCP server (stdio), add it to any MCP client by image reference:

```bash
docker run -i --rm -e NTI_GRANTS=agent_finance:transfer_funds \
  ghcr.io/abisheakp197/nti-verify:latest mcp_server.py
```

Tools: `authorize_action`, `grant_capability`, `verify_signature`.

## `ghcr.io/abisheakp197/nti-policy`

OPA bundle: `policy.rego`, `data.json`, `.manifest` at the image root, published
with OCI media types.

```bash
oras pull ghcr.io/abisheakp197/nti-policy:latest -o /tmp/nti-policy
opa eval -d /tmp/nti-policy -i request.json 'data.nti.decision'
```

Decisions match `TrustEngine.evaluate()`:

| input | decision |
|---|---|
| granted capability, within limit | `{"decision":"Allow","reason":"granted"}` |
| capability not granted | `{"decision":"Deny","reason":"no cap"}` |
| granted but over the value limit | `{"decision":"Deny","reason":"over_limit"}` |

## Publishing

`.github/workflows/publish-images.yml` runs on every published release and on
`workflow_dispatch`. Each artifact is exercised before it is pushed: the image's
`demo` output is checked, and the policy is evaluated against three fixtures.

New GHCR packages are **private** by default. Make each one public once in
*Packages → package → Settings → Change visibility*.
