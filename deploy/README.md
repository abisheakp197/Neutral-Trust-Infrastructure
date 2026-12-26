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
token  -> {"id":"tok-1", … "token_version":1}
```

Verified on 2026-12-26 against `ghcr.io/abisheakp197/nti-verify:latest` (digest
`sha256:8dc01b00…b554f8`). The image reports server version `0.4.3` over MCP; the library source in
this repository is later, and the image is rebuilt by `publish-images.yml`, so a CLI flag added after
that build will not be present in the image until the next publish.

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

## Listing in the Docker MCP Catalog

`deploy/mcp-registry/` holds the exact entry for
[docker/mcp-registry](https://github.com/docker/mcp-registry):
`server.yaml` (pinned to this repo's commit, `directory: deploy/nti-verify`,
`run.command: mcp_server.py`) and `pr-body.md`.

Open the listing PR with your own GitHub login — the CI token cannot create
forks:

```bash
gh auth login                 # once, as abisheakp197
deploy/mcp-registry/submit.sh
```

The script forks `docker/mcp-registry`, adds `servers/nti/server.yaml`, commits
with sign-off, pushes, and opens the PR. Docker's CI then builds the image from
this repository and runs it to list tools. The server starts with no
configuration, so that step passes.

A listing only affects discoverability. The image on GHCR already works for
anyone who has the reference.

## Publishing

`.github/workflows/publish-images.yml` runs on every published release and on
`workflow_dispatch`. Each artifact is exercised before it is pushed: the image's
`demo` output is checked, and the policy is evaluated against three fixtures.

New GHCR packages are **private** by default. Make each one public once in
*Packages → package → Settings → Change visibility*.
