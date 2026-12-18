# Security notes

## Keys

- No API key is stored in this directory. `test_demo.py` fails if a
  key-shaped string (`fc-…`) appears in any file.
- `FIRECRAWL_API_KEY` is read from the environment by the MCP server process and
  is never written to disk, printed, or put in a receipt.
- The demo generates a fresh ML-DSA-87 signing key on every run, writes the
  public half to `demo-out/signer.pub`, and discards the process when it exits.
  These keys are for the demo only; do not reuse them.

## What the demo touches

- It scrapes `https://example.com` by default, a page published for exactly this
  purpose. Change `--url` deliberately.
- The bundled `firecrawl_mcp_server.py` serves a fixture and makes no network
  call at all. Only when `FIRECRAWL_MCP_CMD` is set does traffic leave the
  machine, and then it goes to the server you named.
- The policy allows one tool on one URL prefix and denies everything else by
  default.

## What it does not do

- It does not scrape authenticated, protected, or personal data, and the policy
  as shipped would refuse such a call on the URL rule.
- It does not bypass a site's terms, robots policy, or rate limits. If you point
  it at a real target, that is your call and your responsibility.
- It does not claim any affiliation with Firecrawl.

## Reporting

Security issues in the NTI code in this repository: see the repository-level
`SECURITY.md`.
