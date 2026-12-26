# nti-proxy

A deny-by-default gate for MCP tool calls.

It sits between any MCP client and any MCP server. Every `tools/call` is checked
against a policy before the server sees it, and every decision is written to a
hash-chained receipt log that can be signed with ML-DSA-87. The arguments a
receipt keeps are redacted by default, so the log does not become a second copy
of your customer data.

Nothing changes in the server. Nothing changes in your agent. One entry in the
client config. It speaks stdio, which is what desktop clients spawn, and
streamable HTTP, which is what a shared gateway needs.

Three things it can prove that a plain log cannot: that no call bypassed it
(reconciliation), that one argument field was in a signed call without revealing
the others (selective disclosure), and that the evidence survives a key rotation
(cross-signed transitions, see `packages/nti-neutral`).

```
client  ->  nti-proxy  ->  any MCP server
             |
             +-- policy check, argument redaction, receipt log
```

## Quick start

```bash
git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
cd Neutral-Trust-Infrastructure/deploy/nti-proxy
cp policy.example.json policy.json
python demo.py
```

```
downstream: /usr/bin/python3 /path/to/deploy/nti-verify/mcp_server.py
server:     {'name': 'nti', 'version': '0.4.3'}   # recorded at 0.4.3; a 0.5.x install prints its own version

tool                 caller asked for       decision
------------------------------------------------------------------------------
grant_capability     delete_database        Denied by NTI: explicitly denied (receipt 413abb8c12a741b5)
authorize_action     transfer_funds         Allow (server)
authorize_action     delete_database        Deny (server)
```

Row one is the proxy refusing before the server sees the call. Rows two and
three reach the server, and its own capability check decides.

It also wraps servers it has never seen. Tested against Anthropic's
`@modelcontextprotocol/server-filesystem`:

```
read_file    -> hello from a file NTI never saw
write_file   -> Denied by NTI: explicitly denied (receipt ed18ba4f08d42230)

$ ls
hello.txt  policy.json  receipts.jsonl      # the refused write never happened
```

## Use it with a server you already run

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "python",
      "args": ["/absolute/path/to/deploy/nti-proxy/proxy.py"],
      "env": {
        "NTI_DOWNSTREAM": "npx -y @modelcontextprotocol/server-filesystem /srv/data",
        "NTI_POLICY": "/absolute/path/to/policy.json",
        "NTI_RECEIPTS": "/absolute/path/to/receipts.jsonl",
        "NTI_PQ_KEY": "/absolute/path/to/agent.key"
      }
    }
  }
}
```

Point your client at `filesystem-guarded` instead of the server. That is the
whole migration.

## How a decision is made

Rules are evaluated in this order, and the first match wins:

| Order | Condition | Outcome |
|---|---|---|
| 1 | tool is in `deny` | refused, `explicitly denied` |
| 2 | tool is in `allow` | every `rules` entry for that tool must pass, else refused |
| 3 | neither list | `default`, which is `deny` unless you set it to `allow` |

A rule names one argument and one matcher:

```json
{
  "tool": "read_file",
  "arg": "path",
  "match": "prefix",
  "value": "/srv/data"
}
```

| Matcher | Passes when |
|---|---|
| `prefix` | the argument string starts with `value` |
| `suffix` | the argument string ends with `value` |
| `equals` | the argument equals `value` |
| `one_of` | the argument is in the `value` list |
| `regex` | `re.search(value, argument)` matches |
| `max_len` | the argument is at most `value` long |

A missing argument fails closed. Nested arguments use a dotted path, e.g.
`"arg": "options.path"`.

Validate a policy before you deploy it:

```bash
NTI_POLICY=policy.json python proxy.py --check
```

## Argument redaction

A receipt that stores `{"note": "card 4111..."}` is a copy of the customer record
living under a different retention rule, readable by whoever reads the log. The
gate still has to bind each decision to the arguments it was made about, so the
full arguments are hashed and only a shape is kept.

```json
{
  "default": "deny",
  "allow": ["read_file"],
  "deny": ["write_file"],
  "rules": [],
  "receipts": {
    "redaction": { "mode": "keep", "keep": ["path"], "keys": "names" }
  }
}
```

| `mode` | The receipt stores |
|---|---|
| `hash` (default) | a digest, the byte count, and the sorted names of the top-level fields |
| `keep` | the dotted paths named in `keep` verbatim; every other leaf as a digest |
| `off` | the arguments as they arrived. Opt in deliberately |

Every mode still writes `args_sha256` over the canonical full arguments, so an
auditor can tie a receipt to the tool server's own log without either side
holding the plaintext. A `keep` structure larger than 64 KiB falls back to `hash`
for that record rather than writing a receipt longer than the message that
produced it.

## Streamable HTTP

A stdio proxy belongs to one client on one machine. A gateway serves many
callers, so it needs a socket and a way to tell callers apart.

```bash
NTI_OIDC_ISSUER=https://issuer.example \
NTI_OIDC_JWKS=https://issuer.example/.well-known/jwks.json \
NTI_OIDC_AUDIENCE=nti-proxy \
NTI_DOWNSTREAM="npx -y @modelcontextprotocol/server-filesystem /srv" \
python proxy.py --http 127.0.0.1:8080
```

| Route | Meaning |
|---|---|
| `POST /mcp`, `POST /` | one JSON-RPC object or batch per request |
| `GET /healthz` | liveness, plus the receipt log path |
| `GET` elsewhere | refused: this proxy answers POST and holds no stream open |

The bearer token is checked against the issuer's key set on every request, and
the `sub` claim becomes `caller` in the receipt. Bodies that are not JSON-RPC
objects are refused with `400` and recorded, under a per-minute refusal budget so
a scanner cannot fill the log.

Without OIDC, HTTP mode is refused unless `NTI_HTTP_ALLOW_ANONYMOUS=1`, and the
proxy only binds a loopback address. A socket anyone can reach with no identity
is not a gate; it is a hole with a receipt trail.

## Container image

```bash
docker build -t nti-proxy:local .
docker run --rm -i \
  -e NTI_DOWNSTREAM="node /srv/server.js" \
  -v "$PWD/policy.json:/etc/nti/policy.json:ro" \
  -v "$PWD/logs:/var/log/nti" \
  nti-proxy:local
```

The image runs as uid `10001`, reads `/etc/nti/policy.json` and writes
`/var/log/nti/receipts.jsonl`. The release workflow publishes it as
`ghcr.io/<owner>/nti-proxy:<version>` and `:latest` alongside `nti-verify`, with
the proxy's own version rather than the conformance package's, because the two
ship separately.

## Selective disclosure

A receipt that stores `sha256(arguments)` binds the decision to the call, but an
auditor can only use that hash to confirm arguments they already hold in full.
The cases this gate exists for are the other way round: a support call carries a
`ticket_id` next to a customer record, and the auditor needs the one and not the
other.

Every receipt therefore also carries `args_merkle_root`, the root of a tree with
one leaf per argument field, inside the signed body. Anyone who still holds the
arguments can later reveal chosen fields and prove they belong to that call:

```bash
# the caller keeps policy.json, receipts.jsonl and the original arguments
python proxy.py --disclose --receipts receipts.jsonl \
  --hash 6c7f... --args call.json --paths ticket_id > bundle.json

# the auditor holds only the bundle and the root the receipt signed
python proxy.py --verify-disclosure bundle.json --root <args_merkle_root>
# disclosure ok: ticket_id under root 3f9c...
```

The bundle contains the revealed value, a sibling path, the tree size and the
root. Nothing else: the other fields are present only as hashes on the path. A
verifier that recomputes the same root has established that this `ticket_id` was
in this call, and has learned nothing about the card number beside it.

Leaf names are segment lists, not parsed strings: `{"a.b": 1}` and
`{"a": {"b": 1}}` are different fields, `items[0].sku` names one element, and a
label that does not render from its own segments is refused rather than trusted.

## Completeness

A hash chain proves no edits and no deletions among the entries it holds. It
cannot prove that a call never happened outside the proxy. That needs a second,
independent record: the tool server's own log.

```bash
python proxy.py --receipts receipts.jsonl --reconcile server.jsonl
python proxy.py --receipts receipts.jsonl --reconcile server.jsonl --json
```

The server log is one JSON object per call, with either the arguments or their
digest:

```json
{"tool": "read_file", "args": {"path": "/srv/data/a.txt"}}
{"tool": "read_file", "args_sha256": "9c1f..."}
```

Both sides are joined on the tool name and the digest of the canonical
arguments, never on the JSON-RPC id, which the client chooses. Three
disagreements are named:

| Finding | Meaning |
|---|---|
| `bypass` | the server ran a call the receipt log has no record of |
| `executed_after_denial` | the server ran a call the gate refused |
| `receipt_without_call` | the gate allowed a call the server never saw |

A refusal that never reached the server is counted, not flagged. Exit codes: `0`
clean, `1` a call ran without authorisation, `2` an allowed call has no server
record, `64`/`65` usage and malformed input.

The limit is worth stating: identical calls produce identical digests, so a
replay of the same arguments is indistinguishable from legitimate repetition by
digest alone, and the report counts those as `repeated_argument_sets` instead of
claiming to have resolved them.

## Receipts

Every decision appends one line, including the hash of the previous line, so
editing or deleting an earlier record breaks the chain.

```json
{"v":3,"tool":"write_file",
 "args":{"_redacted":"hash","_sha256":"9c1f...","_bytes":17,"_keys":["path"]},
 "args_sha256":"9c1f...","args_merkle_root":"3f9c...","caller":"user@example",
 "decision":"Deny","reason":"explicitly denied","call_id":7,
 "ts":"2026-11-30T18:45:09Z","prev":"0000...","hash":"6c7f...",
 "alg":"ml-dsa-87","sig":"...","pk":"..."}
```

Versions 1 and 2 still verify under the field list they were written with. A
call with more argument fields than the commitment limit is recorded as version 2
with no disclosure claim, which is visible as a missing field rather than a
promise that cannot be kept.

`caller` is the authenticated subject in HTTP mode and `null` over stdio, where
the OS user is the only identity there is.

Signing is optional and chosen by environment:

| Setting | Signature | Verifiable by |
|---|---|---|
| `NTI_PQ_KEY=/path/key` | ML-DSA-87 (post-quantum) | anyone with the public key |
| `NTI_HMAC_KEY=<hex>` | HMAC-SHA256 | only the key holder |
| neither | none, hash chain only | anyone, for tamper evidence |

With `NTI_PQ_KEY` the key is generated on first use and stored at mode `0600`.
The public key travels in each receipt, so verification needs nothing but the
log and `ube-foundation`:

```bash
python proxy.py --verify receipts.jsonl
# 42 receipts verified
```

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `NTI_DOWNSTREAM` | required | command that starts the real MCP server |
| `NTI_POLICY` | `policy.json` | policy file |
| `NTI_RECEIPTS` | `receipts.jsonl` | receipt log, created mode `0600` |
| `NTI_PQ_KEY` | unset | ML-DSA-87 key file; generated on first use |
| `NTI_HMAC_KEY` | unset | hex HMAC key when `NTI_PQ_KEY` is unset |
| `NTI_MAX_MESSAGE_BYTES` | 4 MiB | largest accepted JSON-RPC line |
| `NTI_HIDE_DENIED_TOOLS` | `0` | `1` removes refused tools from `tools/list` |
| `NTI_REPLY_TIMEOUT` | `30` | seconds to wait for a downstream reply |
| `NTI_HTTP_LISTEN` | unset | `host:port` for streamable HTTP (same as `--http`) |
| `NTI_HTTP_MAX_CONCURRENCY` | `16` | concurrent HTTP requests |
| `NTI_HTTP_ALLOW_ANONYMOUS` | `0` | `1` allows HTTP without OIDC, loopback only |
| `NTI_OIDC_ISSUER` | unset | required `iss` claim |
| `NTI_OIDC_JWKS` | unset | https URL, or a file path, of the issuer's key set |
| `NTI_OIDC_AUDIENCE` | unset | required `aud` claim |
| `NTI_OIDC_ALGS` | `RS256` | comma-separated accepted signing algorithms |
| `NTI_OIDC_ALLOW_INSECURE` | `0` | `1` allows an `http://` JWKS (tests only) |

A JWKS served over plain `http://` is refused unless
`NTI_OIDC_ALLOW_INSECURE=1` is set: keys fetched over a channel an attacker
controls are the attacker's keys.

Exit codes: `0` the client closed its own input, `1` the downstream server died
under us, `2` bad configuration.

## Threat model

**Stops:** an agent calling a tool that the policy does not grant, including
calls whose arguments fall outside a permitted root or allowlist. The server
never receives the refused call.

**Records:** every allow and deny, with the arguments, in a tamper-evident
chain; signed receipts let a third party check the log without your key.

**Does not stop:** a server doing something on its own initiative, an agent
reaching a server that is not behind the proxy, or a policy author who grants
too much. Argument rules compare strings; they do not resolve symlinks or
normalise paths, so `prefix` on `/srv/data` does not by itself block
`/srv/data/../../etc/passwd`. Normalise before you compare, or keep the server
in a container whose filesystem is already the boundary.

**Not yet:** policy signing or remote policy distribution, per-tenant keys, rate
limits, and Windows testing. The receipt chain is tamper-evident, not
tamper-proof: whoever can rewrite the whole file can rebuild the chain, which is
why signatures exist.

## Tests

```bash
python -m unittest discover -s tests -v
```

One hundred and eight tests cover allow, deny, argument rules, fail-closed behaviour on
missing arguments, receipt chaining, tamper detection, ML-DSA-87 signing and
verification, oversized messages, `tools/list` filtering, policy validation,
downstream failure, redaction in all three modes, JWT validation over a key set,
JSON-RPC batching over HTTP, the refusal budget, selective disclosure against
eight adversarial bundle mutations, and reconciliation against bypasses,
executions after denial and fabricated receipts. The signing test is skipped
when `ube-foundation` is not installed.
