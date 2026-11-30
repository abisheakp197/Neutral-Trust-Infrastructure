# nti-proxy

A deny-by-default gate for MCP tool calls.

It sits between any MCP client and any MCP server. Every `tools/call` is checked
against a policy before the server sees it, and every decision is written to a
hash-chained receipt log that can be signed with ML-DSA-87.

Nothing changes in the server. Nothing changes in your agent. One entry in the
client config.

```
client  ->  nti-proxy  ->  any MCP server
             |
             +-- policy check, receipt log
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
server:     {'name': 'nti', 'version': '0.4.3'}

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

## Receipts

Every decision appends one line, including the hash of the previous line, so
editing or deleting an earlier record breaks the chain.

```json
{"v":1,"tool":"write_file","args":{"path":"/tmp/x"},"decision":"Deny",
 "reason":"explicitly denied","call_id":7,"ts":"2026-11-30T18:45:09Z",
 "prev":"0000...","hash":"6c7f...","alg":"ml-dsa-87","sig":"...","pk":"..."}
```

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

Exit codes: `0` clean shutdown, `1` downstream died or failed, `2` bad
configuration.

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

Fourteen tests cover allow, deny, argument rules, fail-closed behaviour on
missing arguments, receipt chaining, tamper detection, ML-DSA-87 signing and
verification, oversized messages, `tools/list` filtering, policy validation and
downstream failure. The signing test is skipped when `ube-foundation` is not
installed.
