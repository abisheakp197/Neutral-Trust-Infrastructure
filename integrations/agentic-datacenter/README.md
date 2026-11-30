# NTI gate adapter for Agentic-Datacenter

A command gate for [Agentic-Datacenter](https://github.com/agentic-datacenter/agentic-datacenter):
it reads one gate request on stdin, answers in their `agentic_datacenter.gate.http/1`
envelope on stdout, and records a signed receipt of each decision.

The point of it is one rule: the authorization decision and the receipt are the
same object. What NTI authorized is what the receipt says it authorized, and a
third party holding only a public key can check that afterwards.

## What it reads

Beyond the premises, a request may carry signed evidence:

| Field | What it is | Who signed it |
| --- | --- | --- |
| `mandate_statements` | the mandate chain: statements, issuers, first-seen times | the issuers that gave the mandate |
| `action_authorizations` | one person's signature over this exact step, with these arguments, once | the signer the site lists |

When either is present the adapter decides from it, rather than from a policy
written in advance: the chain comes out of the request, is verified against the
keys the request names, and the authority finding is NTI's own. The engine still
makes the decision. A grant derived from a statement lasts for that one request.

`mandates.py` and `authorizations.py` are ports of their published rule
(ADR 0039, 0040, 0048, 0049), not wrappers around their package, so this adapter
does not need their code at runtime. Agreement with them is tested rather than
asserted: `mandates_vectors.py` and `authorizations_vectors.py` run their
published vectors, and CI fetches those at a pinned commit.

## What it answers

Every answer carries `authority_holds` and `reason_details`, so a reader can tell
a finding from an absence. A refusal for want of authority says which kind:

| `reason_details.authority` | Meaning |
| --- | --- |
| `never_held` | no statement ever gave this principal the contract |
| `ended` | a withdrawal, a supersession or an expiry ended it |
| `unbound` | the chain does not establish authority: incomplete, forked, or forged |

A signature that does not cover the values asked for is refused citing
`authority`, because the mandate may hold and the step is still unsigned.

## Settings

| Variable | Meaning |
| --- | --- |
| `ADC_NTI_POLICY` | the policy file: grants, caveats, issuers, receipt settings |
| `ADC_NTI_RISK_KEY_FILE` | Ed25519 seed for the risk assertion this gate issues |
| `ADC_NTI_RISK_TIERS` | JSON mapping of the site's risk tiers to basis points |
| `ADC_NTI_RECEIPT_KEY_FILE` | ML-DSA seed for signing receipts |
| `ADC_NTI_REPLAY_CACHE` | SQLite file for single-use execution ids; unset disables replay protection |
| `ADC_NTI_REPLAY_WINDOW_SECS` | Replay freshness window in seconds, default `300` |
| `ADC_NTI_MEASUREMENT` | `production` to evaluate without a simulated clock |

Replay protection is off unless `ADC_NTI_REPLAY_CACHE` names a writable SQLite
file. When it is set, the gate reserves each request's `execution_id` (or a
digest of the request when none is supplied) and refuses a second use inside
`ADC_NTI_REPLAY_WINDOW_SECS` with `REPLAY_DETECTED`. If the file cannot be
opened, the gate denies with `REPLAY_CACHE_UNAVAILABLE` rather than proceeding
unprotected.

## Checking it

```bash
pip install -r requirements.txt pytest   # ube-foundation==0.4.2 plus cryptography, which it does not pull in

# their published rules, at a pinned commit
curl -sO https://raw.githubusercontent.com/agentic-datacenter/agentic-datacenter/<commit>/docs/reference/mandate-vectors.json
curl -sO https://raw.githubusercontent.com/agentic-datacenter/agentic-datacenter/<commit>/docs/reference/mandate-vectors-grant-bound.json
curl -sO https://raw.githubusercontent.com/agentic-datacenter/agentic-datacenter/<commit>/docs/reference/action-authorization-vectors.json
python mandates_vectors.py mandate-vectors.json mandate-vectors-grant-bound.json
python authorizations_vectors.py action-authorization-vectors.json

# this adapter's own behaviour
python -m pytest tests/ -q

# against their tools, with the gate configured
export ADC_GATE_COMMAND="python $PWD/adapter.py"
export ADC_NTI_POLICY="$PWD/policy.example.json"
agentic-datacenter gate check command_gate
ADC_GATE_VERIFIES_MANDATES=1 agentic-datacenter gate advise command_gate

# the case corpora this repository ships
python ar/run_ar_cases.py       # ancestor revocation: a parent that is revoked or unknown
python ar/run_fc_cases.py       # freshness and completeness, from the AAE draft
python risk/run_risk_cases.py   # a risk score that arrives from outside the engine
python risk/run_replay_cases.py # the same signed request twice: ALLOW then REPLAY_DETECTED
```
