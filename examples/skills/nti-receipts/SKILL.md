# nti-receipts

Wrap one tool call so that what came back can be checked later by someone who does not trust you.

This is a skill for agents: it tells you what to install, what to emit, and how to read the verdict.
It is short on purpose.

## Boundary, before anything else

A receipt proves **representational integrity only**: these bytes were observed, and this record has
not changed since it was signed.

It is **not authorization** — it does not show anyone permitted the call.
It is **not legal compliance** — it is not a certification or a regulatory artifact.

Do not describe a receipt as either. If a user asks whether a PASS means the action was allowed or
lawful, the answer is no.

## Install

```console
pip install nti-conformance==0.5.0 "ube-foundation>=0.5.1"
```

`nti-conformance` verifies. `ube-foundation` signs. Both are on PyPI.

## Emit a receipt

After a tool call returns, keep the **exact bytes** the tool produced and hash them. Do not re-serialise
parsed JSON first — that attests to your formatting, not to what arrived.

Build `nti.receipt.pq/4` under profile `nti.wimse.interop/2` with five Merkle slots:

1. `action` — actor, capability id, capability token ref, `payload_hash` over the request
2. `decision` — the decision you recorded
3. `receiver_observation` — `response_digest` over the response bytes, plus attempt, log, source and
   `submission_sealed`
4. receipt id with issue time
5. signing key id

Then sign the canonical body with ML-DSA-87 and attach `signature: {alg, value}`.

A working builder is `examples/real-world-run-20261222/run_real.py` in this repository. Copy the shape
from it rather than inventing field names.

Never commit the private key. Publish the public key file (hex) next to the receipts.

## Verify

```console
nti-conformance --receipt receipt.json --public-key signer.pub
```

| Verdict | Exit | Meaning |
| :--- | :--- | :--- |
| PASS | 0 | the receipt is intact and the observation is complete |
| FAIL | 1 | something changed after signing, or the signature does not verify |
| INCONCLUSIVE | 2 | evidence is missing, so nothing is established — fail closed |

Treat 2 as "not established", never as "probably fine". A missing observation is not agreement.

## Rules for agents using this

- Do not edit a receipt to make it verify. Re-sign only if you hold the key, and say so.
- Do not report PASS for a receipt you did not verify with the tool.
- Do not add compliance, certification or approval claims to a receipt or to a summary of one.
- If the bytes are not kept, the digest proves nothing. Store the bytes.
