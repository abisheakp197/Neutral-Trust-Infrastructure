# Revision 3 vectors: the neutral anchor

These are the pinned receipts for `nti.wimse.interop/3`. Revision 3 adds two
layers to the projection: an **anchor** (is the redemption in a log this
deployment accepts, and did that log give one answer) and a **clearing** binding
(is this the only redemption of the token).

Nothing in this directory names a commercial operator. Log identifiers are
`log:transparency:example-a` and `-b`, policy is `policy:accepted-logs:2026-12`,
and the operators in the receipts are `org:example-lab`. Any qualified operator
can fill the roles; the vectors only need two distinct ones to show that the
policy, not the name, decides.

## Regenerate

```bash
python interop/wimse-v3/generate.py
```

The generator writes `receipts/`, `keys/`, `policy/` and `state/`, and prints the
receipt key, the checkpoint key, the tree head and the leaf position. Keys are
fresh on every run, so the receipts are not reproducible byte for byte. What is
pinned is `cases.json`: the expected verdict per case. CI asserts that table
against the committed receipts, so a rule change has to change the table too.

## What is in each receipt

```text
1  action                    actor, capability_id, capability_token_ref, payload_hash
2  {"decision": ...}
3  receiver_observation      status provenance and the arrival conclusion
4  {"receipt_id": ..., "issued_at": ...}
5  {"signing_key_id": ...}   the key that signed the receipt
6  {"anchor": ...}           the neutral anchor, or null
```

Two keys are in play and they are not the same key:

| Key | Signs | Pinned by |
| --- | --- | --- |
| receipt key | the receipt body | `keys/WIMSE-V3-EX-01.pub`, given to the verifier with `--public-key` |
| checkpoint key | the checkpoint statement | `policy/trust-store.json`, inside `checkpoint_keys` |

A verifier that accepted the receipt key as a checkpoint key would let an issuer
mint its own log. That is why the two are separate inputs.

## The two inputs that are not in the receipt

`policy/trust-store.json` is **policy**: which logs, which checkpoint keys, which
status sources a deployment accepts. `state/state-*.json` is **observation**:
checkpoints and redemptions seen elsewhere. The state is what lets one receipt
answer an equivocation question; without it the verifier can only speak for the
view it was handed.

`policy/trust-store-other-log.json` accepts `log:transparency:example-b` instead
of `-a`. The same receipt that is INCONCLUSIVE under one policy is PASS under the
other, which is the point: acceptance is a deployment decision, not a property of
the log's name.

## Cases

`cases.json` is the table. Fourteen cases over nine receipts, because one receipt
answers differently under a different policy or a different view.

| Case | What it shows | Integrity | Authority | Anchor | Clearing | Exit |
| --- | --- | --- | --- | --- | --- | --- |
| `clean-high-assurance` | anchored, accepted, no conflicting view | PASS | PASS | PASS | PASS | 0 |
| `clean-local` | the same receipt with no policy supplied | PASS | PASS | PASS | PASS | 0 |
| `no-anchor-local` | offline receipt, local mode allows it | PASS | PASS | PASS | PASS | 0 |
| `no-anchor-high-assurance` | the same receipt, high-assurance requires an anchor | PASS | PASS | INCONCLUSIVE | INCONCLUSIVE | 2 |
| `bad-inclusion` | proof does not reach the head | PASS | PASS | FAIL | PASS | 1 |
| `log-not-accepted` | log `-b` against a policy that accepts `-a` | PASS | PASS | INCONCLUSIVE | PASS | 2 |
| `log-accepted-by-another-policy` | the same receipt against a policy that accepts `-b` | PASS | PASS | PASS | PASS | 0 |
| `checkpoint-key-not-pinned` | checkpoint signed by a key the policy does not list | PASS | PASS | INCONCLUSIVE | PASS | 2 |
| `missing-source-version` | status read with no version | PASS | INCONCLUSIVE | PASS | PASS | 2 |
| `equivocation` | the log showed two heads at one size | PASS | PASS | FAIL | PASS | 1 |
| `duplicate-redemption` | one jti, two receipts, two sequences | PASS | PASS | PASS | FAIL | 1 |
| `cross-silo-duplicate` | one jti anchored in two logs | PASS | PASS | PASS | FAIL | 1 |
| `swapped-key-id` | `signing_key_id` changed after signing | FAIL | PASS | PASS | PASS | 1 |
| `swapped-capability` | `capability_token_ref` changed after signing | FAIL | PASS | PASS | PASS | 1 |

Read the FAIL rows by which layer fails. `bad-inclusion`, `equivocation`,
`duplicate-redemption` and `cross-silo-duplicate` are all FAIL, and none of them
is a tampered receipt: the bytes are intact and the claim is refused. The two
`swapped-*` rows are the opposite: the claim is untouched and the bytes are not.

`log-not-accepted` and `checkpoint-key-not-pinned` are INCONCLUSIVE and not FAIL
on purpose. A self-asserted checkpoint is not disproved, it is unattributed. The
verifier says which of the two it is looking at.

## Why a duplicate is FAIL and not INCONCLUSIVE

A second redemption of one `jti` is a fact about two artifacts, not a gap in
evidence: the state names the other receipt and its global sequence, and the
failure message repeats both. "I cannot tell" would be the wrong answer to a
question the state already answered. The one case that stays PASS is the same
`jti`, same receipt and same sequence, which is the same redemption seen twice
and is reported as idempotent.
