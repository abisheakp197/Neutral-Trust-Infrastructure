# nti-conformance

Verify an ML-DSA signature with an implementation the signer did not write.

A key registered as ML-DSA-87 can be a pre-standardisation Dilithium implementation.
The two produce identical public key and signature lengths, so no length check, no
schema check and no self-test separates them. A system that verifies with its own code
always agrees with itself. This tool does not.

## One line in CI

```bash
pip install nti-conformance && nti-conformance --alg ML-DSA-87 \
  --public-key pub.bin --signature sig.bin --message msg.bin
```

Exit codes are the verdict, not a side channel:

| Code | Meaning |
| --- | --- |
| `0` | PASS: an independent FIPS 204 implementation verified it |
| `1` | FAIL: the evidence is false |
| `2` | INCONCLUSIVE: the tool cannot answer, and says why |
| `64` | the invocation was wrong |

`2` and `64` are separate on purpose. A gate that cannot tell "the evidence is
inconclusive" from "I called it wrong" will eventually report a malformed
invocation as a finding.

## Receipts

```bash
nti-conformance --receipt receipt.json --public-key pub.bin --json
```

The signed body is recomputed from the receipt exactly as the specification defines
(JSON with sorted keys, separators `,` and `:`, non-ASCII preserved) minus the
`signature` member.

## Profiles

A receipt says which rule set applies, and the tool reads it rather than guessing
from field names.

| Receipt | Rule set |
| --- | --- |
| `profile: "nti.wimse.interop/1"` | WIMSE projection: `receiver_observation` is leaf 3, `signer_id` is top level, and the verdict is the arrival verdict |
| no `profile`, `observed_status` present | base `nti.receipt.pq/4` |
| no `profile`, no `observed_status` | refused as unreadable |
| any other `profile` | refused; it does not fall back to base rules |

A base `/4` receipt is in scope for this tool, just not for the WIMSE profile. Ask
for the profile and it says so instead of answering a question you did not ask:

```bash
nti-conformance --receipt base.json --public-key pub.bin \
  --profile nti.wimse.interop/1        # INCONCLUSIVE, exit 2, out of scope
```

## Two receipts that share a receiver log

```bash
nti-conformance --pair open-window.json sealed.json --public-key pub.bin
```

Same receiver, same log, same attempt, both `decision: "Allow"`. One is
INCONCLUSIVE (zero arrivals, window still open) and the other FAIL (zero arrivals,
submission sealed). The pair is what shows the difference is in the observation and
not in the decision. The exit code follows the more severe verdict.

## What a failure means

If the key and signature are the correct lengths for the declared algorithm but
verification fails, one of two things happened: the message was altered, or the signer
used a different variant that produces the same sizes. The tool says so rather than
guessing.

## Scope

This tool verifies signatures. It does not establish that a decision was correct, that
an issuer was authorised, or that a key belongs to anyone. It answers one question:
does this signature verify under an implementation the signer did not supply.
