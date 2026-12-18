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

## Two layers, three verdicts

Every receipt is checked twice, and the two answers are reported apart:

| Layer | Question | Answers |
| --- | --- | --- |
| `integrity_verdict` | Are the bytes intact? | structure, canonicalisation, Merkle root, signature, key identifier |
| `authority_verdict` | Does the claim stand? | status provenance, freshness, the grant that authorised it, the arrival conclusion |
| `final_verdict` | What should a gate do? | the more severe of the two, with exit code 0, 1 or 2 |

The point is that a reader can see which layer refused. A receipt whose status
read does not name its source is intact and unadjudicable; a receipt whose
observation was edited after signing is false. Both used to be one word.

```console
$ nti-conformance --receipt receipt-v2-no-source-version.json --public-key pub.bin
INCONCLUSIVE: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: INCONCLUSIVE
    ?    receiver_observation is missing source_version: status cannot be adjudicated
  signer org:example-lab (same operator as actor)
```

`--json` carries the same split: `integrity_verdict`, `authority_verdict`,
`final_verdict`, `exit_code`, and a `{failures, undecidable}` object per layer.
`evidence_verdict` is kept as an alias for `final_verdict`.

A definite failure outranks an unknown inside a layer, so a receipt that is both
edited and missing a field is reported FAIL with the missing field still listed.

## Profiles

A receipt says which rule set applies, and the tool reads it rather than guessing
from field names.

| Receipt | Rule set |
| --- | --- |
| `profile: "nti.wimse.interop/2"` | current WIMSE projection: five Merkle slots, `signing_key_id` root-bound, `source_version` required |
| `profile: "nti.wimse.interop/1"` | frozen WIMSE projection: four slots, no key identifier, no `source_version`. Verified as published and flagged as predating the provenance requirement |
| no `profile`, `observed_status` present | base `nti.receipt.pq/4` |
| no `profile`, no `observed_status` | refused as unreadable |
| any other `profile` | refused; it does not fall back to base rules |

Revision 1 and revision 2 use different Merkle recipes, so a receipt is only ever
checked under the revision it names. Asking for the other one is out of scope,
which is INCONCLUSIVE and not an error.

A base `/4` receipt is in scope for this tool, just not for the WIMSE profile. Ask
for the profile and it says so instead of answering a question you did not ask:

```bash
nti-conformance --receipt base.json --public-key pub.bin \
  --profile nti.wimse.interop/2        # INCONCLUSIVE, exit 2, out of scope
```

### Revision 2 slot 5

```text
1  action                       (carries capability_id and capability_token_ref)
2  {"decision": ...}
3  receiver_observation         (carries source_id, source_version, response_digest,
                                 recorded_at, revoked_at, arrivals, submission_sealed)
4  {"receipt_id": ..., "issued_at": ...}
5  {"signing_key_id": ...}
```

Slot 5 exists because a verifier that selects a key by name is only safe if the
name is inside the root. Otherwise the name can be re-pointed at another key
after signing and every other check still passes.

## Freshness

`--max-status-age SECONDS` (default 300, `0` disables) bounds how long before
`issued_at` a status read may have been recorded. A read outside the window is
INCONCLUSIVE, not FAIL: the answer may have changed, which is different from
knowing it was wrong.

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
