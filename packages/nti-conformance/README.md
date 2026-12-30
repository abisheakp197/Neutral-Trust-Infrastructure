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

## Layers, and one verdict per layer

Every receipt is checked in layers, and the answers are reported apart:

| Layer | Question | Answers | Present in |
| --- | --- | --- | --- |
| `integrity_verdict` | Are the bytes intact? | structure, canonicalisation, Merkle root, signature, key identifier | every profile |
| `authority_verdict` | Does the claim stand? | status provenance, freshness, the grant that authorised it, the arrival conclusion (and, with a signed status response, the source's own answer) | every profile |
| `anchor_verdict` | Is the redemption in a log this deployment accepts, and did that log give one answer? | inclusion proof, checkpoint signature, pinned checkpoint key, equivocation | revision 3 |
| `clearing_verdict` | Is this the only redemption of the token? | the leaf's jti, attempt and receipt, and the observed clearing view | revision 3 |
| `final_verdict` | What should a gate do? | `PASS`, `FAIL` or `INCONCLUSIVE`, with exit code 0, 1 or 2 | every profile |

The point is that a reader can see which layer refused. A receipt whose status
read does not name its source is intact and unadjudicable; a receipt whose
observation was edited after signing is false. Both used to be one word.

A layer that was never put to its question reports `NOT EVALUATED`, not `PASS`.
An integrity failure means the bytes are not the receipt they claim to be, so the
authority questions -- fresh status? named source? was the grant live? -- were
never asked of this document, and answering "passed" would claim they were. A
definite contradiction found in the authority material outranks that: a receipt
that says two incompatible things fails even when the bytes also fail.

`NOT EVALUATED` is a **layer state**, never an overall verdict. The overall
answer is three-valued, so a caller that compares `final_verdict` against
`PASS`/`FAIL`/`INCONCLUSIVE` keeps working:

| `final_verdict` | When | Exit |
| --- | --- | --- |
| `PASS` | every layer that applies answered, and none found a contradiction | 0 |
| `FAIL` | some layer established that the condition is absent: a finding | 1 |
| `INCONCLUSIVE` | a layer could not answer, including one that was never reached | 2 |

`reasons` says why the answer is not a clean `PASS`, as codes rather than prose:

| Code | Meaning |
| --- | --- |
| `NOT_EVALUABLE` | the evidence needed to ask the question is absent or could not be bound to this receipt: no signature to check, no signed status response where the policy requires one, an integrity failure that stopped the run |
| `STALE` | the evidence was read and does not describe the instant asked about: a status read outside the freshness window, or one recorded after the receipt was issued |

`reasons` is `[]` for `PASS`. A `FAIL` normally carries `[]` too, because a
contradiction is a finding and the finding is in `failures`; it carries
`NOT_EVALUABLE` when a layer above the refusing one never ran, as with a receipt
signed by a key its own root does not name -- there the bytes fail and the status
questions were never put. The anchor and clearing layers have their own
documented vocabularies and do not contribute codes.

Ask the other question and the answer is `NOT APPLICABLE`: a receipt that carries
no status block at all asks this layer nothing. That is `authority_applicable:
false` with `authority_evaluated: false` — nothing was skipped, so nothing is
missing, and `PASS` would have claimed an answer to a question nobody put. It
ranks with `PASS` in the overall verdict, so the receipt's own answer does not
change. The JSON report carries both flags, and the profile decides which applies.

`authority_evidence` says what the authority answer rests on: `issuer_account`
(the receipt's own root-bound status fields), `status_source` (a supplied status
response that verified and bound to this receipt), `unverified_status_source`, or
`absent`. It is `null` when the layer was not applicable or never reached. The
verdict says whether the answer held; this says who gave it.

A layer field (`integrity_verdict`, `authority_verdict`, `anchor_verdict`,
`clearing_verdict`) can carry that fourth value, so a report written against the
published interop note -- which describes the *verdict* as three-valued, see
`docs/interop/amep-mapping.md` in the specification repository -- can still see a
layer it must not read as an answer. The raw exit codes are unchanged (0
verified, 1 rejected, 2 undecidable). Reading a report that predates Mission 2,
treat the absence of `reasons`, `authority_applicable` and `authority_evaluated`
as unknown rather than as `true`, `[]` and `false`.

```console
$ nti-conformance --receipt receipt-v2-no-source-version.json --public-key pub.bin
INCONCLUSIVE: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: INCONCLUSIVE
    ?    receiver_observation is missing source_version: status cannot be adjudicated
  signer org:example-lab (same operator as actor)
```

`--json` carries the same split: `integrity_verdict`, `authority_verdict`,
`final_verdict`, `reasons`, `exit_code`, and a `{failures, undecidable}` object
per layer. `anchor_verdict` and `clearing_verdict` appear only for revision 3
receipts, so a consumer written against 0.4.0 reads the same fields it did
before. `evidence_verdict` is kept as an alias for `final_verdict`.

When the claims block is present, the JSON also carries `authorization_status`
(`established`, `contradicted` or `not_established`) and `authorization_comparison`
(`matched`, `failed` or `skipped`). `skipped` means no authoriser-bound effect
reference was available, so a top-level `PASS` must not be read as proof that the
effect was authorised. `authorization_comparison_basis` says why, and
`requires_authorized_execution` records whether the caller asked for the stricter
question.

A definite failure outranks an unknown inside a layer, so a receipt that is both
edited and missing a field is reported FAIL with the missing field still listed.

## Authorization `/7` evidence

A `/7` receipt asks whether the effect was authorised, not only whether the
bytes are intact. The receiver supplies the rule and the evidence:

```bash
nti-conformance --receipt receipt.json --public-key pub.bin \
  --keyring keyring.json --policy-file policy.json --admission admission.json \
  --authority-state authority-state.json \
  --signer-key-id sha256:... --require-authorized-execution --json
```

`--authority-state` may be repeated; `--authority-state-url URL` fetches a
statement at verification time, and a failed fetch is INCONCLUSIVE rather than a
usage error. `--require-authorized-execution` makes an unresolved dimension
INCONCLUSIVE. Without it, the dimensions are still reported under `claims`, and a
top-level PASS is not an authorization claim.

`--require-append-only-revocation` requires a pinned publication record instead of
a current endpoint statement:

```bash
nti-conformance --receipt receipt.json --public-key pub.bin \
  --keyring keyring.json --policy-file policy.json --admission admission.json \
  --authority-state authority-state-0.json --authority-state authority-state-1.json \
  --signer-key-id sha256:... --require-authorized-execution \
  --require-append-only-revocation \
  --authority-publication publication.json \
  --authority-publication-key publication.pub \
  --authority-publication-log-id log:authority:example --json
```

A verified record that contains a bound later revocation is INCONCLUSIVE, like one
that does not: the record orders the withdrawal against the checkpoint, not
against this receiver, and only the receiver's own signed
`nti.revocation.application/1` record (`--revocation-application`,
`--revocation-application-key`) can say when it applied the withdrawal. A record
with no bound later revocation is INCONCLUSIVE too: one snapshot does not prove
absence.
The `nti.authority-publication/1` shape and vectors are in
`interop/authority-publication-vectors/`.

## Profiles

A receipt says which rule set applies, and the tool reads it rather than guessing
from field names.

| Receipt | Rule set |
| --- | --- |
| `profile: "nti.wimse.interop/3"` | current WIMSE projection: six Merkle slots, `signing_key_id` and the neutral anchor root-bound, `source_version` required, anchor and clearing layers |
| `profile: "nti.wimse.interop/2"` | frozen: five slots, `signing_key_id` root-bound, `source_version` required |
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

### Revision 3 slot 6

```text
6  {"anchor": ...}   the neutral anchor, or null when the receipt makes no anchor claim
```

The slot is always present, even when the anchor is `null`. Removing the key
changes the root, so an anchored receipt cannot be downgraded to an unanchored
one after signing, and a revision 2 receipt cannot be relabelled as revision 3.

## The neutral anchor

Revision 3 binds a redemption to a transparency log without naming any operator.
The receipt carries the log identifier, the signed checkpoint, the beacon round,
and an inclusion proof from its own leaf to the checkpoint head:

```json
"anchor": {
  "log_id": "log:transparency:example-a",
  "policy_id": "policy:accepted-logs:2026-12",
  "tree_size": 4,
  "tree_head": "193ca7f7...",
  "leaf": {"attempt_id": "attempt-0001", "jti": "del-7f3a91",
           "receipt_id": "5f2c1a10-...", "global_sequence": 88123},
  "leaf_index": 3,
  "inclusion_path": ["<sibling hex>", "<sibling hex>"],
  "beacon_round": 1234567,
  "checkpoint_signature": {"alg": "ML-DSA-87", "key_id": "sha256:...", "value": "<hex>"}
}
```

The leaf is inside slot 6, so the anchor is covered by the receipt signature. The
checkpoint is signed by the log's key, which is pinned by the accepted-log policy
rather than by the receipt. Two different keys, two different jobs.

### Two modes

| Mode | Anchor | Answer |
| --- | --- | --- |
| `--mode local` (default) | absent | PASS: an offline receipt is allowed to make no non-equivocation claim |
| `--mode local` | present, no policy supplied | PASS with a note: the checkpoint is self-asserted and not attributable |
| `--mode high-assurance` | absent, or from a log or key the policy does not accept | INCONCLUSIVE: the claim is not established |
| `--mode high-assurance` | present and accepted | PASS |

High-assurance refuses to run without a policy, because nothing can be accepted
without one.

### Policy and observation

```bash
nti-conformance --receipt r.json --public-key pub.bin \
  --mode high-assurance \
  --trust-store policy/trust-store.json \
  --anchor-state state/state-empty.json
```

`--trust-store` is policy: which logs, which checkpoint keys, which status
sources. `--anchor-state` is observation: checkpoints and redemptions seen
elsewhere. The state is what turns a single receipt into an equivocation check,
so without it the tool can only answer for the view it was given.

A trust store names roles, never operators:

```json
{
  "schema": "nti.trust.accepted-logs/1",
  "policy_id": "policy:accepted-logs:2026-12",
  "accepted": [
    {"log_id": "log:transparency:example-a",
     "roles": ["transparency-log", "clearing-registry"],
     "checkpoint_keys": [{"key_id": "sha256:...", "public_key": "<hex>"}],
     "status": "accepted", "valid_from": "2026-12-01T00:00:00Z", "valid_until": null}
  ],
  "status_anchors": [
    {"source_id": "receiver:tool-host:example-a",
     "source_versions": ["wimse-receiver/2.1.0"],
     "max_age_seconds": 300, "status": "accepted"}
  ]
}
```

Any number of qualified operators can fill those roles. The tool has no
preferred log, no default trust store, and no network access: a deployment
decides which logs it accepts, and the receipt says which policy it was anchored
against. When those two disagree, the anchor layer says so instead of picking one.

### What the anchor layer calls what

| Observation | Verdict | Why |
| --- | --- | --- |
| inclusion proof does not reach the head | FAIL | the leaf is not in the log the receipt names |
| checkpoint signature does not verify | FAIL | the head is not the log's |
| two different heads at one size | FAIL | append-only is violated; this is equivocation |
| log or checkpoint key not in the policy | INCONCLUSIVE | self-asserted, not disproved |
| no anchor, high-assurance | INCONCLUSIVE | the claim is not established |
| second redemption of one jti | FAIL (clearing) | a duplicate is proven, not suspected |
| same jti in two logs | FAIL (clearing) | cross-silo duplicate |
| same jti, same receipt, same sequence | PASS (clearing) | idempotent: the same redemption seen twice |

## Freshness

`--max-status-age SECONDS` (default 300, `0` disables) bounds how long before
`issued_at` a status read may have been recorded. A read outside the window is
INCONCLUSIVE, not FAIL: the answer may have changed, which is different from
knowing it was wrong.

## The status is the issuer's account until the source signs it

`receiver_observation` (or `observed_status`) sits inside the signed receipt, so
its fields cannot be edited after the fact. That makes them reliable about what
the issuer wrote and says nothing about whether the source said it. A verifier
that reads only those fields is checking that the issuer was self-consistent.

`--status-evidence FILE` supplies the status source's own signed answer
(`nti.status-response/1`), and the receipt is checked against it instead:

```bash
nti-conformance --receipt receipt.json --public-key issuer.pub \
  --status-evidence status-response.json \
  --status-evidence-key registry.pub \
  --status-source registry:example-lab:authority
```

| Question | How it is answered |
| --- | --- |
| Is the answer authentic? | its signature verifies under the key this receiver pinned, and `key_id` names that key |
| Is it about this action? | `subject.receipt_id`, `capability_id` and `capability_token_ref` match the receipt |
| Is it the same answer? | the receipt's `response_digest` equals sha256 of the canonical response body (minus the signature) |
| Same source and version? | `source_id` / `source_version` match; `--status-source` and the trust store's `source_versions` narrow what is accepted |
| Was it read recently enough? | `observed_at` against `issued_at` inside `--max-status-age` |
| Did the authority survive the decision? | the effective revocation time against `issued_at`, never the reason label |

Four timestamps are kept apart because they answer different questions:
`requested_at` (when the asker asked, never evidence of freshness), `observed_at`
(when the registry formed the answer, the freshness clock), `effective_at` (when
the reported status took effect, often earlier, and the one compared against a
decision) and `status.revoked_at` (the effective time of a withdrawal). A response
whose signature fails, whose digest differs, whose subject names another action,
or whose source this receiver does not accept is a FAIL. A response that cannot be
tied to the receipt -- no bound digest, an unreadable instant, an impossible
ordering, a missing key -- is INCONCLUSIVE.

`--require-status-evidence` refuses to answer the authority question from the
issuer's own fields: without a signed response the authority layer is
INCONCLUSIVE, so a gate that wants the source's word does not get a PASS from the
issuer's word. Without either flag, a PASS on this layer carries a note saying
which of the two questions was answered.

## Two receipts that share a receiver log

```bash
nti-conformance --pair open-window.json sealed.json --public-key pub.bin
```

Same receiver, same log, same attempt, both `decision: "Allow"`. One is
INCONCLUSIVE (zero arrivals, window still open) and the other FAIL (zero arrivals,
submission sealed). The pair is what shows the difference is in the observation and
not in the decision. The exit code follows the more severe verdict.

## Promptness: how long the withdrawal was held

Ordering answers *which event came first*. Promptness answers *how many seconds passed*, and it is a
separate tool because the two questions need different evidence: a position is a proof, a duration is
two readings from one clock.

```bash
nti-promptness --receipt received.json --application applied.json \
  --received-commit commit-received.json --applied-commit commit-applied.json \
  --profile profile-30s.json --authority-state state.json \
  --verifier-key VERIFIER.pub --keyring keyring.json --membership membership.json
```

Six dimensions, each `established`, `contradicted` or `not_established`:
`receipt_authenticity`, `application_authenticity`, `event_binding` (the application cites this
receipt by digest and event id), `event_order` (delegated to `ordering.order`, so a forked position,
a broken chain, two logs or two epochs are refused rather than subtracted), `clock_comparability`
(both readings name one clock domain with one source), and `application_delay` (the interval,
including its uncertainty, against the profile's bound).

The answer is `within`, `exceeded`, `not_evaluable` or `bound_unset`, and it is never folded into the
authorization verdict: a receiver that wants to act on a missed bound writes a `promptness-dimension`
condition into its own `nti.receiver.policy/1` hold. A missing promptness report is not a satisfied
condition.

Full description: [docs/revocation-promptness.md](../../docs/revocation-promptness.md). Vectors:
[interop/promptness](../../interop/promptness).

## What a failure means

If the key and signature are the correct lengths for the declared algorithm but
verification fails, one of two things happened: the message was altered, or the signer
used a different variant that produces the same sizes. The tool says so rather than
guessing.

## Scope

This tool verifies signatures and proofs. It does not establish that a decision
was correct, that an issuer was authorised, or that a key belongs to anyone. It
answers one question: does this signature verify under an implementation the
signer did not supply.

For revision 3 it also does not decide who should be trusted. It applies a trust
store that a deployment supplied and says which parts of the receipt that policy
accepts. An accepted log is accepted because someone chose it, not because this
tool prefers it; there is no default log, no default policy and no network
access.
