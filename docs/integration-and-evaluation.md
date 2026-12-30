# Integrating NTI into an application

This page is for the engineer who has decided to try NTI against a real workflow and wants to know
what to write, what it returns, and what it will not do. It describes the implementation in this
repository. Where something is not implemented, the section says so.

Nothing here has been validated by an external integration. No organisation is recorded as having
integrated NTI. Treat this as the maintainer's account of the intended seam, written from the code.

If you only want to see it work, do the [first integration kit](first-integration-kit.md) first.

---

## 1. What an integrating application provides

Your application already has four things. NTI needs them; it does not invent them.

| You provide | Why NTI needs it | Typical source |
| :--- | :--- | :--- |
| **An action boundary** — one function, tool call, job or step that has a beginning and an end | the receipt is about one action with one effect | tool gateway, job runner, service handler |
| **An effect digest** — a canonical representation of what the action operated on or produced | `action.payload_hash` binds the receipt to the effect, and the receiver compares it with its own copy | the request/response your code already serialises |
| **A signer identity and key** | the receipt is signed by a key, and the receiver accepts issuers, not signatures in the abstract | your service identity, a new ML-DSA-87 key, or an HSM/KMS behind `nti_domain.keys_hsm` |
| **A decision** — allow/deny, plus what your policy engine concluded | `decision` records the enforcement outcome, not the quality of the evidence | your existing policy engine |

Two more, if your receiver needs them:

| Optional input | When |
| :--- | :--- |
| **Authority evidence** — a signed record naming principal, contract, exact arguments, window and single-use | the receiver must answer "was this permitted", not just "was this intact". See §6. |
| **Independent observation** — a signed record from a party other than the producer | the receiver must distinguish "the producer says so" from "somebody else saw it". See §8. |

## 2. What NTI returns

Three objects and one verdict.

**A receipt** — `nti.receipt.pq/4`:

```json
{
  "schema": "nti.receipt.pq/4",
  "receipt_id": "5f2c1a10-…",
  "issued_at": "2026-12-26T12:00:00Z",
  "action": {"actor": "…", "capability_id": "…", "capability_token_ref": "…",
             "payload_hash": "<sha256 of the effect>", "signer_id": "org:alpha"},
  "decision": "Allow",
  "observed_status": {"reported_mode": "policy_constant", "reason_code": "executed",
                      "source_id": "…", "response_digest": "<sha256>",
                      "revoked_at": null, "recorded_at": "…"},
  "merkle_root": "<sha256 over the four leaves>",
  "signing_key_id": "sha256:<sha256 of the public key bytes>",
  "signature": {"alg": "ML-DSA-87", "value": "<hex>"}
}
```

**A bundle** — `nti.evidence.bundle/1`: the receipt, named attachments (`observation`,
`contract`, …), provenance, and a `bundle_id` that is `sha256` over the canonical receipt and
attachments. Editing the envelope breaks the id.

**A report** — `nti.three-domain.verdict/1`: `final_verdict`, `exit_code`, one entry per layer with
`verdict`, `reasons` and `detail`, plus an `evidence` block that says what the effect is and whether
it is `provider_claim_only` or `confirmed_by_observation`.

**A verdict** — `PASS` / `FAIL` / `INCONCLUSIVE`, exit `0` / `1` / `2`. Usage errors exit `64`,
malformed documents exit `65`. A malformed document is not a verdict.

## 3. Where NTI fits in an existing agent architecture

```
 your application                    NTI                        your receiver (or a counterparty's)
 ------------------                  ---                        ----------------------------------
 tool call starts
   policy engine decides  ---------> decision string
   effect serialised      ---------> receipts.action(effect) -> payload_hash
   action executes
   response captured      ---------> receipts.observed_status(response) -> response_digest
   receipts.build(...)    <--------- signed nti.receipt.pq/4
   transport.Bundle(...)  <--------- bundle + bundle_id
   store / send           ---------> file, object store, HTTPS service
                                                               verify.verify_receipt(...)
                                                                 -> PASS / FAIL / INCONCLUSIVE
                                                               your policy for that verdict
```

Three places integration usually goes wrong, in order of frequency:

1. **The effect is hashed after the fact** from a database row that has already been normalised, so
   the receiver's own digest never matches. Hash the bytes you actually sent or received.
2. **The receipt is built inside the verifier's process**, which makes "independent verification" a
   statement about file layout. Run the verifier as a separate process — `nti_domain` already does.
3. **The receiver adopts the producer's expected effect**, because it is in the bundle. Then the
   comparison checks nothing. The receiver's expectation must be its own record.

## 4. How a receiver verifies evidence

Two APIs, both in this repository:

**Process boundary, recommended.** `nti_domain.verify.verify_receipt(...)` runs `nti-conformance`
as a separate process and adds the receiver-side layers:

```python
from nti_domain import receipts, replay, transport, verify

bundle = transport.read("inbox/DEL-77.bundle.json")          # envelope, content-id checked
receipt_path = write_receipt(bundle.receipt)                 # what the verifier will read

result = verify.verify_receipt(
    receipt_path=receipt_path,
    trust_store=my_trust_store,                              # mine, pinned out of band
    domain="org-to-org",
    expected_effect=receipts.digest_of_effect(my_own_record), # hashed by me
    replay_store=replay.ReplayStore("state/replay.json", policy="reject"),
    effect_description="the delivery I ordered",
)
print(result.final, result.exit_code)          # PASS 0 / FAIL 1 / INCONCLUSIVE 2
print([(layer.name, layer.verdict) for layer in result.layers])
```

**Verifier only.** `nti-conformance` on its own, for a receipt you already trust the transport of:

```bash
nti-conformance --receipt receipt.json --public-key org-alpha.pub --json
nti-conformance --receipt receipt.json --public-key org-alpha.pub \
                --expected-payload-hash "$(sha256sum effect.json | cut -d' ' -f1)"
```

The verifier answers integrity, authority and — only in `--mode high-assurance` with
`--trust-store`/`--anchor-state` — anchor and clearing. It cannot judge whether *you* accept the
issuer; that is the receiver's layer.

Two report fields decide how far you may read a `PASS`:

- `authority_evidence` — `issuer_account` means the authority answer rests on the receipt's own
  root-bound status fields, which are the issuer's account of what a status source said;
  `status_source` means a supplied `nti.status-response/1` verified and bound to this receipt.
  Supply one with `--status-evidence`/`--status-evidence-key`/`--status-source`, or require it with
  `--require-status-evidence`.
- `layers[*].verdict: NOT APPLICABLE` — the receipt asks that layer nothing. Nothing was skipped, and
  `PASS` there would claim an answer nobody asked for.

If your receiver cannot treat the producer as a reliable narrator of its own authority state, set
`status_evidence.require_source_signature: true` in the policy you pass to
`nti_conformance.reliance.decide`. An acceptance that would rest on `issuer_account` becomes a
bounded `HOLD` with `reliance.reason: status_source_signature_required`; a `FAIL` is still refused.
[`docs/verification-patterns.md`](verification-patterns.md) puts the four arrangements side by side.

## 5. Required trust configuration

The receiver writes one document. It is the entire security posture of the verification, so it
should be reviewed like code.

```json
{
  "schema": "nti.trust.issuers/1",
  "policy_id": "org:beta:accepted-issuers:2026-12",
  "issuers": [
    {
      "issuer_id": "org:alpha",
      "keys": [
        {"key_id": "sha256:…", "public_key": "<hex>", "status": "active",
         "not_before": null, "not_after": null, "revoked_at": null},
        {"key_id": "sha256:…", "public_key": "<hex>", "status": "retired",
         "revoked_at": "2026-12-01T00:00:00Z", "superseded_by": "sha256:…"}
      ]
    }
  ]
}
```

- **`key_id` is `sha256` of the public key bytes**, with a `sha256:` prefix. The receiver computes
  it from the key it pinned. Copying the receipt's `signing_key_id` into the trust store defeats the
  check: the receipt would be naming its own key.
- **A retired key still validates receipts dated before `revoked_at`.** Retiring a key must not
  invalidate history, so the trust store must keep retired keys for as long as the evidence matters.
- **A key presented for an issuer it is not registered under fails `issuer_trust`**, even with a
  perfectly valid signature. This is the `untrusted` case in the organisation demo.
- **Revocation is honoured, not distributed.** Nothing pushes an update. A stale store accepts what
  a current one would refuse.
- **Keys arrive out of band.** In the demonstrations this is a directory. In a deployment it is a
  procurement and key-management process, and it is the assumption the rest of the design rests on.

The verifier's own inputs are different documents and are deliberately separate kinds: `--trust-store`
is policy (`nti.trust.accepted-logs/1`, which logs the deployment accepts), `--anchor-state` is an
observation (`nti.anchor.state/1`). A receiver that needs anchored evidence supplies both.

## 6. Key and signer identity handling

- The receipt carries `signing_key_id` and, inside `action`, `signer_id` — the operator that ran the
  signer. The verifier prints whether the signer and the actor are the same operator, because
  "signer = actor" means you have the operator's record, not an independent observation.
- In the `nti.wimse.interop/2` and `/3` profiles, `signing_key_id` is committed by a Merkle slot, so
  a key name cannot be re-pointed after signing. In the base `/4` shape it is inside the signature
  but outside the root.
- Rotation is two steps, and both must be done: publish the new key to the receiver, and mark the old
  one retired with a `revoked_at`. The `rotation-before` / `rotation-after` / `rotation-new-key`
  cases show all three outcomes.
- There is no key-to-organisation binding inside a `/4` receipt. Nothing in the bytes says whose key
  signed it; the trust store says that, and it is the receiver's assertion, not the producer's.
- Private key storage in this repository: files, mode `0600`, refused if wider
  (`nti_domain.keys.FileKeyProvider`). A PKCS#11 path exists and is tested against SoftHSM 2.6.1
  (`keys_hsm.py`); it has not been run against a hardware module and there is no ML-DSA-87 token.

**Silence is the default, so the receiver has to speak.** Unless you pin the key, the verifier
reports `claims.dimensions.signer_identity.state` as `not_established` even for a receipt whose
bytes are perfectly intact. That is not the verifier being unhelpful: the bytes carry a key id and a
`signer_id` string, and neither of them is a statement about who that is. Pinning is one argument:

```bash
# the id is sha256 over the public key bytes, printed in hex in the .pub file
KEY_ID="sha256:$(python3 -c "import hashlib;print(hashlib.sha256(bytes.fromhex(open('k.pub').read().strip())).hexdigest())")"
.venv/bin/python -m nti_conformance.cli --receipt r.json --public-key k.pub \
    --signer-key-id "$KEY_ID" --json
```

Against the same receipt, that turns `not_established` into `established` or `contradicted`. The
eight combinations — pinned and unpinned, intact and edited, attacker-signed, unsigned, self-declared
— are pinned as signed artifacts in `interop/uibc-eight/`, and `receiver.py` there converts the
reports into gate dispositions. Read those before writing your own policy, because the interesting
cases are the two where `final_verdict` is `PASS` and your gate should still not admit.

## 7. Authorization and delegation checks

A valid signature is not permission. Two mechanisms, neither of which changes the receipt format:

**An authority document beside the receipt** (`agentic_datacenter.action_authorization/1`, ported
from ADR 0049). It is signed by a person with Ed25519, names the principal, the contract, the exact
arguments, a validity window, and it is single-use. The receiver requires the receipt's
`action.payload_hash` to equal the digest of the authorised arguments.

**A receipt profile that roots the authority** — `/5` adds one leaf, `/7` adds a policy leaf and a
delegation chain. A `/5` or `/7` verifier can answer "was this permitted" from the receipt alone;
a `/4` verifier cannot, and says so.

In the receiver-side API, the authorization layer is `INCONCLUSIVE` when no authority is presented.
That is deliberate: absent authority is an unknown, not a pass. Run the agent domain and look at the
`without-authorization` case:

```
  without-authorization              INCONCLUSIVE  expected INCONCLUSIVE  ok
```

Delegation checks are separate again (`nti.delegation/2`, ML-DSA-87-signed by the delegator):
scope (operation, unit ceiling, expiry, delegate identity), chain narrowing (a child may not widen
its parent), and binding (three identifiers tie the receipt to the delegation). The verifier derives
the expected effect **from the delegation**, never from the receipt, so a receipt cannot grade its
own work. What a signed delegation does not prove is that the delegator was entitled to delegate —
that is the authorization layer's question, and it is Ed25519.

## 8. Invalid and incomplete evidence

| Situation | Verdict | What your application should do |
| :--- | :--- | :--- |
| bytes changed after signing | `FAIL` (`integrity`) | refuse and raise an incident: the document is contradicted |
| signature valid, issuer not accepted | `FAIL` (`issuer_trust`) | refuse, and treat it as an onboarding or trust-store problem, not fraud |
| receipt commits to a different effect than yours | `FAIL` (`integrity`, `effect_binding`) | refuse: this is the substitution case |
| required attachment absent | `INCONCLUSIVE` (`required_evidence`) with `reasons: ["NOT_EVALUABLE"]` | hold and request it; nothing was contradicted, something is missing |
| no authority presented | `INCONCLUSIVE` (`authorization`) with `reasons: ["NOT_EVALUABLE"]` | hold or refuse by policy; do not treat as pass |
| status claim stale | `INCONCLUSIVE` (`authority`) with `reasons: ["STALE"]` | hold and re-read the status; check clocks and `--max-status-age` |
| status claim has no provenance | `INCONCLUSIVE` (`authority`) with `reasons: ["NOT_EVALUABLE"]` | hold; the receipt does not name where the status came from |
| a withdrawal is recorded and nothing orders it against your own state | `INCONCLUSIVE` (`revocation_status`) with reason `revocation_application_missing` | hold, or record your own application (see §9); the authority's `revoked_at` does not say what you had applied |
| already acted on | `FAIL` (`replay`) | refuse; this is a duplicate, and possibly an attack |
| unparsable bundle or receipt | exit `64`/`65`, no verdict | refuse to adjudicate: fix the pipeline, do not record a finding |

The last row is the one teams get wrong. A CI gate that maps "I could not parse this" to "the
evidence is bad" will eventually turn a typo into a fabricated finding.

Independent observation, when your policy requires it: pass `observer=` and
`observed_effect_digest=` to `verify_receipt`. The report then distinguishes
`provider_claim_only` from `confirmed_by_observation`. In the machine-to-machine domain the consumer
recomputes the whole effect record from what it received; a substituted artifact fails that
comparison even though the receipt is genuine.

An `nti.meter-observation/1` record is a third party's claim about what it measured, with its own
signature and key, which the receiver verifies. It is not proof that the measurement was right; it
is proof of who said it.

## 9. Revocation ordering: the receiver's own record

A withdrawal is a claim about the grant. It is not a statement about what *you* had done when you
answered. Two different comparisons are easy to confuse here:

- **Inside one signed document** the comparison is sound and still returns `FAIL`. A receipt whose own
  status block records a revocation at or before the receipt's `issued_at` contradicts itself, and
  `authorization_decision` refuses it.
- **Across documents** the comparison is not sound. Ordering an authority's `revoked_at` against an
  instant the receiver chose (its acceptance time, or the execution time in someone else's status
  record) orders two other parties' clocks. A verifier that does it is guessing about your state from
  someone else's evidence.

So the ordering fact is yours to supply. An `nti.revocation.application/1` record, signed with the
receiver's own key, says when this verifier applied a given withdrawal:

```json
{
  "schema": "nti.revocation.application/1",
  "verifier": {"id": "org:example:receiver"},
  "applied_at": "2027-05-01T10:30:00Z",
  "revocation": {
    "status_source": "registry:example:authority",
    "status_record_digest": "sha256:…",
    "authorization_id": null,
    "revoked_at": "2027-05-01T09:30:00Z",
    "reason_code": "revoked"
  },
  "provenance": {"clock_source": "verifier-clock", "uncertainty_seconds": 0},
  "signature": {"alg": "ML-DSA-87", "key_id": "sha256:…", "value": "…"}
}
```

Three properties make it checkable rather than merely asserted: the record names the withdrawal it
applied (`status_record_digest`, computed over the statement in hand, so an edited statement breaks
the reference), it names the verifier that applied it, and it carries its own clock provenance
(`verifier-clock`, `hsm-counter`, or `timestamp-authority` with a `proof_digest`).

Feed it to the verifier beside the evidence it is about:

```bash
.venv/bin/python -m nti_conformance.cli \
  --receipt receipt.json --public-key issuer.pub \
  --authority-state authority-state.json \
  --revocation-application applied.json \
  --revocation-application-key receiver.pub \
  --revocation-verifier-id org:example:receiver
```

| What the record says | `revocation_status` | Verdict |
| :--- | :--- | :--- |
| applied at or before the instant | `contradicted` | `FAIL`: the decision was taken on a state you already knew was withdrawn |
| applied after the instant | `established` | the answer given for that instant stands |
| no record, unreadable record, another verifier's record, a record about a different withdrawal, two records that disagree, or an uncertainty window covering the instant | `not_established` | `INCONCLUSIVE`, with `revocation_application_missing`, `…_unreliable`, `…_conflicting` or `…_order_indeterminate` |

An unknown order is reported as unknown: it is never rounded up to a pass, and it is never turned
into a failure on someone else's clock. Keep the record next to the decision it explains — it is the
only artefact that says when you applied a withdrawal, and it is the receiver's own evidence, not the
authority's.

What it does not prove: that your clock was right (an `hsm-counter` or a `timestamp-authority`
source is a claim like any other), or that the authority's `revoked_at` is true. Nothing here pushes
revocations to you either; a stale trust store still accepts what a current one would refuse.

Eleven worked cases, run against both implementations:
[interop/revocation-application](../interop/revocation-application).

### 9.1 When your verifier answers from more than one machine

A single verifier can sign `applied_at` and stand behind it. A verifier that runs replicas, or that
answers from a service with a log, has a better fact available: the two events have positions in one
history, and the log — not a clock — says which came first. That changes the record you keep and the
evidence you hand a receiver.

The record is `nti.revocation.application/2`. It carries no authority timestamp at all — the record
says which authority statement it applied, by source and digest, not when the authority claims the
grant ended — and it adds the verifier's logical identity and the position the log gave the event:

```json
{
  "schema": "nti.revocation.application/2",
  "verifier": {"id": "org:example:receiver", "logical_id": "verifier:example:authz"},
  "applied_at": "2027-05-01T09:45:00Z",
  "revocation": {
    "status_source": "registry:example:authority",
    "status_record_digest": "sha256:…",
    "authorization_id": null,
    "reason_code": "revoked"
  },
  "event": {
    "id": "urn:nti:event:applied-before",
    "logical_id": "verifier:example:authz",
    "epoch": 1,
    "sequence": 1
  },
  "provenance": {"clock_source": "verifier-clock", "uncertainty_seconds": 0},
  "signature": {"alg": "ML-DSA-87", "key_id": "sha256:…", "value": "…"}
}
```

Three properties make it checkable rather than merely asserted: the record names the withdrawal it
applied (`status_record_digest`, computed over the statement in hand, so an edited statement breaks
the reference), it names the verifier that applied it, and it carries its own clock provenance
(`verifier-clock`, `hsm-counter`, or `timestamp-authority` with a `proof_digest`).

Feed it to the verifier beside the evidence it is about:

```bash
.venv/bin/python -m nti_conformance.cli \
  --receipt receipt.json --public-key issuer.pub \
  --authority-state authority-state.json \
  --revocation-application applied.json \
  --revocation-application-key receiver.pub \
  --revocation-verifier-id org:example:receiver
```

| What the record says | `revocation_status` | Verdict |
| :--- | :--- | :--- |
| applied at or before the instant | `contradicted` | `FAIL`: the decision was taken on a state you already knew was withdrawn |
| applied after the instant | `established` | the answer given for that instant stands |
| no record, unreadable record, another verifier's record, a record about a different withdrawal, two records that disagree, or an uncertainty window covering the instant | `not_established` | `INCONCLUSIVE`, with `revocation_application_missing`, `…_unreliable`, `…_conflicting` or `…_order_indeterminate` |

An unknown order is reported as unknown: it is never rounded up to a pass, and it is never turned
into a failure on someone else's clock. Keep the record next to the decision it explains — it is the
only artefact that says when you applied a withdrawal, and it is the receiver's own evidence, not the
authority's.

What it does not prove: that your clock was right (an `hsm-counter` or a `timestamp-authority`
source is a claim like any other), or that the authority's `revoked_at` is true. Nothing here pushes
revocations to you either; a stale trust store still accepts what a current one would refuse.

Eleven worked cases, run against both implementations:
[interop/revocation-application](../interop/revocation-application).

### 9.1 When your verifier answers from more than one machine

A single verifier can sign `applied_at` and stand behind it. A verifier that runs replicas, or that
answers from a service with a log, has a better fact available: the two events have positions in one
history, and the log — not a clock — says which came first. That changes the record you keep and the
evidence you hand a receiver.

The record is `nti.revocation.application/2`. It adds three fields to the `/1` shape:

```json
{
  "schema": "nti.revocation.application/2",
  "verifier": {"id": "org:example:receiver"},
  "logical_verifier_id": "verifier:example:authz",
  "event": {"id": "urn:nti:event:applied-before"},
  "position": {"epoch": 1, "sequence": 1},
  "applied_at": "2027-05-01T09:45:00Z",
  "revocation": {"…": "unchanged"},
  "provenance": {"clock_source": "verifier-clock", "uncertainty_seconds": 0},
  "signature": {"alg": "ML-DSA-87", "key_id": "sha256:…", "value": "…"}
}
```

`position` is a claim by the record. It becomes evidence when an `nti.verifier.commit/1` proves it:
the committed entry, the digest of the record it commits, and a quorum of replica signatures over
the entry digest, from the replica keys in an `nti.verifier.membership/1` document the *receiver*
supplies. A commit can also carry an `anchor` — an inclusion path whose root is a published
`nti.verifier.checkpoint/1` — so a position that has been rolled back is detectable by a receiver
that kept the checkpoint.

So ordering takes two commits: the withdrawal's and the decision's. The decision is the receipt's
own event, committed by the same logical verifier when it answered.

```bash
.venv/bin/python -m nti_conformance.cli \
  --receipt receipt.json --public-key issuer.pub \
  --authority-state authority-state.json \
  --revocation-application applied.json --revocation-application-key receiver.pub \
  --revocation-commit applied.commit.json \
  --decision-commit decision.commit.json \
  --verifier-membership membership.json \
  --verifier-checkpoint checkpoint.json \
  --require-verifier-ordering
```

| Flag | What it supplies |
| :--- | :--- |
| `--revocation-commit` | `nti.verifier.commit/1` for the application record's position |
| `--decision-commit` | `nti.verifier.commit/1` for this receipt's decision |
| `--verifier-membership` | the replica set and quorum you are willing to believe |
| `--verifier-checkpoint` | a checkpoint to anchor both commits against, so a rollback is visible |
| `--require-verifier-ordering` | refuse to fall back to a record's own clock |

Ordering by position answers like this, and only for positions this receiver can check:

| What the commits prove | `revocation_status` | Verdict |
| :--- | :--- | :--- |
| the withdrawal is at an earlier position than the decision | `contradicted` | `FAIL`: you answered for a grant you had already withdrawn |
| the withdrawal is at a later position, including the same wall-clock instant | `established` | the answer stands; a clock tie is not a contradiction |
| either record carries a position and no commit proves it | `not_established` | `INCONCLUSIVE`: a claimed position is not a committed one |
| the commit is for another record, another verifier, another position, or a history the other commit does not chain from | `not_established` | `INCONCLUSIVE` |
| the commits are in different epochs | `not_established` | `INCONCLUSIVE`: positions across an epoch boundary are not comparable |
| quorum is short, a replica is unknown, or a signature does not verify | `not_established` | `INCONCLUSIVE` |
| an anchor was supplied and the inclusion path does not reach the checkpoint root | `not_established` | `INCONCLUSIVE` |
| the record carries no position and `--require-verifier-ordering` was passed | `not_established` | `INCONCLUSIVE`: a deployment with replicas does not fall back to its own clock |

A `/1` record with no position and no `--require-verifier-ordering` still answers from its signed
`applied_at`. That is deliberate: evidence that predates positions has no position to offer, and the
`/1` model is what the published vectors pin.

The reference log ships as `nti-verifier-log` (installed with the package):

```bash
.venv/bin/nti-verifier-log init --dir state/log --id verifier:example:authz --replicas 3 --quorum 2
.venv/bin/nti-verifier-log submit --dir state/log --kind revocation.applied \
  --event-id urn:nti:event:applied-before --record applied.json --out applied.commit.json
.venv/bin/nti-verifier-log checkpoint --dir state/log --out checkpoint.json
.venv/bin/nti-verifier-log status --dir state/log
```

`status` exits `0` when the log can order events and `2` when it cannot, so a readiness probe has one
number to read.

What this does not prove: that the replica set is honest (a quorum can commit a lie), that the
logical verifier is the one you think it is (`--verifier-membership` is your statement of that, and
it is a claim like any other), or anything about events outside that verifier's history. It also does
not turn an unknown into a pass — every failure above lands on `INCONCLUSIVE`, never on `established`.

Seventeen worked cases, run against both implementations:
[interop/verifier-ordering](../interop/verifier-ordering).

### 9a. How long it was held, which is not the same question

Position answers *which event came first*. It says nothing about seconds. If your question is how
long a withdrawal sat accepted-but-not-applied, the evidence is two of your own readings from one
named clock domain, and the bound is yours:

```bash
.venv/bin/python -m nti_conformance.promptness_cli \
  --receipt received.json --application applied.json \
  --received-commit commit-received.json --applied-commit commit-applied.json \
  --profile profile-30s.json --authority-state state.json \
  --verifier-key VERIFIER.pub --keyring keyring.json --membership membership.json
```

| What the records show | `promptness` | Exit |
| :--- | :--- | :--- |
| both authentic, bound by digest, ordered by the log, one clock, whole interval inside the bound | `within` | 0 |
| the same, and the whole interval outside the bound | `exceeded` | 1 |
| the bound falls inside the interval, or any dimension is not established | `not_evaluable` | 2 |
| the profile sets no maximum | `bound_unset` | 3 |

Two things this deliberately does not do. It does not subtract across two clock domains, even when a
deployment believes they are synchronised; a replica failover or a reboot ends the domain, and the
answer is `not_evaluable` with both domain ids in the evidence. And it does not fold a missed bound
into the authorization verdict: if you want a missed bound to hold a decision, write a
`promptness-dimension` condition into your own `nti.receiver.policy/1` hold, and your policy decides.

Twenty-five worked cases, run against both implementations:
[interop/promptness](../interop/promptness). Full description:
[revocation promptness](revocation-promptness.md).

## 10. Replay protection

Replay protection is the receiver's memory, keyed by `receipt_id` and compared against the receipt
digest:

- `ReplayStore` (JSON file) or `nti_domain.state` (SQLite, with `seen_receipts`,
  `used_authorizations`, `served_requests`, `reports` tables) — both are receiver-owned.
- Policies: `reject` (default), `warn`, `allow`. Say which one you mean in writing.
- **The insert is the check.** `state.py` uses `INSERT … ON CONFLICT DO NOTHING` and treats
  `rowcount == 1` as "this caller consumed it", so two threads racing for one authorisation produce
  exactly one winner. A check-then-insert would have a window.
- **Two kinds of repetition, kept apart:** the same *bundle* again is idempotent (the stored report
  comes back with `"duplicate": true`); the same *receipt* in a different bundle is a replay and is
  adjudicated and failed.
- **Single-node by default.** `state_postgres.py` lets two receivers on one database accept a
  receipt exactly once, proven from two processes. Two databases with no shared log each accept it
  once. That is a real limit, not a configuration detail.

## 11. Application storage requirements

The producer must keep: its private key (HSM/KMS in a deployment), and the bundles or receipts it
issued for as long as a counterparty may ask.

The receiver must keep, for as long as the evidence matters:

| Kept | Why | Example |
| :--- | :--- | :--- |
| the receipt or bundle | the evidence itself; copies are identical and verifiable anywhere | object store, one file per `bundle_id` |
| the trust store, versioned | to reproduce a past verdict you need the keys that were accepted then | git, or a policy table with effective dates |
| retired public keys | a receipt dated before retirement must still verify | same trust store, `status: retired` |
| replay memory | to refuse a second delivery | SQLite or PostgreSQL |
| the verdict report | an auditor asks later what you decided and why | `reports` table, or a JSON file per bundle |
| the authority documents consumed | single-use authorisations must be recorded as used | `used_authorizations` table |
| your own revocation-application records | to answer later when you applied a withdrawal, and to re-run a past verdict | one signed record per decision, beside the report |

Nothing in NTI expires the evidence itself. What goes stale is your ability to verify it: lose the
historical public key and the receipt can no longer be checked. Retain keys at least as long as the
evidence.

## 12. Operational limitations

Reproduced from the implementation documents, without softening:

1. **Not production-ready.** Single-node reference implementations, one author, no external
   integration has been completed.
2. **Independent verification means a separate implementation and a separate process.** Both exist
   here and both share an author. A genuinely independent implementation is the missing piece.
3. **`/4` cannot carry its authority.** `/5` and `/7` can; the TypeScript verifier does not handle
   them yet, so a TypeScript receiver cannot check an authority object.
4. **Authorisations are Ed25519, not post-quantum.**
5. **Replay memory is local.** The service is single-node; there is no distributed log.
6. **Revocation is not distributed.**
7. **No HSM in the default path**, and no ML-DSA-87 in a hardware token.
8. **TLS is a pinned self-signed certificate**, not a PKI. The exchange service does not authenticate
   the producer; the evidence does, which is a different and stronger claim.
9. **The published wheel is `0.6.1`, not the commit you are reading.** Install from the repository
   when you need the exact tree the expectations were measured on; `--expected-payload-hash` and the
   `/5`–`/7` profiles are in both.
10. **A receipt proves neither truth nor legality.** See
    [what a receipt does not prove](blog/what-an-agent-receipt-does-not-prove.md).

## 13. How to reproduce the demonstration

Every claim above is exercised by a command in this repository. The short list:

```bash
# once
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/receipt-conformance.txt
.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain

# all three domains, with expected verdicts asserted per case
cd examples/organization-evidence-exchange   && ../../.venv/bin/python demo.py && cd ../..
cd examples/agent-to-agent-delegation        && ../../.venv/bin/python demo.py && cd ../..
cd examples/machine-to-machine-reconciliation && ../../.venv/bin/python demo.py && cd ../..

# the layers, the replay store and the trust logic
.venv/bin/python -m pytest packages/nti-three-domain/tests -q      # 119 passed, 7 skipped
.venv/bin/python -m pytest tests/three-domain-interop -q            # 52 passed

# the independent verifier on its own
.venv/bin/python -m pytest packages/nti-conformance/tests -q        # 610 passed, 13 skipped

# revocation ordering, in both implementations
.venv/bin/python interop/revocation-application/verify_cases.py --verifier both   # 11/11
.venv/bin/python interop/verifier-ordering/verify_cases.py --verifier both         # 17/17
```

A skip means the environment lacked something (SoftHSM, a PostgreSQL DSN, a Python verifier on
`PATH`) and the reason is in the skip message. A skip is not a satisfied requirement.

To map this page onto your own application, work through the checklist in the
[first integration kit §C](first-integration-kit.md#c-integration-checklist) and then send the
[integration proposal](technical-evaluation-guide.md#integration-proposal-template) — it asks the
questions that decide whether NTI helps, before any code is written.
