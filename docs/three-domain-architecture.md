# Three domains, one evidence architecture

Organization-to-organization exchange, agent-to-agent delegation and
machine-to-machine reconciliation are three demonstrations of a single evidence
protocol. This document describes the protocol as implemented, where each domain
boundary sits, what the trust assumptions are, and what is still missing.

It is written after the code, from the code. Where the implementation cannot do
something, this document says so rather than describing the intention.

## 1. What the protocol is

One object carries evidence: an `nti.receipt.pq/4` receipt, signed with ML-DSA-87,
whose Merkle root commits to four digests: the action, the decision, the observed
status, and the receipt's own identity.

```
                 producer captures what it did
                   action: actor, capability, token ref,
                           payload_hash, signer_id
                                    |
                                    v
                 receipt built (nti_receipt.build_v4)
                   merkle_root over 4 leaves
                   signed ML-DSA-87 by the producer
                                    |
                                    v
                 portable bundle (nti.evidence.bundle/1)
                   receipt + named attachments + content id
                                    |
                                    v
                 independent verifier (nti-conformance)
                   integrity . authority . anchor . clearing
                                    |
                                    v
                 receiver-side layers (nti-three-domain)
                   issuer_trust . effect_binding . authorization
                   delegation . delegation_scope . observation
                   required_evidence . replay
                                    |
                                    v
                 PASS / FAIL / INCONCLUSIVE  -->  receiver's own decision
```

Nothing in the lower half is domain specific. The domains differ in *which*
receiver-side layers they need and in what the authority document looks like.

### Components

| Component | Path | Role |
|---|---|---|
| Receipt schema, canonical JSON, Merkle | `integrations/agentic-datacenter/nti_receipt.py` | unchanged, reused by all three domains |
| Signing (ML-DSA-87) | `integrations/agentic-datacenter/nti_algorithms.py` + `ube-foundation` | unchanged |
| Verifier | `packages/nti-conformance` | extended with `--expected-payload-hash` (issue #161) |
| Shared domain layer | `packages/nti-three-domain` | trust store, replay, transport, delegation, authorisation binding, report |
| Domain 1 | `examples/organization-evidence-exchange` | A produces, B verifies |
| Domain 2 | `examples/agent-to-agent-delegation` | A delegates, a person authorises, B executes |
| Domain 3 | `examples/machine-to-machine-reconciliation` | provider claims, meter observes, consumer reconciles |
| Cross-domain tests | `tests/three-domain-interop` | one protocol, three domains |

`nti-three-domain` contains no second receipt format. It builds receipts with
`build_v4`, canonicalises with `nti_receipt.canonical_bytes`, and runs the
verifier as a **separate process**. Importing the verifier and calling it
in-process would make "independent verification" a claim about file layout rather
than about behaviour.

## 2. The layers, and why they are separate

A verdict is a list of layers, each with its own answer. The final verdict is one
of three words, and it is the most severe of the layers that answered:
`FAIL` beats `INCONCLUSIVE` beats `PASS`.

A layer whose questions were never put -- because a layer above it refused the
document -- reports `NOT EVALUATED` rather than `PASS`. That is a layer state, not
a fourth verdict: it makes the evidence `INCONCLUSIVE`, so a receipt never reads
`PASS` while one of its layers went unasked. The overall `reasons` array then
carries `NOT_EVALUABLE`, which distinguishes "nothing to read" from `STALE`,
"read, and not about the instant".

| Layer | Question | Owner | Failure means |
|---|---|---|---|
| `integrity` | are these the bytes that were signed, and does the effect match the one supplied? | verifier | the evidence is contradicted |
| `authority` | does the status claim stand, with provenance and freshness? | verifier | the claim does not stand |
| `anchor` | is this redemption in a log this deployment accepts? | verifier (high-assurance) | the claim is unadjudicable |
| `clearing` | is this the only redemption of this token? | verifier | a proven duplicate |
| `issuer_trust` | is this a party I accept, under a key valid at signing? | receiver | not evidence from a party I accept |
| `effect_binding` | does the receipt commit to the effect that was authorised? | receiver | the receipt contradicts the authority |
| `authorization` | did an authority that predates the run permit this step? | receiver | nobody permitted it, or it is for something else |
| `delegation` | does the receipt execute this delegation and nothing else? | receiver | the evidence is about a different delegation |
| `delegation_scope` | was the delegation valid, in scope and unexpired? | receiver | the delegation does not cover it now |
| `observation` | did anyone other than the producer see the effect? | receiver | no independent observation |
| `required_evidence` | is the evidence the receiver's policy requires present? | receiver | incomplete, not wrong |
| `replay` | have I already acted on this receipt? | receiver | a repeat |

Keeping them apart is not cosmetic. `integrity FAIL` and `issuer_trust FAIL`
provoke different responses: the first suggests tampering or a broken producer,
the second a trust-store or onboarding problem. Collapsing them into one word
loses the only information an operator needs.

### The four epistemic categories

Every report carries these and never promotes one to another:

```
provider_claim              the interested party says so
independent_observation     another party's record says so
cryptographic_verification  anyone with the bytes and a key can recompute it
policy                      this deployment decided to accept it
```

`nti_domain.epistemics` enforces the promotion rules in code: an observation from
the party that asserted the effect raises `PromotionError`. The machine domain's
report carries all four side by side, including `unverified_external_effect`,
which stays unverified.

## 3. Domain boundaries

### 3.1 Organization to organization

```
org:alpha                                    org:beta
  produce.py                                   consume.py
    - operation (simulated)                      - own trust store (out of band keys)
    - receipt signed ML-DSA-87                   - own record of the order placed
    - bundle -------- file transport ----------> - own replay memory
                                                 - verdict + report
```

A never learns B's policy. B never asks A a question. The only channel is the
bundle, whose `bundle_id` is a content address over the receipt and its
attachments, so an edited envelope is detected before verification starts.

Not established by a PASS: that delivery happened. The only account of it in the
bundle is A's own, labelled `provider_claim_only`. B can move it to
`confirmed_by_observation` only by supplying a record from someone else.

### 3.2 Agent to agent

```
agent:planner --delegation--> agent:executor --receipt--> verifier
      |                             |
      +-- org:alpha:ops-approver ---+-- authorisation (Ed25519, exact arguments, once)
```

Three identifiers tie the receipt to the delegation: `capability_token_ref` =
delegation id, `capability_id` = contract id, `action.payload_hash` = digest of
the delegated effect. The verifier derives the expected effect from the
delegation, never from the receipt, so a receipt cannot grade its own work.

Chains are supported: `parent_delegation_id` plus a check that the child is
narrower (expiry, unit ceiling) and issued by the parent's delegate. A child that
widens its parent is refused before anything executes.

Not established by a PASS: that the agent did what it says in the world. The
receipt is the executor's account; the delegation and authorisation prove it was
permitted, not that it happened as described.

### 3.3 Machine to machine

```
provider --receipt--> consumer
    |                    ^
    +--- job --> meter --+   (independent observation, signed by another operator)
```

The consumer's expectation is its own request, hashed by itself. It recomputes
the effect record (request id, request digest, output digest, units) from what it
received and requires the result to equal `action.payload_hash`. That single
comparison catches a substituted artifact and a receipt for a different job.

Reconciliation states: `MATCHED`, `MISMATCH`, `UNVERIFIED`, `DISPUTED`.

Not established by `MATCHED`: that the results were useful, and nothing about
payment. `settlement.performed` is `false` and no code in the directory can move
money.

## 4. Trust assumptions

1. **Keys arrive out of band.** Every trust store in the demonstrations is built
   from public keys in a directory. In a deployment this is a procurement and
   key-management problem, and it is the assumption everything else rests on.
2. **The receiver owns the policy.** Accepted issuers, required evidence, replay
   behaviour and the agreed effect are receiver inputs. A producer that shapes
   evidence to them is not producing evidence.
3. **Clocks are roughly right.** `issued_at`, `recorded_at` and the freshness
   window are compared. A wrong clock produces `INCONCLUSIVE`, not a pass.
4. **The verifier is not the producer's.** It is a separate process and a
   separate package (`nti-conformance`), and the cross-format harness in
   `packages/nti-neutral` holds it to other implementations' vectors.
5. **Authorisation keys are Ed25519.** The action-authorisation rule this
   repository ports (ADR 0049) signs with Ed25519. An ML-DSA authorisation would
   need its own profile; inventing one here would produce documents that verify
   nowhere.
6. **No third party is trusted to be honest, only to be identifiable.** The meter
   can lie. It is caught only by a second independent measurement, or by the
   consumer's own instrumentation.

## 5. Receipt lifecycle, concretely

```
producer                      transport                 receiver
--------                      ---------                 --------
build action
digest effect
build_v4  ---------------->  bundle {receipt,          strict JSON parse
  merkle root                     attachments,           duplicate key -> malformed
  ML-DSA-87 sign                  provenance}          resolve issuer + key
                               bundle_id = sha256(...)    unknown -> issuer_trust FAIL
                                                       run nti-conformance
                                                         integrity/authority/anchor/clearing
                                                       compare expected effect
                                                       check authorisation / delegation
                                                       check replay
                                                       compose verdict + report
                                                       save machine-readable report
```

Every step is fail-closed. A malformed input is not a verdict; it exits 64/65 and
says so, because a CI gate that treats "I could not read this" as "the evidence
is bad" will eventually treat a typo as a finding.

## 6. Protocol changes required, and made

Only one change touches the verifier, and it is opt-in.

### 6.1 `--expected-payload-hash` (implements issue #161)

Gap: `nti-conformance` could not compare the effect a receipt commits to against
the effect somebody authorised. A gate that signed a mutated effect produced a
receipt that passed every check, the `c'` case in `interop/external/njal-2026-12/`.

Change: an optional input. Absent: verdicts unchanged. Present and equal: no
effect on the verdict. Present and different: `FAIL` in the integrity layer,
naming both digests. The digest is 64 hex characters, with or without a
`sha256:` prefix; anything else is `INCONCLUSIVE` and says so, because a
malformed expectation is not evidence about the receipt. The comparison lives in the integrity layer because it
compares signed content against a supplied expectation, not against a new claim
about the world.

Compatibility: no schema, profile, slot or root change, because
`action.payload_hash` is already inside Merkle slot 1 of `nti.wimse.interop/2`
and `/3`. The published verdict table is asserted unchanged by
`packages/nti-conformance/tests/test_expected_payload_hash.py`.

Not changed, deliberately: whether the comparison should also accept a digest of
the whole request rather than only the effect. The machine domain needed both, and
it compares the full effect record itself (`reconcile.py`) rather than asking the
verifier to grow a second meaning.

### 6.2 Authorization binding (no format change)

The gap next to issue #161 is bigger than one flag: a valid signature was treated
as authority. Nothing in the receipt format records who permitted the action, and
adding a field would change every root.

Change: the authority travels beside the receipt, as an existing signed document
(`agentic_datacenter.action_authorization/1`), and the verifier binds it to
`action.payload_hash`. With no authority presented the layer is `INCONCLUSIVE`.
Backward compatible by construction: old receipts still verify, they simply
cannot reach an `authorization PASS`.

Missing capability, stated plainly: the receipt cannot carry the authority inside
its own signed body. A verifier that receives only a receipt, with no side channel
for the authority, can never answer "was this permitted", only "was this intact".
Closing that needs a new receipt profile with an authority-digest slot, which is a
breaking change for every published root. It is proposed in section 7, not
implemented.

## 7. Implemented since the first draft

1. **Delegation signatures.** `nti.delegation/2` carries an ML-DSA-87 signature
   over the canonical body, with the key id inside the document and the key itself
   resolved from the receiver's own list. `nti.delegation/1` still parses; a
   receiver that requires a signature refuses v1. Signing the body rather than the
   document is what makes the check possible: the signature cannot be inside the
   bytes it signs.
2. **An HTTPS exchange service** (`nti_domain.service` and `.client`). POST a
   bundle, receive the same report the command line produces. TLS with a
   self-signed certificate that the client pins; see `three-domain-service.md`.
3. **Persistent receiver state** (`nti_domain.state`, SQLite): replay memory,
   consumed authorisations, served requests, issued reports. Survives restarts,
   tolerates threads, and the insert is the check in each case.
4. **Neutral vectors** (`interop/three-domain/cases.json`): eight delegation cases,
   three replay cases, six reconciliation cases, with a committed test key so the
   signatures are checkable without this repository's code.
5. **A key provider seam** (`nti_domain.keys`): `FileKeyProvider` refuses a private
   key readable beyond its owner; `MemoryKeyProvider` exists for tests. This is a
   seam for an HSM, not an HSM.

## 7.1 Still proposed, not implemented

1. The authorization surface, now shipped as `/5` and extended as `/7`. A `/5`
   receipt carries the authority as a fifth Merkle leaf and asks eight questions
   about it; `/7` adds the grant's subject, its policy, a revocation reference and
   a delegation chain, and asks thirteen. What remains open is the vocabulary:
   `/7` reads `scope.capability` (or `capabilities`), and this document's adapter
   still reads `scope.capability_id`. The draft now states which spelling `/7`
   uses; the adapter has not been moved to it.
2. Revocation distribution: the trust store carries `revoked_at` and the verifier
   honours it, but nothing distributes updates. A deployment needs a signed
   revocation feed with its own freshness rule.
3. A second verifier implementation for `/4`: `nti-neutral` cross-checks the WIMSE
   profiles against independent implementations. `packages/nti-verify-ts` does
   verify `/4` bytes, and since the authorization work it also answers the
   dimension questions for `/4`, `/5`, `/6` and `/7`, held to the Python verifier
   by `packages/nti-conformance/tests/test_authorization_parity.py`. What has no
   second implementation is the authority adapter in this package
   (`nti_domain/verify.py`), which speaks `nti.authority/1`.
4. Mutual TLS, request signing at the transport layer, rate limiting and
   backpressure on the service. None of them exist; all of them are ordinary
   engineering, and none is claimed.

## 8. Known limitations

* The service is single-node. Two receivers with two databases each accept the
  same receipt once; a shared ordered log is what would close that, and there is
  none here.
* `run/` holds demonstration private keys in plain files, mode 0600. The key
  provider refuses anything wider, and that is the extent of the protection: a
  deployment uses an HSM or a KMS behind the same interface.
* The TLS certificate is self-signed and pinned by delivery. That authenticates
  the receiver to a producer that already has the certificate; it is not a public
  key infrastructure.
* The meter can be wrong or dishonest. Only a second independent observation, or
  the consumer's own measurement, catches it.
* A delegation signature proves who issued the delegation. It does not prove the
  delegator was entitled to delegate, which is the authorisation layer's job, and
  that layer is still Ed25519.
* `nti-three-domain` resolves the repository's `integrations/agentic-datacenter`
  modules by path. That is a packaging compromise, not an architectural choice.
