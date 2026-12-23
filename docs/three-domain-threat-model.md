# Threat model for the three domains

Scope: the evidence layer as implemented in `packages/nti-three-domain` and the
three demonstrations under `examples/`. Threats are stated as an adversary's goal,
the mechanism that addresses it, what remains, and how a reader can see it for
themselves in a demonstration case.

This model assumes the cryptography is not broken. A break in ML-DSA-87, SHA-256
or Ed25519 invalidates most of what follows, and no amount of protocol design
survives it.

## 1. Assets

| Asset | Why an attacker wants it | Where it lives |
|---|---|---|
| The claim that an operation happened | it justifies a payment, a release, or an exemption | receipt + attachments |
| The authorisation record | it is the only thing that makes a receipt permission rather than description | `action_authorization` documents |
| Delegation scope | a wider scope is a bigger authority | `nti.delegation/1` |
| The receiver's acceptance policy | a lax policy accepts everything | trust store, signers, replay policy |
| The replay memory | forgetting enables double spending of the same evidence | receiver state |
| Private keys | everything above collapses | demonstration files, in a deployment an HSM |

## 2. Adversaries

| Adversary | Capability | Motivated by |
|---|---|---|
| A dishonest producer | holds a valid key, controls what it signs | billing for work not done |
| A dishonest consumer | holds the evidence, controls what it accepts | avoiding payment for work done |
| A network attacker | can read, alter, delay or replay anything in transit | resale, disruption |
| A compromised agent | runs with a valid delegation | acting outside its scope |
| An insider at the verifier | can change policy, not signatures | favouring one party |
| A third-party meter | can report anything about what it measured | collusion |
| A future attacker with a quantum computer | can forge ML-DSA-87 and Ed25519 | retroactive denial |

## 3. Threats and mechanisms

### T1. Forged evidence

*Goal:* present a receipt that was never signed by the named producer.

Mechanism: ML-DSA-87 signature over a Merkle root that commits to all four
sections. Altering any field breaks the root or the signature.

Demonstration: domain 1 `modified`, domain 2 `beyond-authority` (integrity
layer), domain 3 `output-mismatch` (effect binding).

Residual: nothing, given the signature scheme holds. A producer that signs
falsehoods is a different threat (T4).

### T2. Substitution of the effect

*Goal:* have a receipt that was signed for one effect accepted for another.

Mechanism: `action.payload_hash` commits to the effect, and the receiver compares
it with its own expectation. In domain 1 this is `--expected-payload-hash`; in
domain 2 the expected digest comes from the delegation; in domain 3 the consumer
recomputes the whole effect record.

Demonstration: domain 2 `beyond-authority` fails at four layers; the `c'` case in
`interop/external/njal-2026-12/` is the published example.

Residual: if the receiver's expectation is wrong, the comparison is wrong. The
expectation must be the receiver's own record, never something the producer sent.

### T3. Impersonation

*Goal:* sign as a party the receiver accepts.

Mechanism: the trust store binds issuer identity to specific key ids, and a key
presented for an issuer it is not registered under fails. Domain 1's `untrusted`
case shows a genuine signature failing the trust layer while passing integrity
under its own key.

Residual: a stolen key. Revocation is honoured but not distributed (see T11).

### T4. False claim by an authorised producer

*Goal:* sign a true statement about a run that did not achieve what the consumer
wanted.

Mechanism: partial. The receipt proves what the producer asserts, not that the
assertion is true. Independent observation is the only mechanism that helps.

Demonstration: domain 3 `dispute` (provider claims 2400, meter measured 1000) and
`no-observation` (claim only, `UNVERIFIED`).

Residual: large, and permanent. A producer that lies consistently, and whose lie
no independent party observes, produces evidence that passes. This is the honest
limit of the whole design: it makes claims attributable, not true.

### T5. Acting without authority

*Goal:* execute an operation nobody permitted, with a valid signature.

Mechanism: the authorisation is a separate document, signed by a named person,
naming exact arguments, with a window and single use. A receipt that binds to a
delegation but not to an authorisation cannot reach `PASS`.

Demonstration: domain 2 `without-authorization` (INCONCLUSIVE, never PASS),
`authorization-for-another-action`, `forged-authorization`.

Residual: an authority granted too broadly. The mechanism checks that the
arguments match, not that the person understood what they approved.

### T6. Scope escape by a delegated agent

*Goal:* do more than the delegation allows.

Mechanism: scope checks (operation, unit ceiling, expiry, delegate identity) and
chain checks (a child may not widen its parent). The agent checks before acting;
the verifier checks again from the delegation, not from the receipt.

Demonstration: domain 2 `wrong-delegate`, `expired`, `chain-too-wide`,
`delegation_scope` in the `stale` case.

Residual: a delegator that signs a wider scope than it should. The signature
proves who issued the delegation, not that they were entitled to issue it; the
authorisation layer answers the second question, and it is Ed25519 (see T13).

Demonstration of the signature itself: `tampered-delegation` (signed, then widened:
`delegation_signature` FAIL) and `unsigned-delegation` (refused before acting).

### T7. Replay of evidence

*Goal:* have one receipt acted on twice.

Mechanism: the receiver keeps its own memory, keyed by receipt id, and applies a
policy: `reject` (default), `warn`, or `allow`. The memory belongs to the
receiver, never to the producer.

Demonstration: domain 1 `replay` (PASS then FAIL), domain 2 `replayed`, domain 3
section 5 of its demo.

Residual: a receiver that loses its memory accepts a replay. The SQLite store in
`nti_domain.state` survives a restart, which removes the accidental case, and it
is still single-node: two receivers with two databases each accept the same
receipt once. Closing that needs a shared, ordered log, which is not implemented.

### T8. Duplicate work behind a repeated request

*Goal:* make the same job run twice, or bill twice.

Mechanism: the provider's ledger is keyed by request id and returns the original
result. This is distinct from T7: a repeated *request* is idempotent, a repeated
*receipt* is a replay.

Demonstration: domain 3 `replayed-request`, and the idempotency section of its
demo.

Residual: two providers with separate ledgers serving one request. That needs a
shared request id registry, which is out of scope here.

### T9. Malformed or ambiguous input

*Goal:* get a verdict out of a document that should not produce one, for example
by smuggling a second value for a field.

Mechanism: strict parsing that rejects duplicate keys, unknown attachment kinds,
and unknown bundle domains, and exits non-zero without a verdict. A CI gate that
maps "could not parse" to "bad evidence" is itself a vulnerability; the tool
refuses to make that decision for the operator.

Demonstration: `tests/three-domain-interop/test_cross_domain.py`, the duplicate-key
parameterised test, and domain 1's edited-envelope test.

### T10. Cross-domain confusion

*Goal:* pass evidence from one domain off as satisfying another's requirement.

Mechanism: the receipt shape is shared by design, so the defence is not the shape
but the layers. A machine receipt presented as delegation evidence has no
delegation to bind to (`no_delegation_presented`); an org receipt presented to a
machine reconciler fails the recomputed effect; a receipt from an unaccepted
organisation fails `issuer_trust`.

Demonstration: `test_a_machine_receipt_is_not_delegation_evidence`,
`test_an_org_receipt_is_not_machine_delivery_evidence`,
`test_a_receipt_from_another_organization_is_not_trusted_by_default`.

### T11. Revoked key used after revocation

*Goal:* sign with a key the receiver has retired.

Mechanism: trust-store entries carry `revoked_at`, and a receipt dated after
revocation fails. A receipt dated before it still validates, which is deliberate:
retiring a key must not invalidate history.

Demonstration: domain 1 `rotation-before`, `rotation-after`, `rotation-new-key`.

Residual: distribution. Nothing pushes a revocation to a receiver, and a stale
store accepts what a current one would refuse.

### T12. Insider at the verifier

*Goal:* have evidence accepted by changing the verifier rather than the evidence.

Mechanism: none. This is a governance problem. What the design offers is
detectability: the verifier is a separate package, its inputs and outputs are
files, and the published verdict table in
`packages/nti-conformance/tests/test_expected_payload_hash.py` is asserted so a
silent behaviour change fails CI.

Residual: total, for anyone who can change both the code and the tests. The
mitigation is independent implementations (section 7 of the architecture
document) and reproducible builds, neither of which is complete here.

### T13. Quantum forgery

*Goal:* forge signatures retroactively.

Mechanism: receipts are ML-DSA-87, a post-quantum scheme. Authorisations are
Ed25519, which is not.

Residual: the authorisation half of domain 2 is not post-quantum. This is stated
rather than hidden: the authorisation format is ported from ADR 0049 and changing
its algorithm is a profile decision for that rule, not something to invent here.

### T14. Loss of evidence

*Goal:* not an attack, but the most common real failure.

Mechanism: the bundle is a self-contained file with a content id, so copies are
identical and verifiable anywhere. Nothing expires the evidence itself.

Residual: keys are lost and rotated; without the historical public key a receipt
can no longer be verified. The trust store keeps retired keys for exactly this
reason, and a deployment must keep them for as long as the evidence matters.

## 4. What this design does not do

* It does not make a producer honest. It makes claims attributable, and it makes
  some lies detectable when an independent party observes the same effect.
* It does not settle, hold, transfer or price anything. No code in the three
  demonstrations can move money, and the reports say so.
* It does not prove an effect happened in the world. It proves who claimed what,
  under which permission, with what evidence.
* It does not survive a compromised receiver. A receiver that accepts everything
  produces PASS for everything, and no producer-side mechanism can prevent that.
* It does not provide a distributed replay defence. Single-node state only.

## 5. How to check the claims in this document

Every mechanism above is exercised by a named case, and each case asserts its own
expected verdict. Run:

```console
python -m pytest tests/three-domain-interop -v
```

A threat listed here without a corresponding case would be a claim this document
cannot support. Where that happens, the entry says "residual" instead of naming a
test.

### T15. Interception or impersonation of the exchange

*Goal:* read the evidence, or answer in place of the receiver.

Mechanism: TLS on the exchange service, with the receiver's certificate pinned by
the producer. The client refuses to construct against an `https://` URL without a
CA file, so an unverified connection is a decision, not a default.

Demonstration: `packages/nti-three-domain/tests/test_service.py`, including a test
that a certificate from a different receiver is refused.

Residual: the certificate is self-signed, so trust arrives by delivery. There is no
mutual TLS and the service does not authenticate the producer. Nothing here
protects against a party that can already read the filesystem, and the evidence
signatures remain the only protection that survives a compromised transport.

### T16. Loss of the receiver's memory

*Goal:* make the receiver forget what it has already accepted.

Mechanism: the state lives in one SQLite file with WAL, written as each request is
adjudicated, so a crash between requests loses nothing that was already reported.
The insert is the check for consumption and idempotency, so a retry after a crash
cannot consume an authorisation twice.

Demonstration: `test_the_receiver_remembers_across_a_restart` and
`test_two_threads_racing_for_one_authorisation_yield_one_winner`.

Residual: the file can be deleted, restored from an old backup, or edited by
anyone with write access. There is no append-only log and no signature over the
state itself. A receiver whose state is untrusted is a receiver that accepts
replays, and no amount of evidence checking changes that.
