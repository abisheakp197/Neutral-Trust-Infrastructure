# NTI as machine-economy trust infrastructure

This note states what NTI is for, maps the capabilities an independent machine
economy needs, and names what the current implementation does and does not
provide. It exists because execution evidence and receiver-side verification are
easy to mistake for the whole architecture. They are one part of it.

## Scope

NTI is a federated trust layer for the machine economy: independently operated
AI agents, robots and autonomous machines need to establish identity, authority,
delegation, accountability and trusted cooperation across organisational
boundaries. A counterparty must be able to check a claim without trusting the
producer's runtime, code, database or staff.

The current reference implementation concentrates on one hard part of that
problem: portable, independently verifiable execution evidence, plus a receiver
gate that decides whether to rely on it. That concentration is deliberate. It is
not a narrowing of the architecture, and it must not be described as one.

NTI is not:

- only a runtime-evidence verifier;
- only an audit log or an execution monitor;
- only signature verification;
- only MCP observability;
- a standalone evidence-receipt product.

It is also not a complete identity system, a certificate authority, an
authorization server, a delegation protocol, an observability platform or a
proof of physical-world truth. It is a layer that can work with those systems.

## Capability map

| Capability | What NTI defines or implements today | What it does not provide | Where |
| :--- | :--- | :--- | :--- |
| Machine and agent identity | issuer-qualified actor identifiers in receipts; signer identity can be established when the receiver pins a key or accepts an issuer | a global identity registry, enrolment, proof of control of a physical machine, or a complete DID method | `docs/three-domain-architecture.md`, `docs/NTI-Agent-DID-INTEROP.md` |
| Verifiable credentials | receipt signatures and canonical byte-level verification; optional attestations over receiver decisions | a general-purpose VC format, selective disclosure, or revocation of arbitrary credentials | `packages/nti-conformance`, spec |
| Authorization and capability limits | `authority` block, capability identifiers, scope checks, authorization vectors, issuer authority scope in the receiver trust store | a policy decision point, role administration, or a complete capability language | `docs/three-domain-architecture.md`, `interop/authorization-v7-vectors` |
| Agent-to-agent delegation | delegation chains in the receipt profiles and authority evidence, with the chain checked as evidence | a live delegation negotiation protocol or a global delegation registry | `docs/three-domain-architecture.md`, spec profiles |
| Revocation and emergency authority | `revoked_at` semantics, revocation-before-issue failure, trust-store key status, receiver refusal on a withdrawn key | a real-time revocation feed, an emergency stop channel, or a settlement mechanism for actions already taken | `packages/nti-three-domain/nti_domain/trust.py`, `docs/three-domain-threat-model.md` |
| Independently verifiable execution evidence | signed receipts, Merkle-rooted evidence, sealed cases, a second implementation and cross-language vectors | proof that the described physical event happened, or a trusted sensor root | `interop/uibc-eight`, `interop/review-2026-12`, `interop/second-implementation` |
| Receiver-side policy and reliance | `nti.receiver.policy/1`, bounded HOLD, recorded evaluation instant, trust-store key and issuer-authority resolution, `nti.receiver.decision/1`, optional attestation | the receiver's business judgment, a universal acceptance rule, or liability allocation | `interop/uibc-eight/README.md`, `docs/first-integration-kit.md` |
| Interoperability between organisations | published vectors, manifests, a TypeScript verifier, a Python verifier, a differential parity suite, trust stores and issuer scopes | a governance body that makes two organisations agree, or a ratified standard | `docs/technical-evaluation-guide.md`, `docs/standards-readiness.md` |
| Machine-to-machine cooperation and service delivery | evidence and reliance decisions that can travel with a service call or a delivery | the service protocol itself, payments, dispute resolution, or a marketplace | `docs/adoption-playbook.md`, `docs/integration-and-evaluation.md` |

The map is a boundary statement, not a roadmap promise. A capability marked
"does not provide" is not automatically planned; some are out of scope for this
repository.

## The inference chain is deliberately broken into steps

Each step answers a different question. Collapsing them is the most common way a
trust architecture overclaims.

| Step | Question | What establishes it | What it does not establish |
| :--- | :--- | :--- | :--- |
| Integrity | are these bytes unchanged? | signature and canonicalisation checks | who wrote them, or whether they are true |
| Identity | who signed? | a receiver-pinned key or an accepted issuer with a valid key at signing time | that the signer is authorised to act |
| Authorization | was the action within a grant? | `authority`, capability, actor and issuer-authority scope checks | that the action happened |
| Execution evidence | does the evidence describe the action? | observation, effect and status evidence, checked per profile | that the physical world matches the description |
| Reliance | should this receiver act on it? | the receiver's own policy, trust store, evaluation instant and disposition | that the decision is correct for anyone else |

Two consequences follow, and both are normative for how NTI is described:

1. **A verifier's evidence verdict is not a receiver's decision to rely.** A
   `PASS` is about bytes and claims. `ACCEPT_EVIDENCE_ONLY`, `HOLD` and `REFUSE`
   are receiver dispositions. A `FAIL` evidence verdict is not a receiver
   `REFUSE` by definition, and `REFUSE` is not an evidence verdict.
2. **Signed evidence does not automatically establish real-world truth.** An
   issuer's observation is a statement by that issuer. A signature makes the
   statement attributable and tamper-evident; it does not make the container
   move, the delivery arrive or the sensor honest.

## What the receiver-governance changes add

The bounded HOLD, recorded evaluation instant and issuer-authority checks
strengthen the wider architecture rather than narrowing it:

- **Accountability is explicit.** A HOLD names an owner, a condition and a
  deadline. A hold with nobody accountable is refused as `NOT_EVALUABLE`, not
  left open. A condition can carry a small machine-checkable predicate, and a
  satisfied predicate still requires a new decision.
- **Time is policy-selected and recorded.** The receiver can show which instant
  it used, where it came from, and whether that time is asserted or
  receiver-selected. It never substitutes a wall clock for a missing policy
  instant. Authority effective time, receipt issue time, observation time,
  receiver observation and acceptance time, and verifier processing time stay
  distinct.
- **Authority is separate from key recognition.** A valid key from an accepted
  issuer is not permission to act. The issuer's scope is checked and recorded
  separately, so one receiver can accept and another refuse the same evidence
  without either being wrong about the bytes.
- **Decisions are attributable and reproducible.** A decision names the receiver,
  the policy digest, the evidence digests, the evaluation instant and the trust
  reading; an optional ML-DSA-87 attestation and a `record_digest` make it
  tamper-evident. A later record can supersede an earlier one without editing
  history.
- **Cross-organisation disagreement is a first-class outcome.** Different
  receivers can reach different dispositions over the same evidence because
  their policies and authority scopes differ. NTI does not force a single
  reading; it makes each reading auditable.

None of these changes require a new evidence verdict, change a frozen receipt
format, or redefine the purpose of the system.

## Non-claims

Do not describe NTI as:

- proving that a physical action happened;
- certifying an organisation, an agent or a model;
- a complete identity, authorization or delegation system;
- an audit product or a monitoring product;
- a replacement for an agent runtime, identity provider, authorization system,
  observability stack, HSM, database or legal agreement;
- independently adopted, independently reproduced or production-ready;
- a ratified standard.

The honest description is: NTI is a draft protocol with a reference
implementation for federated execution evidence and receiver reliance, designed
to fit alongside identity, authorization, delegation and observability systems
that other layers provide.

## Where to read next

| Question | Document |
| :--- | :--- |
| how the protocol is implemented | [three-domain-architecture.md](three-domain-architecture.md) |
| how a receiver decides and records a decision | [../interop/uibc-eight/README.md](../interop/uibc-eight/README.md) |
| how to run an independent evaluation | [first-integration-kit.md](first-integration-kit.md) and [../tools/evaluator/README.md](../tools/evaluator/README.md) |
| what a receipt does not prove | [blog/what-an-agent-receipt-does-not-prove.md](blog/what-an-agent-receipt-does-not-prove.md) |
| threats and residual risk | [three-domain-threat-model.md](three-domain-threat-model.md) |
| standards posture and gaps | [standards-readiness.md](standards-readiness.md) |
