# Neutral Trust Infrastructure — whitepaper for the core runtime

**Version:** 1.1 (corrected)
**Scope:** the decision engine and the post-quantum primitives in `ube-foundation`, and how they
relate to the receipt layer
**Licence:** code Apache-2.0, specification text CSL 1.0. See [LICENSE](LICENSE) and
[LICENSE-SPEC](LICENSE-SPEC).

> **What this document is not.** It describes a reference implementation, not a certified or
> production-grade product. It is not a compliance mapping that has been assessed by anyone, not a
> security certification, and not evidence that any deployment exists. Version 1.0 of this file
> claimed "production-grade" status and "directly satisfies" SOC 2, HIPAA and ISO 27001; both claims
> were unsupported and have been removed. What remains is a description of the code, and a statement
> of what it does not establish.

---

## 1. The problem this runtime addresses

An enterprise agent platform needs to answer one question at machine speed: *may this actor perform
this operation with these arguments, right now?* Static role-based access control answers a
different question — who the actor is — and autonomous agents act in ways a role was never written
for: dynamic tool selection, chained plans, delegated sub-tasks, arguments computed at runtime.

Three forces make the answer harder, and none of them is new:

1. **Non-deterministic execution.** The same instruction can produce different API calls on different
   days, so a static allow-list is either too wide or useless.
2. **Delegation.** An agent acts for a person, a service, or another agent, and the permission that
   matters is the one at the root of the chain.
3. **Record lifetime.** Agent audit trails outlive the cryptography that protected them. Signatures
   made today may be read by someone with a quantum computer in ten years — the "harvest now,
   decrypt later" problem.

`ube-foundation` is a local decision engine: a capability model with caveats, post-quantum
signatures over requests and audit events, a hash-chained audit log, and a threshold vote
collector. It runs inside the operator's perimeter and returns a decision.

## 2. Architecture

```
        ┌──────────────────────────────────────┐
        │   agent application / tool gateway   │
        └──────────────────┬───────────────────┘
                           │ ActionRequest
                           ▼
        ┌──────────────────────────────────────┐
        │      TrustEngine (local, in-process) │
        ├──────────────────────────────────────┤
        │  capability grant table              │
        │  ML-DSA-87 request signature check   │
        │  Ed25519 identity binding (optional) │
        │  caveat interpreter                  │
        │  token expiry / revocation           │
        │  threshold vote collector (optional) │
        └──────────────────┬───────────────────┘
                           │ PolicyDecision { decision, reason, chain? }
              ┌────────────┴────────────┐
              ▼ Allow                   ▼ Deny
     ┌───────────────────┐     ┌─────────────────────┐
     │ execute, append   │     │ refuse, record the  │
     │ hash-chained audit│     │ denial in the audit │
     └───────────────────┘     └─────────────────────┘
                           │
                           ▼ (optional, separate layer)
             signed nti.receipt.pq/4 receipt for the decision
```

The engine is a library. There is no daemon, no network listener and no control plane. Any claim
about "zero latency" would be a benchmark; none is published here, and the workspace used for the
demonstrations is a single machine.

## 3. Cryptographic primitives, as implemented

| Component | Algorithm as labelled in the code | Standard | Purpose |
| :--- | :--- | :--- | :--- |
| Signatures | ML-DSA-87 (formerly CRYSTALS-Dilithium5) | FIPS 204, NIST category 5 | request signatures, receipts, delegation, audit-event integrity |
| Key encapsulation | Kyber1024, labelled ML-KEM-1024 | FIPS 203, NIST category 5 | inter-agent payload encryption (hybrid) |
| Symmetric AEAD | ChaCha20-Poly1305 | RFC 8439 | payload confidentiality after the KEM |
| Classical signatures | Ed25519 | RFC 8032 | fast local identity binding, consensus votes, human authorisations |
| Audit integrity | SHA-256 hash chain / Merkle root | FIPS 180-4 | tamper-evident state history, batching |

Three caveats that matter more than the table:

- **Version 0.4.x of this crate signed a pre-standard Dilithium variant.** Keys and signatures had
  the standard sizes and verified under that crate's own verifier, and every FIPS 204
  implementation rejected them. Use `>=0.5.0` for anything a second party will check.
- **Ed25519 is not post-quantum.** It is used where a human signs, and where a fast local binding is
  enough. The post-quantum claim applies to the ML-DSA paths, not to the whole system.
- **A signature is not a statement about truth.** An ML-DSA-87 signature proves that a key signed
  these bytes. Whether the bytes describe something that happened is a separate question, answered —
  partially — by the receipt and observation layers described in §6.

## 4. Capability model and caveats

A `CapabilityToken` names a root actor and a capability, and carries caveats evaluated at decision
time:

| Caveat | Enforced | Note |
| :--- | :--- | :--- |
| `Expires(timestamp)` | yes | a stale token fails, which closes the simplest replay of a token |
| `MaxExecutions(n)` | yes, per engine state | the counter lives in the engine, not in the token; a second engine starts again at zero |
| `ValueLimit(value, currency)` | yes, against `input.amount` | currency is carried, not converted |
| `PathRestricted(prefix)` | yes, prefix match on the path argument | a prefix match is not a sandbox |

`evaluate_chain()` additionally reports the standing of every ancestor token in a delegation chain:
resolved, revoked, expired, unknown. The report distinguishes what the chain *declares* from what is
*established*; a token that declares a status check but presents no evidence is reported as
`not_established`, not as fine.

Delegation chains narrow. A child token that widens its parent (more units, a later expiry, a
different operation) is refused. The narrowing rule is enforced in the token layer; the receipt
layer re-checks it independently, from the delegation documents themselves, so that a receipt cannot
grade its own work.

## 5. Consensus: what is implemented

`TrustEngine` collects **threshold votes** for high-risk operations: each vote is an Ed25519
signature by a registered voter over `(voter_id, request_id, decision, outcome_hash)`, and votes must
agree on the outcome hash.

What this is: a signed multi-party approval with a hash-equality condition.
What this is not: a Byzantine fault-tolerant consensus protocol with published liveness and safety
proofs under stated fault assumptions. No such proof exists for this code, and none is claimed.
Treat the mechanism as "several parties signed the same outcome", which is a useful control, not as
BFT consensus.

## 6. Relationship to the receipt layer

The engine answers a local question. A receipt answers a cross-organisational one, and the two are
separate on purpose:

| Layer | Answers | Where |
| :--- | :--- | :--- |
| `ube-foundation` | may this actor do this, here, now | this crate |
| `nti.receipt.pq/4` | here is a signed record of the decision and the action, verifiable by someone else | `integrations/agentic-datacenter/nti_receipt.py` |
| `nti-conformance` | is the record intact, and does its status claim stand | `packages/nti-conformance` |
| receiver layers | is this a party I accept, is this the effect I expected, did anyone else see it, have I seen it before | `packages/nti-three-domain` |

A deployment can use the engine without receipts (local governance only), and can verify receipts
without the engine (a receiver that never runs an NTI signer). What it cannot do is claim
cross-organisational verification from a local `Allow`.

## 7. What this runtime does not establish

1. **Truth.** A `decision: Allow` records that the gate allowed the call. It does not prove the
   request was lawful, correct, or within a person's authority. Authority is a separate document.
2. **Compliance.** No control here has been assessed against SOC 2, HIPAA, ISO 27001 or the EU AI
   Act by an assessor. The mappings below are engineering notes about where a control *could* sit,
   not a certification or a legal opinion.
3. **Prevention of prompt injection or model error.** A hijacked agent that holds a valid capability
   produces a perfectly valid `Allow`. Containing that is a different layer.
4. **Production readiness.** Single-node reference implementation, one author, no external
   integration completed. See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for the
   per-subsystem honesty table.
5. **Key custody assurance.** Private keys are files or an in-process object unless the optional
   PKCS#11 path is used; that path is tested against SoftHSM, not hardware, and not with an ML-DSA-87
   token (none is used here).
6. **Performance.** No benchmark is published. "Fast" claims in earlier revisions of this file were
   removed because nothing measured them.

## 8. Engineering notes: where controls could map

These are notes for an engineer building a control narrative. They are not compliance claims, and
an assessor may reject every one of them.

| Framework area | Where a control could sit | What is still missing |
| :--- | :--- | :--- |
| SOC 2 CC6 (logical access) | capability grants, caveats, signed requests | an access-review process, provisioning, and evidence of who approved each grant |
| SOC 2 CC7 (monitoring) | hash-chained audit log, `verify_history()` | alerting, retention policy, and an operator who reads it |
| HIPAA §164.312(b) audit controls | audit log and receipt chain | a covered-entity risk analysis and a documented retention rule |
| ISO/IEC 27001 A.8.24 (cryptography) | ML-DSA-87/ML-KEM-1024, rotation APIs (`rotate_key`, `rotate`) | a key-management policy, an inventory of key holders, and an HSM |
| EU AI Act record-keeping (Art. 12, draft reading) | portable execution evidence | legal interpretation, which this project does not offer |

## 9. Interfaces

- **Rust crate** `ube-foundation`: the engine, the primitives and the audit chain.
- **Python package** `ube-foundation`: PyO3 bindings over the same engine, used by every
  demonstration in this repository.
- **Third-party framework wrappers**: `langchain-nti`, `crewai-nti`, `autogen-nti` and `openhands-nti`
  exist in sibling repositories, written by this project's author. None is an independent
  integration, and none is claimed as adoption.

## 10. Licence

Code: Apache License 2.0. Specification text and conformance vectors: Community Specification
License 1.0. See [LICENSE](LICENSE) and [LICENSE-SPEC](LICENSE-SPEC). Earlier revisions of this file
carried an "all rights reserved" line that contradicted the repository licence; it has been removed.
