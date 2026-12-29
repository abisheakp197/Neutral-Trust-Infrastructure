# Neutral Trust Infrastructure — Implementation Status

> Scope: this file grades *subsystems of the composed stack* (`REAL`, `PARTIAL`,
> `PLACEHOLDER`, absent). For the verifier and receiver layer specifically, the
> current statement with reproduction commands is
> [`docs/implementation-status-revision-1.md`](docs/implementation-status-revision-1.md);
> where the two disagree, that file and the tests it names are the authority.

This document is the engineering source of truth for the current
implementation state of Universal Trust Layer.

The purpose of this document is to prevent incomplete, simulated,
placeholder, mocked, or AI-generated functionality from being presented
as implemented security infrastructure.

## Status Definitions

### REAL

The functionality is actually implemented in production code and has
meaningful tests demonstrating the intended behavior.

### PARTIAL

Real code exists, but one or more required behaviors, security checks,
failure paths, or tests are incomplete.

### PLACEHOLDER

The architectural structure exists, but the actual implementation is
missing or represented by a stub, empty value, mock, or TODO.

### NOT IMPLEMENTED

The functionality does not currently exist.

### EXPERIMENTAL

The functionality exists for research or testing but must not be
represented as production-ready.

---

# Current Implementation

## REAL — Implemented

### Capability Tokens

- [x] CapabilityToken implementation
- [x] Ed25519 signature verification
- [x] Serialized-message verification
- [x] Public-key deserialization and verification

### Caveats

- [x] CaveatInterpreter
- [x] Expiry enforcement
- [x] Maximum-execution enforcement
- [x] Value-limit enforcement
- [x] Path-restriction enforcement
- [x] Caveats evaluated against actual request data

### Audit

- [x] TrustEngine event recording
- [x] Hash-chained audit history
- [x] Previous-event hash linking
- [x] Audit-history verification
- [x] Merkle-root generation

### Merkle

- [x] SHA-256 Merkle-root computation
- [x] Pairwise tree construction

### Reputation

- [x] Reputation updates
- [x] Weighted running-average scoring
- [x] Cold-start probation behavior
- [x] Provider tie-breaking logic

### Credentials

- [x] Credential verification
- [x] Revocation verification
- [x] Revocation signer validation
- [x] Cross-verifier revocation rejection

### Agent Mesh

- [x] X25519 key exchange
- [x] Handshake initiation
- [x] Handshake response
- [x] Signed handshake response structure

### Network API

- [x] HTTP API
- [x] `/execute`
- [x] `/handshake`
- [x] `/peers`
- [x] `/vote`
- [x] API connection to orchestration logic

---

### BFT Consensus

- [x] BFT vote identity authentication
- [x] Ed25519 vote-signature verification
- [x] Protection against forged votes
- [x] Protection against duplicate/multiple votes from one identity

### Vote Network Endpoint

- [x] Sign outgoing votes
- [x] Attach valid identity signature
- [x] Verify received vote signatures
- [x] Reject unsigned votes
- [x] Reject malformed signatures

### Peer Discovery

- [x] Verify peer handshake signatures
- [x] Authenticate discovered peer identity
- [x] Reject invalid peer signatures

### Air-Gap Bundles

- [x] Generate real bundle signature
- [x] Verify bundle signature
- [x] Bind signature to bundle contents
- [x] Reject modified bundles
- [x] Reject invalid signatures

### Post-Quantum Cryptography (PQC)

- [x] Post-quantum signature generation and verification (`PqcKeyPair`, `PqcPublicKey`, `PqcSignature`)
- [x] Post-quantum key encapsulation & ChaCha20Poly1305 symmetric encryption/decryption (`encrypt`, `decrypt`)
- [x] Action request PQC signature verification in `TrustEngine`

### Receiver reliance governance — PARTIAL

- [x] `nti.receiver.policy/1` with `evaluation`, bounded `hold`, `receiver_id` and descriptive `extensions`
- [x] HOLD requires an owner, a condition and a deadline; missing metadata is `NOT_EVALUABLE` and `REFUSE`
- [x] A HOLD never ages into acceptance; a passed deadline is `REFUSE` with `hold.state: expired`
- [x] Optional machine-checkable condition (`evidence-dimension`, `evidence-reason-absent`); a satisfied condition requires a new decision, never an acceptance
- [x] Recorded evaluation instant with source, separate authority/issue/observation/acceptance/processing instants, and no wall-clock substitution
- [x] Time trust labelled `asserted` or `receiver-selected`; `trusted` is `false` for every source currently available
- [x] Trust-store key recognition separate from issuer authority scope; key accepted with out-of-scope action is `REFUSE`
- [x] `nti.receiver.decision/1` with receiver, policy digest, subject digests, trust reading, disposition, `record_digest` and `supersedes`
- [x] Optional ML-DSA-87 attestation with receiver identity and tamper detection
- [x] Python gate, expected matrix, evaluator runner and 78 receiver-governance tests
- [ ] an independently witnessed timestamp or trusted checkpoint source
- [ ] a TypeScript receiver-decision implementation and cross-language attestation check
- [ ] a real receiver policy, trust store and live reliance decision from an external organisation

### Scope

Execution evidence and receiver reliance are capabilities within NTI, not the
whole of it. Machine identity, credentials, authorization, delegation,
revocation, interoperability and machine-to-machine service delivery remain
separate parts of the architecture; see
[docs/machine-economy-architecture.md](docs/machine-economy-architecture.md).
A passing receiver gate is not evidence that any of those other capabilities
have been deployed.

---

# Required Evidence for Security Features

A security-sensitive feature must not be marked REAL merely because:

- the code compiles;
- a type exists;
- an interface exists;
- a function exists;
- a comment says it is implemented;
- an AI agent claims it is implemented;
- a happy-path test passes.

A security-sensitive feature should normally require:

1. Real implementation.
2. Positive tests.
3. Negative tests.
4. Invalid-input tests.
5. Authentication-boundary tests.
6. Authorization-boundary tests where applicable.
7. Failure-path tests.
8. Adversarial tests where applicable.
9. Clear documented assumptions.
10. Independent review for critical security components.

---

# AI Engineering Rules

AI coding agents may assist development but their claims are not
evidence of implementation.

AI-generated code must be treated as untrusted until reviewed.

Agents MUST NOT:

- claim a placeholder is implemented;
- replace missing cryptography with mock cryptography;
- silently remove security checks;
- weaken verification to make tests pass;
- create fake tests that only reproduce implementation behavior;
- mark TODO code as complete;
- claim production readiness without evidence;
- claim security guarantees that have not been demonstrated;
- invent completed functionality;
- modify security assumptions without explicitly reporting them.

Every AI-generated change must report:

- files changed;
- behavior implemented;
- tests added;
- tests executed;
- test results;
- known limitations;
- remaining TODOs;
- security assumptions.

---

# Contributor Rules

Contributors must work against clearly defined engineering tasks.

A contributor should NOT implement unrelated features simply to increase
the apparent feature count.

For security-critical work:

- preserve existing security properties;
- prefer explicit failure over silent fallback;
- never use empty signatures as successful authentication;
- never accept unverifiable identity claims;
- never replace real verification with algorithm-name checks;
- never disable a security check merely to make a test pass;
- add negative tests for newly introduced security boundaries.

---

# Feature Completion Rule

A feature is complete only when its required behavior is implemented,
tested, documented, and reviewed to the level appropriate for its risk.

If any required security property is missing, the feature remains
PARTIAL.

---

# Repository Truth Rule

The implementation status in this document must reflect the actual
repository.

When implementation changes:

1. Update this document.
2. Update relevant tests.
3. Update documentation.
4. Remove obsolete claims.
5. Clearly identify newly implemented functionality.

The repository must never intentionally represent planned or
placeholder functionality as completed functionality.

---

# Gap-Driven Development

New development should begin from a documented gap.

Each proposed contribution should identify:

- Problem
- Threat or failure mode
- Current behavior
- Required behavior
- Security assumptions
- Implementation location
- Tests required
- Acceptance criteria

No feature should be added solely because it sounds impressive.

---

# Security Status

This project must not claim to be secure, production-ready, formally
verified, or suitable for critical infrastructure merely because the
components listed as REAL exist.

Security claims require appropriate testing, review, threat modeling,
and independent assessment.

This document describes implementation status only.
