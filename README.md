# Neutral Trust Infrastructure (NTI) — Verifiable Execution Receipts for AI Agents

[![License](https://img.shields.io/github/license/abisheakp197/Neutral-Trust-Infrastructure)](LICENSE)
[![Spec License](https://img.shields.io/badge/Spec%20License-CSL%201.0-lightgrey)](LICENSE-SPEC)
[![Core build](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/actions/workflows/python-bindings.yml/badge.svg)](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/actions/workflows/python-bindings.yml)
[![PyPI](https://img.shields.io/pypi/v/ube-foundation)](https://pypi.org/project/ube-foundation/)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/abisheakp197/Neutral-Trust-Infrastructure/badge)](https://scorecard.dev/viewer/?uri=github.com/abisheakp197/Neutral-Trust-Infrastructure)
[![SLSA Level 1](https://img.shields.io/badge/SLSA-Level%201-blue)](RELEASE.md)
[![Signatures](https://img.shields.io/badge/signatures-ML--DSA--87%20%28FIPS%20204%29-purple)](https://abisheakp197.github.io/Neutral-Trust-Infrastructure/spec/)
[![Spec](https://img.shields.io/badge/spec-pq%2F4-informational)](https://abisheakp197.github.io/Neutral-Trust-Infrastructure/spec/)
[![Vectors](https://img.shields.io/badge/vectors-10%20published-informational)](https://abisheakp197.github.io/Neutral-Trust-Infrastructure/spec/vectors.json)
[![Verifier](https://img.shields.io/badge/verify-in%20your%20browser-success)](https://abisheakp197.github.io/Neutral-Trust-Infrastructure/verify/)

> **Status.** Open Agent Audit lab onboarding in progress at the Linux Foundation. Not an
> approved lab, not certified, not EU-compliant.
>
> **Registered test case.** SAG-CTR / SCITT ledger, bundle `nti-wimse-v2-ex01-20261219`
> (SHA-256 `94f1f243…4e38`), registered 2026-12-20 after a third-party risk assessment. This is
> not Linux Foundation approval, not EU AI Act compliance or certification, not an endorsement
> of all NTI claims, and not independent validation of execution reality. Raw artefacts:
> [`interop/external/sag-ctr-2026-12/`](interop/external/sag-ctr-2026-12/).

NTI is an open-source execution-receipt protocol for AI agents. An action produces an
`nti.receipt.pq/4` receipt: a five-slot Merkle root over the action, the decision, the
receiver observation, the receipt identity and the signing key id, signed with ML-DSA-87
(FIPS 204). The interop profiles `nti.wimse.interop/2` and `nti.wimse.interop/3` fix what a
verifier must check; revision 3 commits a sixth slot for a neutral anchor.

Verification is offline and fail-closed. `nti-conformance` is a separate implementation that
shares no signing code, and it reports PASS / FAIL / INCONCLUSIVE as exit codes 0 / 1 / 2.

A receipt proves representational integrity and observed decision/arrival binding. It is not
proof that an action was authorized, not legal compliance, and not third-party trust. The
long version, including what the format cannot do, is
[`docs/blog/what-an-agent-receipt-does-not-prove.md`](docs/blog/what-an-agent-receipt-does-not-prove.md).

Not affiliated with WasmAgent's OpenAgentAudit (WasmAgent/open-agent-audit), a separate
project.

## Run it in one command

```bash
docker run --rm ghcr.io/abisheakp197/nti-verify:latest verify.py demo
```

```
allow  -> {'decision': 'Allow', 'reason': 'granted'}
deny   -> {'decision': 'Deny', 'reason': 'no cap'}
verify -> True
```

Use it as an MCP server (Claude Desktop, Docker MCP Toolkit, any MCP client):

```json
{
  "mcpServers": {
    "nti": {
      "command": "docker",
      "args": ["run", "-i", "--rm",
               "-e", "NTI_GRANTS=agent_finance:transfer_funds",
               "ghcr.io/abisheakp197/nti-verify:latest", "mcp_server.py"]
    }
  }
}
```

Tools: `authorize_action`, `grant_capability`, `verify_signature`.

The same decision as an OPA or Kyverno bundle:

```bash
oras pull ghcr.io/abisheakp197/nti-policy:latest -o ./nti-policy
opa eval -d ./nti-policy -i request.json 'data.nti.decision'
```

Details: [`deploy/README.md`](deploy/README.md).

Or without Docker, in Python:

```bash
pip install "ube-foundation>=0.5.0"
python -c "from ube_foundation import PqcKeyPair as K; k=K(); print(k.verify(b'hi', k.sign(b'hi')))"
```

A fuller 60-second script is [`ube-foundation/examples/quickstart.py`](ube-foundation/examples/quickstart.py).

---

## What is Neutral Trust Infrastructure?

**Neutral Trust Infrastructure (NTI)** (built in `ube-foundation`) is a production-grade, zero-trust cryptographic governance runtime engineered for enterprise autonomous AI agents. As enterprise organizations deploy AI agents to execute financial transactions, access healthcare records, manage cloud infrastructure, and orchestrate multi-agent workflows, NTI provides the cryptographically verifiable security boundary required to prevent unauthorized execution, identity spoofing, and prompt injection attacks.

NTI secures all agent capability checks, state transitions, inter-agent mesh handshakes, and BFT consensus votes with **NIST-standardized Post-Quantum Cryptography (PQC)**: Level 5 **CRYSTALS-Dilithium5** digital signatures and Level 4 **CRYSTALS-Kyber1024** Key Encapsulation Mechanisms (KEM).

---

## Enterprise Key Features

* **🛡️ NIST Post-Quantum Cryptography (PQC):** Native support for CRYSTALS-Dilithium5 detached digital signatures and CRYSTALS-Kyber1024 hybrid envelope encryption paired with ChaCha20Poly1305.
* **⚡ Zero-Trust Capability Tokens & Caveats:** Dynamic, verifiable token evaluation with contextual constraints (`Expires`, `MaxExecutions`, `ValueLimit`, `PathRestricted`).
* **🤝 Byzantine Fault Tolerant (BFT) Multi-Agent Consensus:** Threshold-based consensus vote signature checks with voter identity binding and outcome determinism verification.
* **📜 Merkle-Chained State Audit Trails & Recovery:** Full audit log history chaining with SHA-256 Merkle tree batching, automatic persistence, and crash recovery history integrity checks (`verify_history()`).
* **🔄 Key Rotation Lifecycle:** Built-in key rotation routines (`AgentMeshNode::rotate_key` / `PqcKeyPair::rotate`) for archived verifying key retention.
* **🔒 Hardened Network API:** Default 2MB payload body limits to defend against resource exhaustion DoS attacks, accompanied by TLS API endpoint support.
* **🐍 Polyglot SDK Support:** Native Rust engine (`ube-foundation`) and PyO3 Python bindings (`pip install ube-foundation`).

---

## Architecture Overview

```
                      ┌──────────────────────────────────────┐
                      │    Enterprise AI Agent Application   │
                      └──────────────────┬───────────────────┘
                                         │ Action Request
                                         ▼
                      ┌──────────────────────────────────────┐
                      │    NTI Trust Engine Runtime          │
                      ├──────────────────────────────────────┤
                      │  • Dilithium5 Signature Verification │
                      │  • Ed25519 Identity Validation       │
                      │  • Dynamic Caveat Interpreter        │
                      │  • Token Revocation & Expiry Check   │
                      └──────────────────┬───────────────────┘
                                         │ Policy Decision
                                         ▼
                 ┌───────────────────────┴──────────────────────┐
                 │                                              │
                 ▼ Allow                                        ▼ Deny
      ┌─────────────────────┐                       ┌─────────────────────┐
      │  Execute Capability │                       │  Block Execution &  │
      │  & Record Audit Log │                       │  Log Security Event │
      └─────────────────────┘                       └─────────────────────┘
```

---

## Quickstart

### Python SDK (`pip`)

Prebuilt wheels for Linux, macOS and Windows, Python 3.10+. No Rust toolchain needed.

```bash
pip install "ube-foundation>=0.5.0"
```

To build from source instead: `cd ube-foundation && pip install .` (needs Rust).

```python
import json
from ube_foundation import TrustEngine, PqcKeyPair

engine = TrustEngine()
engine.grant("agent_finance", "transfer_funds")

request = {
    "id": "tx-1",
    "actor": "agent_finance",
    "capability": "transfer_funds",
    "action": "execute",
    "input": {"amount": 500},
    "signature": None, "pqc_signature": None, "public_key": None,
    "pqc_public_key": None, "token": None, "identity_claim": None
}

decision = json.loads(engine.evaluate(json.dumps(request)))
print("Policy Decision:", decision["decision"]) # Output: Allow

pqc = PqcKeyPair()
sig = pqc.sign(b"Authorize Trade")
print("PQC Dilithium5 Signature Valid:", pqc.verify(b"Authorize Trade", sig))
```

### Rust Crate (`Cargo.toml`)

```rust
use ube_foundation::{TrustEngine, ActionRequest, Decision};
use serde_json::json;

let mut engine = TrustEngine::new();
engine.grant("agent_alpha", "data_read");

let req = ActionRequest {
    id: "req-1".into(),
    actor: "agent_alpha".into(),
    capability: "data_read".into(),
    action: "read".into(),
    input: json!({}),
    signature: None, pqc_signature: None, public_key: None,
    pqc_public_key: None, token: None, identity_claim: None,
};

let decision = engine.evaluate(&req);
assert_eq!(decision.decision, Decision::Allow);
```

For complete integration details, see [QUICKSTART.md](QUICKSTART.md) and [WHITEPAPER.md](WHITEPAPER.md).

---

## Verification & Testing

Run all test suites across unit tests, adversarial fuzzing, and Python SDK bindings:

```bash
cd ube-foundation

# Run Rust unit, integration, and fuzz tests
cargo test

# Run Python SDK unit tests
python3 python_tests/test_python_sdk.py
```

---

## Documentation Links

* [Three domains, one evidence architecture](docs/three-domain-architecture.md) — organization-to-organization exchange, agent-to-agent delegation and machine-to-machine reconciliation on the same receipt, with the authorization gap addressed.
* [Threat model](docs/three-domain-threat-model.md) — what the evidence layer does and does not defend against, per case.
* [Conformance mapping](docs/three-domain-conformance-mapping.md) — how the three domains relate to the published WIMSE profiles, ADR 0049 and the in-toto predicate, including the gaps.
* [Three-domain quickstart](docs/three-domain-quickstart.md) — run all three demonstrations in ten minutes.
* [Firecrawl evaluation package](examples/firecrawl-evaluation/README.md) — a caller-signed receipt bundle, plus [a recorded run against the live Firecrawl API](examples/firecrawl-evaluation/live-run-20261224/README.md), a signed crawl commitment, a signed request list, a published key manifest, a TypeScript cross-check and a recorder. States what it establishes and the one thing code cannot: a provider signature.
* [Technical Whitepaper & Architecture Specification](WHITEPAPER.md)
* [Developer Quickstart Guide](QUICKSTART.md)
* [Implementation Status & Audit Log](IMPLEMENTATION_STATUS.md)
* [NTI-1 Specification & LFDT Lab Proposal](https://github.com/abisheakp197/nti-spec) — the normative specification and the proposal to host it as a Linux Foundation Decentralized Trust (LFDT) Lab.
* [Release Process & Verification](RELEASE.md) — how releases are built, signed with Sigstore, and verified.
* [Participant evaluations](reports/participant-evaluations/FINAL_DELIVERY_STATUS.md) — what each external participant asked for, what was run in response, and what is not claimed. Start here if you were sent a pointer to this repository to evaluate it.
* [Adopters](ADOPTERS.md) — organizations and individuals building on or reviewing NTI.

---

## License

- **Code** — Apache License 2.0. See [LICENSE](LICENSE).
- **Specification text and conformance vectors** — Community Specification License 1.0 (CSL). See [LICENSE-SPEC](LICENSE-SPEC).

---

## Architecture

```mermaid
graph TD
    subgraph Python_SDK["Python SDK Layer"]
        PyApp["Python Application"]
        PyEngine["PyTrustEngine"]
        PyKeyPair["PyPqcKeyPair"]
        PyApp -->|"evaluates requests & signs"| PyEngine
        PyApp -->|"manages PQC keys"| PyKeyPair
    end

    subgraph PyO3_Layer["PyO3 Binding Layer (python_bindings.rs)"]
        PyModule["ube_foundation PyO3 Module"]
        PyEngine -->|"delegates to inner Rust struct"| PyModule
        PyKeyPair -->|"delegates to inner Rust struct"| PyModule
    end

    subgraph Rust_Core["Rust Core Engine (lib.rs)"]
        TrustEngine["TrustEngine"]
        CaveatInterp["CaveatInterpreter"]
        Orchestrator["Orchestrator & AutonomousAgent"]
        AuditTrail["Merkle Audit Trail"]

        PyModule --> TrustEngine
        TrustEngine -->|"evaluates policy & caveats"| CaveatInterp
        TrustEngine -->|"appends immutable events"| AuditTrail
        Orchestrator -->|"verifies policy before execution"| TrustEngine
    end

    subgraph Crypto_Engine["Post-Quantum Cryptographic Engine"]
        Dilithium["Dilithium5 / ML-DSA-87 (Digital Signatures)"]
        Kyber["Kyber1024 / ML-KEM-1024 (Key Encapsulation)"]
        ChaCha["ChaCha20Poly1305 (AEAD Encryption)"]
        Ed25519["Ed25519 (Identity & Capability Tokens)"]
        Sha256["Sha256 (Merkle Tree Root Hashes)"]

        TrustEngine -->|"verifies signatures"| Dilithium
        TrustEngine -->|"verifies token signatures"| Ed25519
        TrustEngine -->|"computes event hashes"| Sha256
        PyKeyPair -->|"signs & verifies"| Dilithium
        PyKeyPair -->|"hybrid key encapsulation"| Kyber
        Kyber -->|"symmetric encryption"| ChaCha
    end
```

<!-- ci-trigger: update -->
