# Quickstart — the core runtime (`ube-foundation`)

This page gets the **decision engine and the post-quantum primitives** running in a few minutes: a
policy decision, an ML-DSA-87 signature, and a capability token with caveats.

It is not the whole of NTI. A policy decision is one input to a receipt, and a receipt is what
another organisation can verify. If you want the cross-organisational part — receipts, bundles, a
receiver verifying with its own trust material — start with the
[first integration kit](docs/first-integration-kit.md) instead, or read
[why the runtime alone is not evidence](docs/blog/what-an-agent-receipt-does-not-prove.md).

> **Version note.** Use `ube-foundation>=0.5.0`. The 0.4.x line signs a pre-standard Dilithium
> variant: correct key and signature sizes, valid under its own verifier, and rejected by every
> FIPS 204 implementation. Receipts meant to be checked by someone else need 0.5.0 or later.

---

## Fastest path (verified against `ube-foundation` 0.5.0 (the version pinned in `requirements/receipt-conformance.txt`), Python 3.13)

```bash
pip install "ube-foundation>=0.5.0"
python ube-foundation/examples/quickstart.py   # from a clone of this repository
```

Output:

```
allowed  -> {'decision': 'Allow', 'reason': 'granted'}
dilithium5 verify -> True
caveats  -> {"id":"tok-1", …, "token_version":1}
```

Copy-paste equivalent:

```python
import json
from ube_foundation import TrustEngine, PqcKeyPair, TokenBuilder

engine = TrustEngine()
engine.grant("agent_finance", "transfer_funds")
req = {"id": "tx-1", "actor": "agent_finance", "capability": "transfer_funds",
       "action": "execute", "input": {"amount": 500}, "signature": None,
       "pqc_signature": None, "public_key": None, "pqc_public_key": None,
       "token": None, "identity_claim": None}
print(json.loads(engine.evaluate(json.dumps(req))))      # {'decision': 'Allow', 'reason': 'granted'}

pqc = PqcKeyPair()                                        # constructor, not .generate()
print(pqc.verify(b"Authorize Trade", pqc.sign(b"Authorize Trade")))   # True

tok = TokenBuilder("tok-1", "agent_finance", "transfer_funds")
tok.expires("2028-01-01T00:00:00Z")
tok.max_executions(1)
tok.value_limit(1000, "USD")
print(tok.build_json())
```

Two API details that cost people time:

> `PqcKeyPair()` is the Python constructor. `.generate()` is the Rust name and is not exposed on the
> Python class. `TokenBuilder` caveat methods mutate in place and return `None`, so they cannot be
> chained.

---

## Installation options

### Python package (`pip`) — recommended

Prebuilt wheels are published for Linux (x86_64, aarch64, glibc and musl), macOS (universal2) and
Windows (x86_64), Python 3.10+. No Rust toolchain needed:

```bash
pip install "ube-foundation>=0.5.0"
```

To build from source instead (needs a Rust toolchain):

```bash
cd ube-foundation
pip install .
```

### Rust crate (`ube-foundation`)

```toml
[dependencies]
ube-foundation = { path = "./ube-foundation" }
tokio = { version = "1", features = ["full"] }
serde_json = "1.0"
```

The Rust examples in `ube-foundation/examples/` (`capability_demo`, `mesh_demo`, `planning_demo`,
`trust_marketplace_demo`, `agent_demo`) are compiled and run with a Rust toolchain:

```bash
cd ube-foundation
cargo run --example capability_demo
cargo run --example mesh_demo
```

They were **not executed** during the documentation pass that produced this page: no Rust toolchain
was available in that environment. The Python paths on this page were executed.

---

## 1. Python SDK

### Evaluate a capability and check a signature

```python
import json
from ube_foundation import TrustEngine, PqcKeyPair

engine = TrustEngine()
engine.grant("agent_finance_bot", "transfer_funds")

request = {
    "id": "req-tx-1001",
    "actor": "agent_finance_bot",
    "capability": "transfer_funds",
    "action": "execute",
    "input": {"amount": 500, "currency": "USD"},
    "signature": None,
    "pqc_signature": None,
    "public_key": None,
    "pqc_public_key": None,
    "token": None,
    "identity_claim": None,
}

decision = json.loads(engine.evaluate(json.dumps(request)))
print(f"Policy decision: {decision['decision']}")   # Allow
print(f"Reason: {decision['reason']}")              # granted

pqc_keys = PqcKeyPair()
message = b"Authorize High-Value Automated Agent Trade"
signature = pqc_keys.sign(message)
print(f"ML-DSA-87 signature valid: {pqc_keys.verify(message, signature)}")   # True
```

`PqcKeyPair` carries an **ML-DSA-87** (FIPS 204, formerly CRYSTALS-Dilithium5) signing key and a
**Kyber1024** key-encapsulation key that the crate labels as FIPS 203 ML-KEM-1024. The decision the
engine returns is a policy answer: it says the capability was granted and the caveats held. It does
not claim that the request was authorised by a person, or that the record of it can be verified by
anybody else — that is the receipt layer.

### What `evaluate()` does and does not do

| Does | Does not |
| :--- | :--- |
| check the actor holds the capability | prove the actor's identity to a third party |
| check token caveats (expiry, max executions, value limit, path) | decide whether the operation was lawful or wise |
| return `Allow` / `Deny` with a reason, and an ancestor `chain` report when a token is presented | produce a signed, portable record — that is `nti.receipt.pq/4` in the [receipt layer](docs/three-domain-architecture.md) |

---

## 2. Rust crate

The Rust API mirrors the Python one. `TrustEngine::evaluate(&ActionRequest)` returns a
`PolicyDecision` with `decision: Decision` and `reason: String`; `PqcKeyPair::generate()` produces a
key pair, and `encrypt` / `decrypt` wrap a hybrid AEAD over the Kyber1024 KEM.

```rust
use ube_foundation::{ActionRequest, Decision, PqcKeyPair, TrustEngine};
use serde_json::json;

#[tokio::main]
async fn main() {
    let mut engine = TrustEngine::new();
    engine.grant("agent_alpha", "data_processing");

    let req = ActionRequest {
        id: "req-1".into(),
        actor: "agent_alpha".into(),
        capability: "data_processing".into(),
        action: "read".into(),
        input: json!({"dataset": "analytics_2026"}),
        signature: None,
        pqc_signature: None,
        public_key: None,
        pqc_public_key: None,
        token: None,
        identity_claim: None,
    };

    let decision = engine.evaluate(&req);
    assert_eq!(decision.decision, Decision::Allow);
    println!("evaluation passed: {:?}", decision.reason);

    let alice = PqcKeyPair::generate();
    let bob = PqcKeyPair::generate();
    let payload = b"Top Secret Autonomous Agent Directive";
    let encrypted = alice.encrypt(&bob.public_key, payload).unwrap();
    let decrypted = bob.decrypt(&encrypted).unwrap();
    println!("decrypted payload: {}", String::from_utf8(decrypted).unwrap());
}
```

Compiled? Not in this repository's documentation pass — see the note in Installation options. The
signature shapes match `src/lib.rs` (`evaluate`, `PolicyDecision`, `Decision`, `generate`, `encrypt`,
`decrypt`) but the sample has not been run as written.

---

## 3. Running the examples

```bash
cd ube-foundation
cargo run --example capability_demo          # capability and token governance
cargo run --example mesh_demo                # inter-agent mesh discovery and handshake
cargo run --example planning_demo            # multi-step plan execution
cargo run --example trust_marketplace_demo   # trust marketplace
```

These are demonstrations of the runtime's own behaviour, not deployments, and not evidence that
anything happened outside the process. Requires a Rust toolchain.

---

## 4. Running the tests

```bash
cd ube-foundation

# Rust unit, integration and adversarial fuzz tests
cargo test

# Python SDK tests
python3 -m pytest python_tests -q     # 42 passed
```

The Rust suite was not run in the documentation pass (no toolchain). The Python SDK tests were:
`42 passed in 0.09s`.

For the receipt layer, the verifier and the three domains — with the counts you should see — use the
[technical evaluation guide](docs/technical-evaluation-guide.md#3-reproduction-commands). Skipped
tests there say why they skipped; a skip is not a pass.

---

## Where next

| Goal | Document |
| :--- | :--- |
| produce and verify a receipt end to end | [first integration kit](docs/first-integration-kit.md) |
| integrate NTI into an application | [integration and evaluation](docs/integration-and-evaluation.md) |
| understand the evidence layers | [three-domain architecture](docs/three-domain-architecture.md) |
| know the boundary of what a receipt proves | [what a receipt does not prove](docs/blog/what-an-agent-receipt-does-not-prove.md) |
| evaluate the repository as a whole | [technical evaluation guide](docs/technical-evaluation-guide.md) |
