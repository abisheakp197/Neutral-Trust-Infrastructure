# NTI Architecture — Agent → Sidecar → Tool

Every tool call passes through a local sidecar that checks the delegation chain,
signs the action with ML-DSA-87, and emits a receipt whose four components are
committed by a Merkle root. The verifier is a separate implementation and needs
only the issuer's public key.

```mermaid
flowchart LR
    subgraph Operator["Operator environment (keys never leave)"]
        A["<b>Agent</b><br/>LLM / runtime<br/>agent:browser-01@org:example-lab"]
        S["<b>NTI Sidecar</b><br/>validate chain · evaluate caveats · sign"]
        K["Issuer key<br/>ML-DSA-87 (FIPS 204)<br/>pk 2,592 B · sig 4,627 B"]
        A -->|"tool call<br/>intent + arguments"| S
        S --- K
    end

    T["<b>Tool</b><br/>shell · HTTP · payments · file IO"]
    S -->|"Allow: execute"| T
    S -->|"Deny: refuse, still recorded"| X["No side effect"]

    subgraph Receipt["Merkle Receipt — nti.receipt.pq/4"]
        direction TB
        L1["leaf 1 · action"]
        L2["leaf 2 · decision"]
        L3["leaf 3 · observed status"]
        L4["leaf 4 · receipt_id + issued_at"]
        R["merkle_root<br/>SHA-256, domain separated"]
        SIG["signature<br/>ML-DSA-87 over canonical body"]
        L1 --> R
        L2 --> R
        L3 --> R
        L4 --> R
        R --> SIG
    end
    S -->|"emit + sign"| Receipt

    subgraph Verify["Verification (independent implementation)"]
        V["nti-conformance<br/>or browser verifier"]
        P["Issuer public key only"]
        P --> V
        Receipt --> V
        V --> VR{"evidence_verdict"}
        VR -->|"PASS"| OK["exit 0"]
        VR -->|"FAIL"| BAD["exit 1"]
        VR -->|"INCONCLUSIVE"| UNK["exit 1, distinct reason"]
    end
```

## Reading the diagram

| Stage | What is decided | What is recorded |
|---|---|---|
| Agent → Sidecar | Which capability is being exercised | Actor, tool, arguments, caveats |
| Sidecar | Allow or deny, after chain validation and caveat evaluation | `decision`, `observed_status` |
| Sidecar → Receipt | Four components are hashed into leaves, paired into a root, signed | `merkle_root`, `signature`, `signing_key_id` |
| Verify | Signature, root recomputation, operator binding | `evidence_verdict`, `failures`, `undecidable` |

Leaf derivation, as shipped:

```
digest = SHA-256(canonical_json(component))          # sorted keys, no whitespace
leaf   = SHA-256("nti-s5-leaf-v1:" || digest)
node   = SHA-256("nti-s5-node-v1:" || left || right)
root   = fold(leaves[0..3])
```

`action.signer_id` sits inside the signed body, so the same-operator question is
answerable from the receipt and cannot be retrofitted after signing.

Custody, rotation and revocation of the issuer key are out of scope here and are
delegated to the workload identity space (IETF WIMSE). The receipt consumes an
identity; it does not issue one.
