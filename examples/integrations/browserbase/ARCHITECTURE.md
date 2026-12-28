# Architecture

This integration separates eight concerns. Each has an owner file and a
distinct failure mode.

## Diagram

```mermaid
flowchart TB
    subgraph P["PRODUCER — synthetic; no Browserbase credentials or API calls"]
        direction TB
        SP["synthetic_producer.py<br/>evidence_document / identity_document / delegation_document"]
        EV["Normalized browser evidence<br/>nti.browser-evidence/1<br/>(explicitly synthetic)"]
        ID["Synthetic agent identity<br/>actor + operator"]
        DLG["Unsigned delegation<br/>nti.delegation/1"]
        AUTH["Action authorisation<br/>principal, contract, exact effect, window"]
        DLG2["Signed delegation nti.delegation/2<br/>ML-DSA-87 by planner"]
        AD["nti_adapter.py<br/>validate structure, recompute digests,<br/>check identity/delegation/effect match"]
        RB["Existing receipt generator<br/>nti_domain.receipts.build -> nti_receipt.build_v4"]
        RCPT["nti.receipt.pq/4<br/>ML-DSA-87 signature + Merkle root"]
        BND["Export: nti.evidence.bundle/1<br/>receipt + delegation + authorisation + observation(evidence)"]
        KEYS["published public keys<br/>receipt-signer.pub, delegator.pub, approver.pub"]

        SP --> EV
        SP --> ID
        SP --> DLG
        DLG --> DLG2
        EV --> AD
        ID --> AD
        DLG2 --> AD
        AUTH --> AD
        AD --> RB --> RCPT --> BND
        EV --> BND
        DLG2 --> BND
        AUTH --> BND
    end

    subgraph R["RECEIVER — own policy, own trust anchors, own replay memory"]
        direction TB
        RCV["receiver.py"]
        POL["receiver policy<br/>trust_store, delegation/authorisation signers,<br/>expected identity, expected effect, revocation list"]
        TR["nti_domain.verify.verify_receipt"]
        CONF["nti-conformance<br/>(independent process)"]
        L1["Existing layers:<br/>issuer_trust, integrity, authority,<br/>effect_binding, authorization, replay"]
        L2["Receiver layers:<br/>delegation_signature, delegation, delegation_scope,<br/>identity, evidence, receiver_policy, authority_revocation"]
        OUT["final verdict PASS / FAIL / INCONCLUSIVE<br/>reliance ACCEPT_EVIDENCE_ONLY / HOLD / REFUSE<br/>evidence basis: synthetic / asserted / independently_verified"]
        BND --> RCV
        POL --> RCV
        RCV --> TR
        TR --> CONF
        TR --> L1
        RCV --> L2
        L1 --> OUT
        L2 --> OUT
    end

    KEYS -. "out-of-band key exchange (simulated locally)" .-> POL
```

## The eight separated concerns

| # | Concern | Where it lives | What it does **not** claim |
| --- | --- | --- | --- |
| 1 | Browser execution evidence | `synthetic_producer.py` → `nti.browser-evidence/1` (`session`, `task`, `events`, `content`) | Does not claim a real browser ran or Browserbase produced anything. |
| 2 | Evidence provenance | `provenance` block; copied into signed receipt `diagnostics.evidence.provenance` | `data_origin: synthetic`, `provider: none`; source authenticity is declared, not proven by a digest. |
| 3 | Content integrity | `digests.content_sha256`, `digests.events_sha256`; whole-evidence digest in receipt `observed_status.response_digest` | Integrity of bytes only. Recomputing a digest is not origin authentication. |
| 4 | Agent identity | `identity.json`; receipt `action.actor` and `action.signer_id`; receiver `identity` layer | Identity is checked against the receiver's pinned trust anchors and expected actor. |
| 5 | Delegated authority | signed `nti.delegation/2` + Ed25519 action authorisation; receipt references delegation id and effect digest; receiver delegation and authorization layers | A valid signature is not permission; expiry and revocation fail separately. |
| 6 | NTI receipt generation | `nti_adapter.build_receipt` → `nti_domain.receipts.build` → existing `nti_receipt.build_v4` | No second receipt format and no custom cryptography. |
| 7 | Independent receiver verification | `receiver.py` + `nti_domain.verify` + separate `nti-conformance` process + receiver layers | Does not read producer database, private keys or producer verdict. |
| 8 | Receiver reliance decisions | `receiver_policy.json` + report `reliance` and `evidence_basis` | A `PASS` is limited to the stated basis; it is not a statement of real-world truth or Browserbase origin. |

## Producer flow

1. `synthetic_producer.py` builds deterministic evidence with fixed timestamps
   and four synthetic events. Every evidence item carries `synthetic: true`.
2. `produce.py` creates three demonstration keys: planner (ML-DSA-87), browser
   runner (ML-DSA-87), approver (Ed25519). Private keys stay under `run/.../keys`
   with mode `0600`; only public halves are published.
3. The approver signs an action authorisation for `agent:browser-runner@...`,
   contract `browser:observe`, the exact task effect and the fixed validity
   window.
4. The planner signs an `nti.delegation/2` document that names the runner, the
   same scope and effect digest, the approval id and the expiry.
5. `nti_adapter.build_receipt` validates structure, recomputes content, event and
   evidence digests, checks that identity == delegation.delegate, task effect ==
   delegation expected effect and operation/contract are in scope, then calls
   the established receipt builder.
6. `transport.Bundle` wraps receipt + delegation + authorisation + evidence in
   `nti.evidence.bundle/1`. The envelope `bundle_id` is a content checksum, not
   a signature.

## Receipt shape (`nti.receipt.pq/4`)

| Receipt field | Source in this integration |
| --- | --- |
| `action.actor` | synthetic runner identity |
| `action.signer_id` | operator `org:nti-reference-harness` |
| `action.capability_id` | `browser:observe` (delegation contract) |
| `action.capability_token_ref` | `dlg-browserbase-synthetic-0001` |
| `action.payload_hash` | `sha256(canonical(task.effect))` |
| `decision` | `Allow` |
| `observed_status.reported_mode` | `policy_constant` |
| `observed_status.reason_code` | `executed` |
| `observed_status.source_id` | `synthetic:org:nti-reference-harness:browser-evidence` |
| `observed_status.response_digest` | `sha256(canonical(whole normalized evidence))` |
| `observed_status.recorded_at` | fixed instant, one second before/at issue |
| `diagnostics.evidence` | evidence id, digests, provenance, session/task id, event count |
| `diagnostics.authenticity` | explicit statement that signature/digest is not provider origin |
| `merkle_root` | existing /4 Merkle root over action, decision, observation, receipt identity |
| `signing_key_id` | `sha256:` over signing public key bytes |
| `signature` | ML-DSA-87 over canonical receipt body |

## Receiver verification layers

All layers are evaluated into one three-valued verdict (`PASS` < `INCONCLUSIVE`
< `FAIL`). The final verdict is the most severe layer. The receiver uses
`nti_domain.verify.Result` and `verify.Layer` so aggregation matches the rest of
the repository.

| Layer | Who computes it | Failure example |
| --- | --- | --- |
| `issuer_trust` | `nti_domain.trust` + receiver policy | receipt key not registered for issuer; key revoked before issue |
| `integrity` | `nti-conformance` | tampered signature or Merkle root |
| `authority` | `nti-conformance` | status claim does not stand |
| `effect_binding` | `nti_domain.verify` + receiver expected effect | receipt commits to a different effect than the receiver expected |
| `authorization` | `nti_domain.authorization` (ADR rule) | expired approval, wrong principal/action, forged signature |
| `replay` | `nti_domain.replay` (receiver-owned memory) | second delivery of the same receipt |
| `delegation_signature` | `nti_domain.delegation` + `nti-conformance` | unsigned or altered delegation |
| `delegation` | `nti_domain.delegation.bind_receipt` | receipt references another delegation |
| `delegation_scope` | `nti_domain.delegation.evaluate` | expired delegation, operation out of scope, effect mismatch |
| `identity` | `receiver.py` | valid receipt from an agent the receiver does not accept for this task |
| `evidence` | `receiver.py` | modified evidence digest, missing observation, missing synthetic/provenance labels |
| `receiver_policy` | `receiver.py` | capability/operation/effect differs from receiver expectations |
| `authority_revocation` | `receiver.py` | delegation or approval id withdrawn by receiver policy |

## Independence boundary

* `receiver.py` imports only standard library, `nti_conformance.canonical` and
  `nti_domain` modules. It does not import `nti_adapter`, `synthetic_producer`,
  `produce`, `make_receiver_policy` or `common`.
* The receiver reads the exported bundle, its own policy file and its own replay
  file. It does not read producer private keys or state.
* Signature, Merkle and canonical checks are delegated to `nti-conformance` in a
  separate process. The receiver does not re-implement cryptography.
* The receiver's expected actor/operator/effect live in
  `make_receiver_policy.py` and the policy file, not in the producer's evidence.
* A test copies only the bundle and policy into an empty temporary directory and
  runs the receiver there.

## Future Browserbase adapter insertion point

`browserbase_contract.py` defines `BrowserbaseEvidenceAdapter` (Protocol),
`BrowserbaseEvidenceRequest`, `UnavailableBrowserbaseAdapter`, and strict
validation for `data_origin: browserbase` evidence. A real adapter plugs in
between Browserbase responses and the normalized evidence schema; nothing
downstream (`nti_adapter`, receipt format, receiver, reliance) needs to change.
Today the adapter reports every live capability unsupported and raises
`BrowserbaseLiveAccessUnavailable`. See [`EVIDENCE-MAPPING.md`](EVIDENCE-MAPPING.md)
for the proposed field mapping and confirmed public interfaces.

## State labels

| State | In this architecture |
| --- | --- |
| **Implemented** | All files above, including the receiver layers and the fail-closed contract. |
| **Tested** | Producer determinism/frozen fixture, adapter reuse and validation, eight receiver cases, receiver independence, contract failure, hygiene. |
| **Synthetic** | All evidence, identity, delegation, approval and page content; fixed instants `2026-12-22`. |
| **Proposed** | Future Browserbase acquisition, session-log parsing, content extraction, error and pagination handling. |
| **Not yet validated** | Any live Browserbase response, credential flow, real session metadata/log shape, or provider-signed evidence. |
