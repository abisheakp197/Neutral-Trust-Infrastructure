# Mapping, and the boundaries NTI does not cross

## 1. Creduent → NTI, field by field

| Creduent (`creduent.json`, RFC 8785) | NTI (`nti.receipt.pq/7`, or `nti.receipt.ed25519/1`) | Note |
| :--- | :--- | :--- |
| `issuer` / subject identity | `signer_identity`, keyed by `signing_key_id` | NTI binds a key to a signer; it does not bind an identity to a DNS name |
| `creduent://` identity URI | no counterpart | see §3.1 |
| `_creduent.{domain}` DNS TXT binding | no counterpart | see §3.1 |
| Ed25519 signature, Base64 | `signature.alg` + hex, `nti.receipt.ed25519/1` | base64 vs hex is encoding; the profile name is the substantive difference |
| signed bytes = RFC 8785 canonical form | `demo-rfc8785-ed25519` canonicalises identically; `nti.receipt.pq/*` uses sorted keys | the two forms agree unless a non-integer number is present |
| attestation registry, `level: revoked` / `410 Gone` | `authority.revocation_ref` + a signed authority-state snapshot; `revocation_status` | Creduent's registry resolves status; NTI reads a signed statement the caller supplies as a file or fetches with `--authority-state-url`. It does not resolve the Creduent registry, and a fetch is transport, not a second verifier |
| delegation, if any | `delegation` array, `nti.delegation/1`, narrowing checked by `delegation_validity` | not tested against a Creduent chain |

## 2. Signature and delegation boundaries

| Boundary | Creduent | NTI |
| :--- | :--- | :--- |
| What is signed | a standing identity document | one receipt for one action |
| What the signature asserts | this document is this issuer's | this record is this signer's |
| Where authority lives | the document's claims | a separate `authority` object, plus the `delegation` chain |
| Attenuation | not part of the identity document | checked structurally by `delegation_validity` |
| Revocation | registry lookup | signed snapshot, no lookup |

The practical consequence: an NTI receipt can carry the *digest* of a Creduent document in its
authority object, and a receiver who has the document can check the binding. What NTI will never do
is resolve `_creduent.{domain}` itself — that is a network and trust-anchor decision, not a
verification step, and putting it inside the verifier would make verification non-deterministic.

## 3. Boundaries that are not implemented

### 3.1 DNS binding

NTI has no DNS resolution and no domain-to-key binding. A DNS TXT record is a trust anchor that can
change between verification runs; the verifier is deliberately a pure function of bytes. If
Creduent's DNS binding is to be used with NTI, the resolution has to happen in the caller, and the
resolved key has to be handed to the verifier as the expected key (`--public-key`,
`--signer-key-id`). That is already possible; it is not a feature request.

### 3.2 RFC 9421 HTTP message signatures

RFC 9421 signs HTTP messages (method, target, headers) with a `Signature-Input`/`Signature` pair and
a `tag`. NTI verifies **receipts**, not HTTP messages. Nothing in this repository parses
`Signature-Input`, and no NTI dimension reads a header.

Where they compose, and where they do not:

| Composition | Works? | Why |
| :--- | :--- | :--- |
| RFC 9421 on the transport, an NTI receipt in the body | **Yes**, as two independent signatures | neither verifier needs to know about the other; the receipt is just bytes in a signed message |
| RFC 9421 signature *as* the receipt signature | **No** | an RFC 9421 signature covers message components; a receipt signature covers the canonical body. Different preimages |
| One verification result for both | **No** | counting them as one claim would merge a transport assertion with an evidence assertion |

If Creduent's plan is to use RFC 9421 to protect the transport and NTI to protect the record, that
is two signatures and should be reported as two. That is the recommendation.

## 4. Cross-implementation, with VAID

Not run. `vaid-mint` and any Creduent SDK are absent from this environment. What can be said
without running anything: all three formats sign a canonical JSON document with a signature whose
preimage is fully specified, so a three-way test is a matter of producing one document and signing
it three ways. The two things that would break it are (a) canonicalisation differences — measurable
today with the `jcs` and `rfc8785` oracles — and (b) key-identifier conventions (`sha256:`
prefixes, base64 vs hex). Neither needs tooling from either participant to specify; both need it to test.
