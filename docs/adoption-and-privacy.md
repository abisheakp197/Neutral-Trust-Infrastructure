# Adoption and privacy

Two questions a receiving organisation asks before piloting NTI, in the order they
usually ask them: *what does this expose about us?* and *what does it cost to
adopt?* This document answers both, and states what NTI does **not** protect.

## 1. What a receipt exposes by construction

A receipt is a signed statement that survives leaving your organisation. Assume
everything in it will be read by the party you send it to, by anyone they forward
it to, and by anyone who obtains the file. NTI is designed to be transferable, so
"it leaked" is the normal case, not the incident.

| Field group | What it reveals | Mitigation available today |
| :--- | :--- | :--- |
| `signing_key_id`, `signer_id` | which key, and often which operator, made the statement | `signer_id` may be an opaque handle; a key id is a public identifier by design |
| `issued_at`, `recorded_at`, `observed_at` | working hours, time zone, request cadence | none inside the format; coarsen at the source if you must |
| `decision`, `action`, `capability` | what kind of thing you do, and who authorised it | use capability names, not resource identifiers |
| `observed_status` | that you queried a status source, and what it said | the six status states are in the revision-2 plan §4; stripping is **not implemented** |
| `receiver_observation` | what the receiver saw, and roughly when | written by the party sending it; sign only what you are content to disclose |
| Merkle leaves | the number and shape of leaves | leaf count leaks structure, not content |
| Anchor slot (`/3`) | which log a receipt was anchored into | an accepted-log policy is a receiver input, not a secret |

Two properties that are *not* enforced and must be treated as risks:

* **Linkability.** Two receipts from the same issuer share a `signing_key_id`, so a
  reader can link them without any cryptographic break. A per-receipt key would
  remove that link and destroy the identity pinning that makes the receipt useful;
  that is a genuine trade-off, not an oversight.
* **Cross-log correlation.** If two organisations anchor into the same log, the
  log operator can correlate that a receipt exists at a given tree size, even
  without content. Inclusion proofs do not hide existence.

## 2. What NTI does not protect

* **Content confidentiality.** A receipt is signed JSON. It is not encrypted and
  there is no key distribution story. If confidentiality is required, encrypt the
  envelope outside NTI and send the receipt inside it.
* **Metadata privacy at the transport layer.** Who sent what to whom is visible to
  whatever carries the bundle.
* **The truth of the statement.** A receipt records a claim by an issuer. It does
  not observe the world. `authority_evidence: issuer_account` means the issuer's
  account of a status read — the issuer is the party being examined.
* **Right to erasure.** A receipt that has been transferred cannot be recalled.
  Anchoring makes that stronger: an anchored receipt that is later withdrawn is
  *disclosed as withdrawn*, not removed.

## 3. Retention and revocation in practice

| Question | The honest answer |
| :--- | :--- |
| How long should a receiver keep a receipt? | Long enough to answer the audit question it was collected for. NTI sets no retention period; the receiver's policy does. |
| What happens when a signer is compromised? | Its authority is withdrawn in the status source; receipts issued after the effective time are `FAIL` when the status is checked, and earlier receipts are `PASS` with a status that records the withdrawal time. The receipt itself is unchanged. |
| Can a receipt be un-sent? | No. Minimise what you put in one, and disclose deliberately. |
| Does anchoring create a permanent public record? | If the log is public, yes: a commitment and its existence. Content stays in the receipt, which you control. |
| What does a `HOLD` imply for privacy? | Nothing stronger than "a decision has not been formed". It names an owner, a condition and a deadline inside the receiving organisation; it is not a public status. |

## 4. Adoption cost, realistically

The technical surface is one CLI and one library. The organisational surface is
larger, and it is what usually decides a pilot:

| Work item | Who owns it | Typical shape |
| :--- | :--- | :--- |
| Decide what event to evidence | product and security | one event, not "all AI activity" |
| Produce the evidence | the application team | a signed receipt at a boundary you already have |
| Pin a key | the receiving organisation | procurement plus a key-management decision |
| Define authority scope | the receiving organisation | `nti.trust.issuers/1`: which issuer, which capabilities |
| Decide whether `issuer_account` is enough | the receiving organisation | `status_evidence.require_source_signature` |
| Run a receiver | platform team | the verifier plus a store for decision records |
| Write down the operational assumptions | both | clocks, retention, who answers a `HOLD` |

Two of those rows — key pinning and authority scope — are the ones that need a
second organisation to participate. A single-organisation pilot can do everything
else, but it cannot demonstrate cross-organisational verification, and should not
be described as if it did.

## 5. What "adoption" means here

Following `ADOPTERS.md`, an adoption is a real workflow an organisation operates,
with a publicly verifiable artefact and written permission to be listed. An
evaluation, a reproduction, a registration and an integration are all weaker
claims and are recorded separately.

A pilot that works and is not published is still a pilot. The honest description
of it is "an internal pilot with NTI evidence", not "adoption", and the
distinction matters when a third party relies on it.

## 6. Privacy checklist for a first integration

- [ ] List every field your receipt will carry, and who will read it.
- [ ] Replace resource identifiers with capability names wherever a name is enough.
- [ ] Confirm the `signer_id` you emit is one you are content to disclose.
- [ ] Decide whether the receiving organisation may forward the receipt onward.
- [ ] Decide whether the receipt may be anchored, and in a public or private log.
- [ ] Agree a retention period with the receiver, in writing.
- [ ] State in the evidence bundle what the receipt does *not* prove.
