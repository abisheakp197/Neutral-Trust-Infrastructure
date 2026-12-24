# Solara & Associates — VAID and NTI: what carries, what does not

Participant: Solara & Associates (Dmitry Sorokin). VAID is Synthera's Verified Agent Identity
Document, published as `vaid-mint` on crates.io, PyPI and npm: an Ed25519 signature over a
canonical document, in a delegation chain where each link may narrow but not widen the scope of
the one above it.

**Scope note.** I did not install or run `vaid-mint`, and no VAID badge in this directory was
produced by their tooling. The attestation here is written to the shape their documentation
describes and is labelled as such in the artefact itself
(`"note": "... not produced by VAID tooling"`). Nothing below is a statement that VAID adopted
NTI, or that NTI endorses VAID.

## 1. The boundary, measured

VAID signs with Ed25519. NTI receipts are ML-DSA-87. Both facts are in the code, and the
consequence for a receiver is sharper than "different algorithms":

```console
$ .venv/bin/python reports/participant-evaluations/vaid/ed25519_receipt.py
receipt signature alg  Ed25519
public key (32 bytes)  d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737

nti_receipt.verify (library, Ed25519)                    PASS
  signature key id                                       vaid:sha256:10ba682c8ad13513971e8b56881aab8bd702bb807796eca81932c735a94d6e6d
nti-conformance --receipt (Ed25519 public key): FAIL: nti.receipt.pq/4 decision=Allow (exit 1)
  integrity: FAIL
  FAIL algorithm Ed25519 is not admitted by nti.receipt.pq/4: that rule set admits ML-DSA-87, ML-DSA-65, ML-DSA-44. A classical signature over a document that names a post-quantum rule set is a different claim, not a weaker pass: use the classical profile if that is what the producer signs
nti-conformance --receipt (classical profile): PASS: nti.receipt.ed25519/1 decision=Allow (exit 0)
  integrity: PASS
  authority: PASS
nti-conformance --alg Ed25519 (raw signature): PASS Ed25519 signature verifies (exit 0)
```

The three answers are now one answer with three parts, and the parts do not contradict each
other:

| Question | Answer |
| --- | --- |
| Can NTI's receipt library mint and verify an Ed25519 receipt? | **Yes.** `nti_algorithms.registry()` lists Ed25519 as `implemented`; `nti_receipt.verify` returns clean. |
| Can the conformance verifier check an Ed25519 signature? | **Yes.** `--alg Ed25519` verifies a raw signature, and a receipt under `nti.receipt.ed25519/1` passes. |
| Can it pass an Ed25519 receipt that *claims* `nti.receipt.pq/4`? | **No, and it says why.** FAIL: the rule set admits ML-DSA only. |

The third row is the one that used to be an INCONCLUSIVE. A classical signature over a document
that names a post-quantum schema is not a weaker pass and not an unknown: it is a document that
breaks the rule set it names. The answer is FAIL, with the alternative named in the message.

**Correction, this revision.** Earlier versions of this report recorded INCONCLUSIVE for row 2
and exit 64 for row 3. Both were real at the time and are now fixed: Ed25519 is registered in the
verifier, and `nti.receipt.ed25519/1` exists as the classical profile a VAID-shaped producer can
name instead of a `.pq` schema. The `--alg Ed25519` line also failed in the first run of this
revision for a reason worth recording: the demo passed the pretty-printed file as `--message`,
while the signature covered canonical bytes. That was a defect in the demo, not in the verifier,
and it is fixed by writing the signed bytes to `ed25519-attestation.canonical`.

## 2. Mapping the two models

Read from VAID's published description; if a row is wrong, the correction is worth more than the
agreement.

| VAID concept | NTI counterpart | Difference that matters |
| --- | --- | --- |
| Badge: signed document naming who may do what | Receipt: signed record of one action | Badge is prospective authority; receipt is retrospective evidence. NTI `/5` carries an `authority` object, which is the closest thing to a badge it has |
| Delegation chain, each link may narrow scope | `authority.scope`, `approved_effect_digest` in `/5` | NTI has one authority object per receipt; it does not carry the chain. A receiver cannot check attenuation from the receipt alone |
| Attenuation is structural (child ⊆ parent) | Not checked. `scope` is an opaque object the verifier does not interpret | This is a real gap: NTI cannot tell a narrowed scope from a widened one |
| Revocation status of a badge | `observed_status` / `receiver_observation` fields, `revoked_at` | NTI records what the gate read at signing time; it does not resolve status itself, and (measured in `../emilia/`) it does not compare the status with the decision |
| Ed25519 signature over canonical JSON | ML-DSA-87 signature over canonical JSON | Same canonicalisation rule (sorted keys, `(',',':')`, UTF-8, `ensure_ascii=false`); different algorithm, different key sizes (32 vs 2592 bytes), different verification path |

The canonicalisation agreement is worth confirming early: if VAID's canonical JSON differs from
NTI's in any respect (number formatting, unicode escaping, key ordering), signatures cannot
cross-check even in principle, and that is cheaper to find now than after a mapping document.

## 3. Two ways to make them work together, and what each costs

**Option 1 — NTI receipt stays ML-DSA-87, VAID evidence is bound by digest.** The receipt's
`action.capability_token_ref` names the badge, and `action.payload_hash` is the digest of the badge
canonicalised the same way. The receiver verifies the receipt with `nti-conformance`, and checks
the VAID signature with VAID's own tooling, then compares the digest. This is what
`vectors/ed25519-receipt.json` and `vectors/ed25519-attestation.json` demonstrate end to end,
signed with a throwaway seed.

- Cost: two verifications, and the receipt's PASS says nothing about the badge. The binding is
  the digest comparison, which the receiver must do.
- Benefit: no change to NTI's algorithm set, no weakening of the post-quantum claim, and it works
  today with the released verifier.

**Option 2 — add Ed25519 to the conformance verifier's algorithm set.** The receipt schema
already allows `signature.alg`, and the library already implements the signer.

- Cost: it changes what an NTI PASS means. A receipt signed with a classical algorithm would
  PASS the same verifier that is advertised as post-quantum, and a reader could not tell which
  they held without reading the algorithm field. That needs to be a stated verifier policy
  (accepted algorithms, and what a mixed deployment claims), not a quiet widening.
- Benefit: one tool, one verdict, and Ed25519 is what most agent identity stacks already use.

My preference is option 1 for the protocol and option 2 only under an explicit policy statement,
because the failure mode to avoid is a receiver believing "post-quantum" while holding an
Ed25519 signature that happened to verify.

## 4. What I would ask VAID to check, reciprocally

1. **Canonicalisation.** Run VAID's canonicaliser and NTI's over the same document
   (`vectors/ed25519-attestation.json` without its signature) and compare digests byte for byte.
   A difference here invalidates every binding built on it.
2. **Attenuation.** Take `vectors/ed25519-attestation.json` (`scope: ["reports:read"]`,
   `parent_scope: ["reports:read","reports:write"]`) and a widened variant
   (`scope: ["reports:read","reports:admin"]`). Does VAID's verifier refuse the second? NTI cannot,
   which is the row above worth fixing on one side or the other.
3. **Revocation.** A badge revoked before the receipt's `issued_at`: does VAID's verifier and
   NTI's verifier agree on the case? `../emilia/` shows NTI's answer today is that neither the
   status nor the timing is checked by the verifier.
4. **The one question that decides the integration.** Would VAID accept an ML-DSA-87 receipt as
   the *record* of a badge-backed action, with the badge bound by digest — or does VAID require
   the record to be signed with the badge's own key?

## 5. Files

| Path | What it is |
| --- | --- |
| `ed25519_receipt.py` | builds the Ed25519 receipt and asks all three verifiers |
| `vectors/ed25519-receipt.json` | the receipt (`nti.receipt.pq/4`, `signature.alg: Ed25519`) |
| `vectors/ed25519-attestation.json` | the VAID-shaped attestation, signed |
| `vectors/ed25519.pub` | 32-byte test public key (seed `11…11`, never trust) |
| `RESPONSE.md` | the reply, ready to send |
