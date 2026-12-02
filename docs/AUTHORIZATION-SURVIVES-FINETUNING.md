# Authorization survives fine-tuning

**Status:** Position note
**Audience:** teams deploying open-weight models in commercial products
**Related:** `examples/deny_and_verify.sh`, `docs/NTI-EU-AI-ACT-MAPPING.md`

---

An open-weight model released for commercial fine-tuning is a good thing for
everyone building with it. It is also a clear statement about where safety
behaviour lives: in weights that the deployer is invited to modify.

That has one consequence worth stating plainly.

## What a fine-tune can remove

| Property | Where it lives | Removed by fine-tuning |
| --- | --- | --- |
| Refusing a request | weights | yes |
| Caution around tool calls | weights | yes |
| Obeying the system prompt | weights | yes |
| A granted capability | outside the model | **no** |

The first three are alignment. They are real, they are valuable, and they are
editable by design — that is what "fine-tune it and build it into your
commercial products" means.

The fourth is authorization. If the grant is held by a component the model
cannot reach, no amount of fine-tuning, prompt injection, or jailbreak mints a
new one. The model can still choose *among* its permitted actions, badly or
maliciously. It cannot enlarge the set.

## What "outside" has to mean

The word is doing a lot of work, so it should be pinned down:

1. **The decision happens before execution**, not as a post-hoc filter on output.
2. **Deny is the default.** No capability, no action; the grant is explicit.
3. **The grant is signed**, and the signature is checked against a key the
   executor pinned — not a key the request carries.
4. **Every decision leaves a receipt** that a third party can verify with only
   the issuer's public key, so "it was allowed" is checkable rather than
   asserted.

If any of those four is missing, the boundary is advisory and a fine-tune can
route around it.

## What this does not do

- It does not make a bad model good. A model that is willing to do harm within
  its permissions will still do it.
- It does not stop prompt injection. It caps what an injection can reach.
- It does not replace evaluation. Capability scope and model quality are
  separate questions, and this note only addresses the first.

## The demonstration

`examples/deny_and_verify.sh` runs the whole property end to end: an agent
holding one capability asks for another, the engine denies outside the model, a
receipt is signed with ML-DSA-87 over an RFC 6962 Merkle root, a third party
verifies it with only the public key, and an attempt to edit the denial into an
allow fails.

The denial is not in the weights. It is in a signature.
