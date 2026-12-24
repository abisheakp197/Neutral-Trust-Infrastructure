# What was requested

## The finding, in their words

> The verifier checks that a receipt is well formed and correctly signed. It holds no independent
> reference to the effect that was authorised. A gate can therefore sign a receipt over a
> manipulated effect, and the verifier returns PASS, because there is nothing in its input that the
> manipulated effect could fail against.

With three invariants about what a PASS claiming *authorised execution* may say, including that a
deployment-level check (not a verifier check) has to establish the reference.

## What they asked us to do

1. Reproduce the finding against our own verifier, honestly.
2. Say which parts we accept, which we refuse, and where the fix belongs.
3. **Answer whether the published effect digests can be independently recomputed** from the rule
   stated in their fixture.

## Status

| Ask | Status | Where |
| :--- | :--- | :--- |
| Reproduction | **Yes** — 11 cases, 11 agree, 0 disagree | `EXPECTED_RESULTS.md` §1 |
| Accept / refuse / where the fix belongs | **Yes** — three separable parts, one refused | `LIMITATIONS.md` §2 |
| Effect-digest recomputation | **Yes, and it closed**: the values are recomputable under a different rule than the one stated | `EFFECT-DIGEST.md` |
| Reciprocal test of their vectors | **Yes** — their bytes, vendored with provenance | `FIXTURES.md` |

## Scope

This is a reproduction and a reply. It is not an endorsement, not an adoption by either side, and
not a claim about NTI beyond the surface tested. Their observer run of 2026-12-22 stands as archived
rather than accepted, which is their position and is repeated here.
