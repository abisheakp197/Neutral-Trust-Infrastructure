# What was requested

## The finding, in their words

> The verifier checks that a receipt is well formed and correctly signed. It holds no independent
> reference to the effect that was authorised. A gate can therefore sign a receipt over a
> manipulated effect, and the verifier returns PASS, because there is nothing in its input that the
> manipulated effect could fail against.

With three invariants about what a PASS claiming *authorised execution* may say, including that a
deployment-level check (not a verifier check) has to establish the reference.

## Njaal's email, 2026-12-24

He reports REHT's first evaluation pass against NTI main `562bbe99` and nti-spec `c5a21f41`:
the conformance suite passes 79/79 and the ube-foundation Python tests 42/42. Those are their
results, not ours.

On the authorisation question, he reports that `--expected-payload-hash` works when supplied: a
receipt whose `payload_hash` differs from the supplied authorised digest fails, with both digests
named; tampered evidence fails; duplicate redemption is rejected in the v3 profile when the receiver
supplies anchor state; ML-DSA-87 verification is functional.

He adds two qualifications: the expected-digest comparison is opt-in, and without the input the same
divergence returns PASS without recording that the comparison did not happen; and the input is not
in the published `nti-conformance` 0.5.1 wheel, though it exists on source main while the released
changelog describes the verifier as unchanged.

His position is that an authorisation reference must be mandatory for a PASS that claims authorised
execution, and that a PASS issued without the comparison should say so.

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
| Effect-digest recomputation | **Yes, with a qualification**: every published value recomputes from file bytes; the canonical-effect rule stated in the six-vector fixture reproduces `595fed…` but not the observer values | `EFFECT-DIGEST.md` |
| Reciprocal test of their vectors | **Yes** — their bytes, vendored with provenance | `FIXTURES.md` |
| `--expected-payload-hash` when supplied | **Yes** — mismatch is FAIL/1 with both digests; malformed is INCONCLUSIVE/2 | `EXPECTED_RESULTS.md` §1 |
| Opt-in default and what a bare PASS says | **Yes, and qualified in the current output** — see `COVER-NOTE.md` §2; their observation matches `562bbe99`, not current `28041ba` | `EXPECTED_RESULTS.md` §2 |
| 0.5.1 wheel lacks the flag | **Yes** — 6 agree / 5 disagree; five refusals are exit 64 | `FIXTURES.md`, `REPRODUCTION.md` |
| Duplicate redemption in v3 with anchor state | **Acknowledged; not re-tested in this package** | not covered |

## Scope

This is a reproduction and a reply. It is not an endorsement, not an adoption by either side, and
not a claim about NTI beyond the surface tested. Their observer run of 2026-12-22 stands as archived
rather than accepted, which is their position and is repeated here.
