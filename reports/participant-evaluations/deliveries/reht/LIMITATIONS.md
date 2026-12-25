# Limitations and non-claims

## 1. What stands in their finding

Invariant 2 stands. The reference to what was authorised is opt-in: without
`--require-authorized-execution`, a receipt with no authority object returns `PASS`. With it, it
returns `INCONCLUSIVE`. A receiver who does not pass the flag gets the weaker answer, and the
receipt's own bytes cannot tell them apart from one that does.

## 2. What we refuse, and why

Invariant 3 — the assertion that a deployment must hold the reference — is not something a verifier
can absorb. The verifier is a pure function of bytes; a reference to "the effect that was really
authorised" is a lookup into a system the verifier does not have. Putting it inside would make
verification non-deterministic and would move the claim from "these bytes are consistent" to "this
deployment is honest". We refuse that part and say so rather than half-implementing it.

## 3. What is overtaken

Their finding was measured against a build where a classical signature under a `.pq` schema was
`INCONCLUSIVE` and exit 64 appeared on some paths. Both changed in 0.6.0: a classical signature
under a post-quantum rule set is now `FAIL` (a contradiction, not an absence), and the exit-64 paths
are gone. None of the eleven matrix rows moved, because none of the fixtures is classical.

## 4. Open items

- **Issue #161 is still open.** The current source makes the authoriser-bound reference available
  and labels a missing comparison in both text and JSON (`transcripts/c2-json.txt`), but the
  reference remains opt-in. A receipt with no authority
  object still returns `PASS` unless the caller asks for more or supplies a reference. This package
  does not close the issue and does not claim the released verifier has the current-source behavior.
- **The PyPI wheel is still not the tagged code.** A published artefact cannot be rewritten; the fix
  is a new release. Until then, anyone pinning `0.5.1` gets a different verifier than the repository,
  and the released verifier does not emit the JSON authorization fields.
- **Duplicate redemption was not re-tested.** The v3 duplicate-redemption result is REHT's
  observation and is preserved as theirs; this package does not claim it was reproduced or fixed.
- **Their observer run is not adjudicated.** The digest question is answered in `EFFECT-DIGEST.md`;
  what the digest *should* cover is their design decision.
- **No claim about their implementation.** We did not run it. Their bytes are the input; their code
  is not on this machine.

## 5. Non-claims

- Not an endorsement, not an adoption, not a certification.
- Not a statement that NTI now answers "was this authorised?" in general. It answers it *when given
  an authority object and asked*, which is a smaller and more precise claim.
