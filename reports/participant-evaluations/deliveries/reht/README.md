# REHT — reproduction of the #161 finding, and one digest question answered

Prepared 2026-12-15 for Njal Gaute Soll (spelled "Solland" in this repository's earlier notes).
Nothing here has been sent.

Two things are in this package: a reproduction of the #161 finding against the current verifier,
and the answer to the question Njal raised about whether the published effect digests can be
recomputed. The second one is now answered — the published values are recomputable, but by a
different rule than the one the fixture states.

## Read in this order

1. `REQUEST.md` — the finding, the three invariants, and the digest question.
2. `EFFECT-DIGEST.md` — **the answer to the digest question**, with the exact cause.
3. `RUN.md` — three commands.
4. `EXPECTED_RESULTS.md` — the 11-case matrix and the digest recomputation.
5. `LIMITATIONS.md` — what stands, what is overtaken, and what a verifier cannot reach.

## The two headlines

**The finding reproduces.** `njal-c2-signed-over-mutation.json` — a gate signing a receipt over an
effect it was not authorised to produce — returns `PASS`/exit 0 under the default invocation, and
`INCONCLUSIVE`/exit 2 under `--require-authorized-execution`:

```
not_established authority_validity: the receipt carries no authority object: nothing states who authorised the effect
```

So the verifier holds no independent reference *unless asked*, and when asked it will not say PASS.
Invariant 2 of their document is conceded, not resolved.

**The digest question is closed.** `47264b3c…` is the SHA-256 of the case file's own bytes, not of
the canonicalised effect object. Following the rule stated in their fixture produces `c517dc8b…`,
which is why a stranger could not reproduce it. `recompute.py` prints both, side by side.
