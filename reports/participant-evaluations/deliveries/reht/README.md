# REHT — reproduction of the #161 finding, and one digest question answered

Prepared 2026-12-24 for Njal Gaute Soll (spelled "Solland" in this repository's earlier notes).
Nothing here has been sent.

Two things are in this package: a reproduction of the #161 finding against the current verifier,
and the answer to the question Njal raised about whether the published effect digests can be
recomputed. The second one is now answered — every published value is recomputable, but the bundle
states two different rules for "effect digest" and the 2026-12-22 observer run uses the one stated
in its code rather than the one stated in the earlier six-vector fixture.

## Read in this order

1. `COVER-NOTE.md` — a draft reply to Njal, point by point, if this package leaves the machine.
2. `HANDOFF.md` — pinned to the pushed commit, with the c2 JSON fields and reproduction commands.
3. `REQUEST.md` — the finding, the three invariants, Njal's 2026-12-24 email, and the digest question.
4. `EFFECT-DIGEST.md` — **the answer to the digest question**, with the exact cause.
5. `RUN.md` — five commands, including the JSON regression check.
6. `EXPECTED_RESULTS.md` — the 11-case matrix, the opt-in warning, the JSON label, and the digest recomputation.
7. `transcripts/c2-json.txt` — the exact current-tree `--json` run for c2.
8. `LIMITATIONS.md` — what stands, what is overtaken, and what a verifier cannot reach.

## The two headlines

**The finding reproduces.** `njal-c2-signed-over-mutation.json` — a gate signing a receipt over an
effect it was not authorised to produce — returns `PASS`/exit 0 under the default invocation, and
`INCONCLUSIVE`/exit 2 under `--require-authorized-execution`:

```
not_established authority_validity: the receipt carries no authority object: nothing states who authorised the effect
```

So the verifier holds no independent reference *unless asked*, and when asked it will not say PASS.
Invariant 2 of their document is conceded, not resolved.

**The digest question is answered.** `47264b3c…` is the SHA-256 of the case file's own bytes, not of
the canonicalised effect object. The six-vector fixture states the canonical-effect rule and its
`595fed…` reproduces under it; applying that rule to these cases gives `c517dc8b…`, which is why a
stranger could not reproduce `47264b3c…`. Both facts are measured. `recompute.py` prints them side by
side.
