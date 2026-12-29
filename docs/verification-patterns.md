# Verification patterns

Four patterns that cover most first integrations, each with what it verifies, what
it costs, and what it does not prove. They are ordered from cheapest to strongest.
All four use the same verifier; the difference is who produces evidence and who
holds the keys.

## Pattern 1 — self-verification (one organisation)

**Shape.** The producer signs a receipt and verifies it before acting on it.

```bash
nti-conformance --receipt receipt.json --public-key issuer.pub --json
```

**What it establishes.** The receipt is internally consistent: canonical form,
root, signature, status freshness, authorization report. It catches producer bugs —
a wrong leaf order, a stale status read, a receipt signed by the wrong key — before
the evidence leaves the building.

**What it does not establish.** Anything about another party. Trusting your own
verification is exactly the case NTI exists for: a producer's verification result is
not evidence a receiver should rely on.

**Use when.** Building the pipeline, or as a pre-flight check in CI.

## Pattern 2 — transfer and independent verification (two organisations)

**Shape.** Organisation A signs; organisation B verifies with its own pinned key,
its own freshness window and its own authority scope.

```bash
# B, not A
nti-conformance --receipt receipt.json --public-key pinned/issuer.pub \
  --signer-key-id "$(jq -r .signing_key_id receipt.json)" \
  --max-status-age 300 --json
```

**What it establishes.** The bytes are the ones A signed, and the status question
is answered at B's instant. If A's payload was edited in transit, `FAIL` on
`integrity`. If A's status read is too old for B, `INCONCLUSIVE` + `STALE`.

**What it does not establish.** That B should act. That is
`nti_conformance.reliance.decide`: B's trust store, B's policy, B's record.

**Use when.** A sends evidence to B as part of a delivery, an invoice, a handover
or a compliance report.

**The rule that makes this pattern work.** B never reads A's verification output as
an input. A's output is a claim about A's own file; B's verifier runs on the bytes.

## Pattern 3 — status witness (three parties)

**Shape.** A's receipt records a status read. The status source C signs its own
answer (`nti.status-response/1`). B verifies the receipt and the answer, and
compares.

```bash
nti-conformance --receipt receipt.json --public-key issuer.pub \
  --status-evidence response.json --status-evidence-key registry.pub \
  --status-source registry:example-lab:authority --json
```

**What it establishes.** C said this about A's decision, and the report says so:
`authority_evidence: status_source`. A correctly signed answer from a source B does
not accept is `FAIL` (`status_source` mismatch), not a pass with a complaint.

**What it does not establish.** That C is honest, only that C said it. A status
source is a trusted party in this pattern.

**Use when.** The receiver cannot treat the producer as a reliable narrator of its
own authority state — the normal case for a revocation check.

**Variants.** Without C in the loop the same receipt answers from
`issuer_account`: root-bound, unedited, and still A's account. A receiver that
needs C sets `status_evidence.require_source_signature: true` in its policy and
gets a `HOLD` instead of an acceptance when C is missing.

## Pattern 4 — anchored evidence (four parties, or three and a log)

**Shape.** A receipt is anchored into an append-only log with an accepted-log
policy on the receiver side, and an inclusion proof is supplied.

```bash
nti-conformance --receipt r3.json --public-key issuer.pub \
  --trust-store accepted-logs.json --anchor-state anchor-state.json \
  --mode high-assurance --json
```

**What it establishes.** The receipt existed at a given tree size in a log the
receiver accepts, with a checkpoint signed by a key the receiver pinned. Two heads
at one size, a second redemption, or the same `jti` in two logs is `FAIL`.

**What it does not establish.** That the log operator is honest about *when*. It
establishes consistency, not chronology of the real world.

**Use when.** Evidence has to be provably pre-existing — disputes, regulated
delivery, anything where "you could have backdated this" is the objection.

**Cost.** A log operator, a checkpoint key, and an accepted-log policy.
`--mode high-assurance` changes two answers: a receipt with no anchor is
`INCONCLUSIVE` instead of a note, and invoking the mode without `--trust-store` is a
usage error (exit 64) rather than a verdict, because without an accepted-log policy
nothing can be attributed to an operator the receiver chose.

## Choosing a pattern

| If the question is… | pattern |
| :--- | :--- |
| "is my producer correct?" | 1 |
| "what did you send me, and was it intact?" | 2 |
| "was this authority live when you acted?" | 3 |
| "can you prove this existed before the dispute?" | 4 |

Each pattern is additive: 3 and 4 include 2, and 2 includes 1. None of them
establishes that the action described happened in the world, and none of them
replaces an authorization decision.
