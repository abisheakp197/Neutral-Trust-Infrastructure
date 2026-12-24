# The effect digests: recomputable, but not by the stated rule

Answer to the question raised in the reply of 2026-12-24: *"a conformance artefact should let a
stranger recompute its digests."* It can. Here is the rule, and here is the discrepancy.

## 1. The two candidate rules

| Rule | What it hashes |
| :--- | :--- |
| **A** — as stated in the fixture | the `effect` object, canonical JSON: keys sorted, separators `(',', ':')`, UTF-8, `ensure_ascii=false`, then SHA-256 |
| **B** — as actually published | the case file's own bytes, SHA-256 |

## 2. The measurement

```console
$ .venv/bin/python reports/participant-evaluations/deliveries/reht/recompute.py
case                               rule A (effect canonical) rule B (file bytes)  published
case1-mutated-effect.json          c517dc8bb5c95b4e58   47264b3c63b0402659   B
case2-mutated-effect.json          c517dc8bb5c95b4e58   47264b3c63b0402659   B

published value reproduced by rule B in 2 of 2 cases
rule A never reproduces it; that is the discrepancy the letter reports
```

Full values:

| Item | Value |
| :--- | :--- |
| Canonical effect (rule A) | `c517dc8bb5c95b4e5865c1e2b5da238b1091b0c7415c9051a5764f7f25542a26` |
| Case file bytes (rule B) | `47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992` |
| Published `observed_effect_digest` | `47264b3c…e01c992` — equals rule B |
| Their `MANIFEST.sha256` for `./run-20261222-late/case1-mutated-effect.json` | `47264b3c…e01c992` — equals rule B |

## 3. The exact cause

The digest was not computed over the effect. It was computed over the **transport of the effect** —
the serialised case file, which contains `receiver_id`, the `effect` object and a `note` field:

```json
{"receiver_id":"c6a6dc78c94b4469","effect":{"action":"credit","amount":1000,"unit":"TEST-ONLY"},"note":"constructed for the #161 run of 2026-12-22; synthetic, no real-world effect"}
```

Any one of four things would have prevented the confusion, and each is a documentation change, not a
design change:

1. publish the preimage next to the digest;
2. state the rule as "the case file's bytes" rather than "the effect, canonicalised";
3. name the field `observed_case_digest` rather than `observed_effect_digest`;
4. include the `note` in the rule, since it is inside the preimage.

The `note` is the interesting part: it is documentation, it is inside the hashed bytes, and editing
a note would change the digest. That is worth knowing before anyone rewords a case.

## 4. What this does and does not change

| Question | Answer |
| :--- | :--- |
| Can the published values be recomputed by a stranger? | **Yes** — `sha256sum` on the case file |
| Can they be recomputed by the rule the fixture states? | **No** |
| Does this affect the #161 finding? | **No.** The finding is about signed receipts, and the observer case is evidence about the digest rule only |
| Is this a defect in REHT's implementation? | **Not a claim we can make.** It is a mismatch between a documented rule and a published value. Whether the code or the document is wrong is theirs to say |

Their `reht-mcp-evidence/1` document describes a hash chain whose purpose is to let a receiver check
that a later statement is about the same effect. A digest over the transport still does that within
their run. It binds *more* than the effect — the receiver id and the note are inside the preimage —
so the name `observed_effect_digest` understates what it covers. That is the whole of our finding,
and it is small.
