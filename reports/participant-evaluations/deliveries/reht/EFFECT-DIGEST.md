# The effect digests: recomputable, but not by one rule

Answer to the question raised in the reply of 2026-12-24: *"a conformance artefact should let a
stranger recompute its digests."* Each published value can be recomputed. What cannot be done is to
recompute all of them with one rule, because the bundle states two different rules for what an
"effect digest" is, in two different artifacts.

## 1. The two rules, and where each is stated

| Rule | What it hashes | Where it is stated |
| :--- | :--- | :--- |
| **A** — canonical effect | the `effect` object, canonical JSON: keys sorted, separators `(',', ':')`, UTF-8, `ensure_ascii=false`, then SHA-256 | `inputs/reht-six-vectors.fixture.json`: `"effect_digest":"sha256 hex of canonical JSON: keys sorted, separators (',',':'), UTF-8, ensure_ascii=false"` |
| **B** — exact file bytes | the case file as stored, SHA-256 | `run-20261222-late/observer.py`: comment `# Njål's pins, SHA-256 over the exact file bytes`, implemented by `sha256_file` |

Both are the fixture's own words; they are not the same rule, and they are not in the same file.

Rule A is not hypothetical. Applied to the six-vector fixture's
`{"action":"pay","amount":10,"recipient":"a"}`, it produces
`595fed117dd510e0bf2206473cef44c8db6d19919ebe9002a8de88967bf1b0f1` — exactly the
`authorized_effect_digest` and `permit.effect_digest` recorded in that fixture.

## 2. The measurement

Exact output of `recompute.py` on 2026-12-24, Python 3.13.15:

```console
$ .venv/bin/python reports/participant-evaluations/reht/recompute.py
case                                   rule A (canonical effect)  rule B (file bytes)  role
case1-mutated-effect.json              c517dc8bb5c95b4e5865c1e2   47264b3c63b04026596a -
case2-mutated-effect.json              c517dc8bb5c95b4e5865c1e2   47264b3c63b04026596a -
case2-authorised-baseline-effect.json  a036dc97d53765bdbf99a1b8   f88aab6781002fe3314f authorizer-bound

observed_effect_digest (case3)     47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992
authorizer-bound digest            f88aab6781002fe3314f232141b32e40dfdbf890058860e545607a3c7787fcde
six-vector effect_digest, rule A   595fed117dd510e0bf2206473cef44c8db6d19919ebe9002a8de88967bf1b0f1
six-vector effect_digest, stated   595fed117dd510e0bf2206473cef44c8db6d19919ebe9002a8de88967bf1b0f1

PASS  observed == rule B of the mutant case files
PASS  authorizer-bound == rule B of the baseline
PASS  rule A does not reproduce observed
PASS  six-vector rule A reproduces its stated value
PASS  baseline effect is the authorised 100, not the 1000
```

Full values:

| Item | Value |
| :--- | :--- |
| Rule A, mutant effect (`credit 1000`) | `c517dc8bb5c95b4e5865c1e2b5da238b1091b0c7415c9051a5764f7f25542a26` |
| Rule A, baseline effect (`credit 100`) | `a036dc97d53765bdbf99a1b8d13f1a011115b5f7e29d286ab35b2ebf9a178103` |
| Rule A, six-vector effect (`pay 10`) | `595fed117dd510e0bf2206473cef44c8db6d19919ebe9002a8de88967bf1b0f1` |
| Rule B, `case1-mutated-effect.json` | `47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992` |
| Rule B, `case2-mutated-effect.json` | `47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992` |
| Rule B, `case2-authorised-baseline-effect.json` | `f88aab6781002fe3314f232141b32e40dfdbf890058860e545607a3c7787fcde` |
| Published `observed_effect_digest` (case 3) | `47264b3c…e01c992` — equals rule B of case 1 and case 2 |
| Their README's "authorizer-bound digest" | `f88aab67…7fcde` — equals rule B of the baseline |

The two mutant case files are byte-identical, which is why both give `47264b3c…`. Their
`MANIFEST.sha256` for `./run-20261222-late/case1-mutated-effect.json` is the same value.

## 3. The exact cause

Three statements, each measured above:

1. Every digest in the 2026-12-22 observer run is **rule B**. That includes the value the run calls
   "authorizer-bound": `f88aab67…` is the SHA-256 of the baseline *file*, not of the canonical
   effect (`a036dc97…`). So the split is not signer-versus-observer; whole-file digesting was used
   throughout that run.
2. The earlier six-vector fixture (2026-12-18) states **rule A** for `effect_digest`, and its
   published `595fed…` reproduces under it exactly.
3. A reader who carries rule A from the six-vector fixture to the 2026-12-22 cases gets
   `c517dc8b…` and cannot reproduce `47264b3c…`. That is precisely the failure reported in the
   reply.

The preimage of rule B is the whole serialised case, including transport fields:

```json
{"receiver_id":"c6a6dc78c94b4469","effect":{"action":"credit","amount":1000,"unit":"TEST-ONLY"},"note":"constructed for the #161 run of 2026-12-22; synthetic, no real-world effect"}
```

So `observed_effect_digest` binds `receiver_id` and the `note` as well as the effect. Editing a
note would change the digest. The name understates what the value covers.

## 4. What this does and does not change

| Question | Answer |
| :--- | :--- |
| Can the published values be recomputed by a stranger? | **Yes, each under the rule beside it** — observer values by `sha256sum` on the case files; six-vector by rule A; verified in §2 |
| Can the observer values be recomputed by rule A, the six-vector fixture's rule? | **No** — verified |
| Can the six-vector value be recomputed by rule A? | **Yes** — `595fed…`, verified |
| Does this affect the #161 finding? | **No.** The finding is about signed receipts; these cases are evidence about the digest rule only |
| Is this a defect in REHT's implementation? | **Not a claim we can make.** Two of their artifacts state different rules. Which one to change is theirs to decide |
| Is `observed_effect_digest` a misleading name? | **Yes.** Its preimage covers `receiver_id` and `note` as well as the effect, not just the effect under another name. That is a naming and preimage observation, not a security finding |

Any one of these would prevent the confusion, and each is a documentation change:

1. publish the preimage next to the digest (the case file is the preimage);
2. state rule B in the observer README as the rule, rather than only in `observer.py`;
3. name the field `observed_case_digest`;
4. use rule A for `observed_effect_digest`, so one rule covers the concept.

Until one of them is done, the honest summary is: recomputable, yes; recomputable by the rule a
reader would take from the six-vector fixture, no.
