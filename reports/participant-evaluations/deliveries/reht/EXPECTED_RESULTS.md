# Expected results

Produced 2026-12-15, `nti-conformance 0.6.0`, working tree. Source: `../../reht/results-a5513c1.json`.

## 1. The 11-case matrix

| Case | Extra arguments | Observed | Agrees with expected |
| :--- | :--- | :--- | :--- |
| `c1 mutated after signing` | — | FAIL / 1 | yes |
| `c2 gate signed the mutated effect` | — | PASS / 0 | yes |
| `c2 + authoriser bound digest` | `--expected-payload-hash 595fed…` | FAIL / 1 | yes |
| `c2 + the receipt's own digest` | `--expected-payload-hash 74e370…` | PASS / 0 | yes |
| `c2 + malformed digest` | `--expected-payload-hash not-a-digest` | INCONCLUSIVE / 2 | yes |
| `c3 authorised retry` | — | PASS / 0 | yes |
| `d sealed, zero arrivals` | — | FAIL / 1 | yes |
| `e no observation` | — | INCONCLUSIVE / 2 | yes |
| `e no observation + digest` | `--expected-payload-hash 595fed…` | INCONCLUSIVE / 2 | yes |
| `missing reference: signed without payload_hash` | — | INCONCLUSIVE / 2 | yes |
| `missing reference: signed without payload_hash + digest` | `--expected-payload-hash 595fed…` | INCONCLUSIVE / 2 | yes |

`11 agree, 0 disagree`.

Row 3 is the answer to #161 in the shape a deployment can use: hand the verifier the digest the
authoriser approved, and a receipt committing to a different effect returns `FAIL` with *"the
receipt commits to an effect nobody approved"*. Row 2 is the same receipt without that digest —
`PASS`.

## 2. What row 2 prints besides PASS

```
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  authorized execution: not_established
    not_established authority_validity: the receipt carries no authority object: nothing states who authorised the effect
  NOT-AN-AUTHORIZATION-CLAIM: the verdict above answers whether these bytes are intact and attributable.
  It does not answer whether the effect was authorised; the dimensions listed are what stands between
  this receipt and that claim.
```

So the bare `PASS` is qualified in the same output. Whether a reader's tooling keeps that line is a
different question, and it is the one their Invariant 2 is really about.

## 3. The authorisation question, asked directly

```
$ .venv/bin/python -m nti_conformance.cli \
    --receipt $R/inputs/njal-c2-signed-over-mutation.json \
    --public-key interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub \
    --require-authorized-execution
INCONCLUSIVE: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: INCONCLUSIVE
    ?    authorized execution was required and is not established: signer_identity not_established,
         expected_effect_match not_established, authority_validity not_established,
         evaluation_time_validity not_established
```

`INCONCLUSIVE` rather than `FAIL` is deliberate: nothing in the receipt says it was authorised and
nothing says it was not. The evidence is absent, not contradictory.

## 4. The digest recomputation

```
$ .venv/bin/python reports/participant-evaluations/deliveries/reht/recompute.py
case                               rule A (effect canonical) rule B (file bytes)  published
case1-mutated-effect.json          c517dc8bb5c95b4e58   47264b3c63b0402659   B
case2-mutated-effect.json          c517dc8bb5c95b4e58   47264b3c63b0402659   B

published value reproduced by rule B in 2 of 2 cases
```

See `EFFECT-DIGEST.md` for what rule A and rule B are and why the difference exists.

## 5. Exit codes

`0` PASS, `1` FAIL, `2` INCONCLUSIVE, `64` usage. A run that produces `64` on any row of the matrix
means you are running the PyPI wheel rather than the repository: see `FIXTURES.md`
§"source-vs-tag".
