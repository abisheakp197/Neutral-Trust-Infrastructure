# Expected results

Produced 2026-12-24, `nti-conformance 0.6.0`, working tree. Source: `../../reht/results-a5513c1.json`.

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

The truncated digests in rows 3–5 and 9–11 are spelled out here so the commands can be copied:
authoriser-approved `595fed117dd510e0bf2206473cef44c8db6d19919ebe9002a8de88967bf1b0f1`, the
receipt's own `74e3709a5c514b22d50473e3fe2947447a013dad243b7d2ad6aaa1182a4d64ad` (both also in
`../../reht/run_matrix.py` lines 28–29).

Row 3 is the answer to #161 in the shape a deployment can use: hand the verifier the digest the
authoriser approved, and a receipt committing to a different effect returns `FAIL` with *"the
receipt commits to an effect nobody approved"*. Row 2 is the same receipt without that digest —
`PASS`.

## 2. What row 2 prints besides PASS

Abridged: the other three `not_established` dimension lines and the closing `signer org:` line are
omitted here; all of them print.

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

### The machine-readable form of row 2

The JSON report now carries the same distinction, so a consumer that never prints the text
fallback cannot read `final_verdict: PASS` as proof that authorization was checked:

```json
{
 "integrity_verdict": "PASS",
 "authority_verdict": "PASS",
 "final_verdict": "PASS",
 "authorization_status": "not_established",
 "authorization_comparison": "skipped",
 "authorization_comparison_basis": "no authoriser-bound effect digest was supplied and the receipt carries no authority object",
 "requires_authorized_execution": false,
 "claims": {
  "authorized_execution": "not_established"
 }
}
```

`authorization_status` is the claim label, not the integrity verdict. `authorization_comparison:
skipped` means no authoriser-bound reference was supplied and the receipt carries none; it is not a
statement that the bytes failed. The same new fields are emitted by both Python and TypeScript; the
full claim objects are not byte-identical because the implementations quote evidence strings
differently and label the default policy differently. A regression test runs this exact fixture
with `--json` in both implementations.

The exact current-tree run, including the command and exit status, is recorded in
`transcripts/c2-json.txt`. It is the machine-readable answer to the JSON surface Njål identified,
and it still shows `PASS`/0: the label is how a consumer knows the comparison was skipped, not a
change to the top-line verdict.

## 3. The authorisation question, asked directly

Abridged: the per-dimension `not_established` block below `authorized execution:` and the closing
`signer org:` line are omitted; they print after the summary line shown.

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

```console
$ .venv/bin/python reports/participant-evaluations/deliveries/reht/recompute.py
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

Every observer value is a SHA-256 of a file in the bundle; the six-vector value is a SHA-256 of
the canonical effect object. The 2026-12-22 observer run uses whole-file digests, while the
2026-12-18 six-vector fixture states canonical-effect digests for the same concept name. Rule A reproduces the six-vector value `595fed…`; it does not reproduce the
observer values. See `EFFECT-DIGEST.md` for the exact cause and the non-claims.

## 5. Exit codes

`0` PASS, `1` FAIL, `2` INCONCLUSIVE, `64` usage. A run that produces `64` on any row of the matrix
means you are running the PyPI wheel rather than the repository: see `FIXTURES.md`
§"source-vs-tag".
