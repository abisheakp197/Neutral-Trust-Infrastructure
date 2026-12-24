# Expected results

Produced 2026-12-15. Oracle: the `jcs` package from PyPI (`pip install jcs`), not our reading of
RFC 8785.

## 1. The two canonicalisers, side by side

```
document       NTI canonical      JCS canonical      equal  signature verified under
integral       7b226167656e745f   7b226167656e745f   True   NTI=True JCS=True
one float      7b226167656e745f   7b226167656e745f   False  NTI=False JCS=True
```

Read the `equal` column, not the truncated hex: for `integral` the two canonical forms are byte
identical; for `one float` they are not, and the same signature verifies under the JCS bytes only.
`NTI=False JCS=True` is not a bug in the verification — it is the same signature checked against
two different byte strings, exactly one of which was signed.

## 2. The neutral matrix, after 0.6.0

```
verdict: gaps  vectors: 2  formats: 1

demo-rfc8785-ed25519  [ed25519]
  vector                              expect      python-stdlib
  creduent-integral                   accept      accept
  creduent-one-float                  accept      accept

gap: 1
  demo-rfc8785-ed25519: one verifier and no second opinion
```

Before 0.6.0 the same matrix printed `mismatch: 2` and rejected `creduent-one-float`, because the
format was named `demo-jcs-ed25519` and used sorted-keys JSON. That name was wrong and is now
`demo-sorted-json-ed25519`; `demo-rfc8785-ed25519` carries the real RFC 8785 rule.

The `gap` line is the matrix refusing to call one verifier agreement. The second opinion in the
test suite is the `jcs` package, used as an oracle in `packages/nti-conformance/tests/test_jcs.py`;
that is weaker than an independent implementation and is stated as weaker.

## 3. What the number rule actually changes

| Value | NTI sorted-keys | RFC 8785 | Same bytes? |
| :--- | :--- | :--- | :--- |
| `3` | `{"n":3}` | `{"n":3}` | yes |
| `0.1` | `{"n":0.1}` | `{"n":0.1}` | yes |
| `1e21` | `{"n":1e+21}` | `{"n":1e+21}` | yes — Python and ECMAScript agree here |
| `2.0` | `{"n":2.0}` | `{"n":2}` | **no** — an integral float loses its `.0` in JCS |
| `1e-7` | `{"n":1e-07}` | `{"n":1e-7}` | **no** — exponent zero-padding differs |

All five rows were produced by `canonical_bytes()` and `nti_conformance.jcs.canonicalize()` on this
tree. The last two rows are the whole finding: nothing about Ed25519, ML-DSA-87 or delegation is
involved, and a document with no non-integer number never reaches the difference.

The middle row is the whole finding. Nothing about Ed25519, ML-DSA-87, or delegation is involved.

## 4. Commands and exit codes

| Command | Expected |
| :--- | :--- |
| `.venv/bin/python reports/participant-evaluations/creduent/jcs_boundary.py --jcs-python .venv/bin/python` | exit 0, the table in §1, then the matrix in §2 |
| `PYTHONPATH=packages/nti-neutral .venv/bin/python -m nti_neutral --vectors reports/participant-evaluations/creduent/vectors` | exit 0, `verdict: gaps`, `gap: 1` |

An exit code of 0 with `gap: 1` is the expected state. A `mismatch` line would be a regression.
