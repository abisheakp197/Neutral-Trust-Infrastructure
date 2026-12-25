# Expected results

Produced 2026-12-24. Oracle: the `jcs` package from PyPI (`pip install jcs`), not our reading of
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

The `gap` line is the matrix refusing to call one verifier agreement. The second opinions in the
test suite are the `jcs` package, used as an oracle in `packages/nti-conformance/tests/test_jcs.py`,
and Trail of Bits' `rfc8785`, used in §4. Those check the canonicaliser, not a second NTI verifier,
and are weaker than one; the matrix keeps saying so.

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

## 4. The RFC 8785 implementation checked against a second implementation

The `jcs` package is the oracle in the test suite, but an oracle is only useful if it is an actual
RFC 8785 implementation. `jcs_crosscheck.py` checks it against `rfc8785` 0.1.4 (Trail of Bits), a
separate implementation, on the shared 15-case canonicalisation set:

```console
$ .venv/bin/python reports/participant-evaluations/creduent/jcs_crosscheck.py
case                           nti==rfc8785  jcs==rfc8785  expected
num-integral-float             True          True          True
num-small-exponent             True          True          True
num-fixed-boundary             True          True          True
num-large-fixed                True          True          True
num-large-exponent             True          True          True
num-negative-zero              True          True          True
num-fraction                   True          True          True
num-safe-integer-max           True          True          True
key-order-ascii                True          True          True
key-order-utf16                True          True          True
string-control-char            True          True          True
string-no-unescaped-solidus    True          True          True
array-order-preserved          True          True          True
empty-containers               True          True          True
nested                         True          True          True

15 cases, 0 mismatching
rfc8785 0.1.4 (Trail of Bits) is a separate RFC 8785 implementation, not our oracle
```

So the sorted-keys claim is not being inferred from our own code: NTI's JCS canonicaliser and the
`jcs` oracle both agree with a second RFC 8785 implementation on every shared case, including the
number-format and UTF-16 key-order boundaries.

The limit of this check: 15 cases, one second implementation. It is evidence about those cases, not
a proof that either implementation covers every document. That is why the neutral matrix still
reports `gap: 1` rather than `agreement`.

## 5. Commands and exit codes

| Command | Expected |
| :--- | :--- |
| `.venv/bin/python reports/participant-evaluations/creduent/jcs_boundary.py --jcs-python .venv/bin/python` | exit 0, the table in §1, then the matrix in §2 |
| `.venv/bin/python reports/participant-evaluations/creduent/jcs_crosscheck.py` | exit 0, `15 cases, 0 mismatching` (needs `pip install rfc8785`) |
| `PYTHONPATH=packages/nti-neutral .venv/bin/python -m nti_neutral --vectors reports/participant-evaluations/creduent/vectors` | exit 0, `verdict: gaps`, `gap: 1` |

An exit code of 0 with `gap: 1` is the expected state. A `mismatch` line would be a regression.
