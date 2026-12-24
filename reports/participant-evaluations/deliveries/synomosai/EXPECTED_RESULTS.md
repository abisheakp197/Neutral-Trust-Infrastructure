# Expected results, and what they mean

All output below was produced on 2026-12-15 by the commands in `RUN.md`, on this repository's
working tree, Python 3.13 and Node v24.22.3.

## 1. The matrix

```
case                               python  typescript  lenient
honest                             True   True        True
reversed path                      False  False       False
entries swapped at one level       False  False       False
last entry dropped                 False  False       False
first entry repeated               False  False       False
extra entry appended               False  False       False
leaf_index 2, same path            False  False       True
leaf_index 0, same path            False  False       True
tree_size 5, same path             False  False       False
leaf changed by one field          False  False       False

python and typescript disagree on: nothing
lenient reading accepts, besides the honest path: ['leaf_index 2, same path', 'leaf_index 0, same path']
```

## 2. Which layer accepts correct and incorrect identically

**None of the shipped ones.** Both implementations accept exactly one of the ten variants, and it
is the honest one. That is the answer to the question as asked, and it is measured rather than
asserted: the `python` and `typescript` columns are the two implementations in this repository.

The `lenient` column is not an implementation in NTI. It is `lenient_verify()` inside
`proof_matrix.py`, written to model a verifier that reads the path as an unordered set of siblings
and tries both orientations at each level. It accepts two proofs that are not the honest one:
`leaf_index 2` and `leaf_index 0` with the same path. A path of length *n* offered under *2^n*
possible index/orientation combinations narrows to one only if the verifier derives orientation
from the index and the tree size — which both of ours do, and which the format does not require.

So the finding is about the format, not about a grep-able function that returns `True` twice. If
you are looking for a layer to point at: it is the absence of an orientation field plus the
absence of a normative sentence requiring derivation. The proposed sentence is quoted in
`LIMITATIONS.md`.

## 3. The first test target

One function per implementation, and it is the same function:

| Language | File | Function |
| :--- | :--- | :--- |
| Python | `packages/nti-conformance/src/nti_conformance/canonical.py` | `verify_inclusion(leaf_hex, index, tree_size, path, root_hex)` |
| TypeScript | `packages/nti-verify-ts/src/merkle.ts` | `verifyInclusion(...)` |

Start there, not with the hashing. The docstring states the invariant being defended — a promoted
node has no sibling at its level, so consuming one path entry per level would accept a path built
for a different tree shape. `tree_size 5, same path` and `entries swapped at one level` are the two
variants that attack exactly that.

The stored `proof-matrix.json` has the same data as the table, if you would rather diff JSON than
read a console.

## 4. The OpenSSL claim

Measured, not argued:

```console
$ .venv/bin/python -c "import importlib.metadata as m; print(m.requires('nti-conformance'))"
['dilithium-py>=1.5.0']
```

and in `packages/nti-conformance/src/nti_conformance/cli.py`:

```
12:from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
31:    """Ed25519 through `cryptography`, in the shape the ALGS table expects.
48:            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
```

ML-DSA-87 verification is `dilithium-py`, a pure-Python implementation. It does not link OpenSSL
and needs no 3.5. `cryptography` is imported lazily, inside the Ed25519 branch only, so an
ML-DSA-only verification does not touch it.

Two honest qualifications:

- `packages/nti-conformance/pyproject.toml` declares `cryptography>=42` as a dependency, because
  the Ed25519 path needs it. That is a declared dependency, not a requirement for ML-DSA.
- The metadata printed above is from the installed distribution in this environment, which was
  installed before `cryptography>=42` was added to `pyproject.toml`. A fresh
  `pip install -e packages/nti-conformance` prints both entries. Neither of them is OpenSSL 3.5.

If you saw an OpenSSL 3.5 requirement, it came from `cryptography`'s own ML-DSA support (which does
require it) or from a different package. It did not come from this verifier.
