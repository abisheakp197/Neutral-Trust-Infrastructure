# Expected results, and what they mean

All output below was produced on 2026-12-24 by the commands in `RUN.md`, on this repository's
working tree, Python 3.13 and Node v24.22.3.

## 0. VATE recovery fixture — Xinghua's exact bytes

The pinned file is `conformance/vate-recovery/nti_receipt.json`, 22,164 bytes,
`e0e385b84e5cace66ec63c55377e18b989e79cddc850ab168cc017072a2b5aef`. The shipped verifier returns
exit 0 for the honest receipt and prints:

```
OK   : action_payload_sha256 matches action_payload  ed93f6175b8d0430
OK   : delegation_chain_root recomputed              b8eaad91f6911a30
OK   : leaf_sha256 matches the record at leaf_index  index 2
OK   : proof folds to merkle_proof.root_sha256       b8eaad91f6911a30
OK   : proof root equals delegation_chain_root       b8eaad91f6911a30
OK   : signature is tagged ML-DSA-87                 4627 bytes
OK   : ML-DSA-87 signature verifies over the signing payload
RESULT: receipt is internally consistent and signed, but NOT bound to any operation.
```

`vate_proof_variants.py` prints the proof table:

| Variant | Folds to root | Exit | Accepted |
| :--- | :--- | :--- | :--- |
| honest | yes | 0 | yes |
| standard proof (promoted removed) | yes | 0 | yes |
| promoted repeated | yes | 0 | yes |
| siblings reversed | no | 1 | no |
| promoted as ordinary left | no | 1 | no |
| left dropped | no | 1 | no |
| promoted value forged | no | 1 | no |

The first three are three byte-distinct proofs for one root. The published `promoted` entry is a
no-op whose hash is the leaf itself; removing it or duplicating it changes the proof bytes without
changing the folded root. The verifier rejects the reversed order because it requires a promoted
sibling to equal the accumulator; Xinghua's skip-anywhere verifier accepts the reverse. The
disagreement is between the two verifiers, not within ours.

The signature helper, without the openssl CLI, prints:

```
PASS: ML-DSA-87 signature verifies with MLDSA87PublicKey over 421 bytes
```

With `PATH` containing no openssl, the shipped VATE verifier raises
`FileNotFoundError: [Errno 2] No such file or directory: 'openssl'` and returns no verdict.

The target for this fixture is `fold_proof` in `conformance/vate-recovery/verify_receipt.py`.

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

**For the WIMSE `inclusion_path` shape: none of the shipped ones.** Both implementations accept
exactly one of the ten variants, and it is the honest one. That is measured rather than asserted:
the `python` and `typescript` columns are the two implementations in this repository.

**For the VATE recovery shape: the proof layer.** The shipped verifier accepts the published
proof, the same proof with the no-op `promoted` entry removed, and the same proof with that entry
repeated. Three byte-distinct proofs, one root, all exit 0. See §0.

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

For the exact VATE fixture:

| File | Function |
| :--- | :--- |
| `conformance/vate-recovery/verify_receipt.py` | `fold_proof(leaf, siblings)` |

For the WIMSE shape, one function per implementation:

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
['dilithium-py>=1.5.0', 'cryptography>=42']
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
- The environment this was measured in happens to have `cryptography` 51.0.1 linked against OpenSSL
  3.5.10, so "it works without OpenSSL 3.5" cannot be demonstrated by running here — 3.5 is present.
  What is demonstrated is structural: `dilithium-py` is pure Python (its installed directory contains
  no `.so`/`.pyd`), and the `cryptography` import sits inside the Ed25519 branch only. An ML-DSA-87
  verification never imports it. If you need a runtime demonstration, run the same receipt on a host
  whose OpenSSL is older than 3.5; nothing in this verifier should change.

That is the `nti-conformance` package. The VATE recovery wrapper is different: it shells out to
`openssl pkeyutl` and has no library fallback. The same 4,627-byte signature verifies through
`cryptography` 51.0.1, but the wrapper still cannot produce a verdict on a host without openssl.
The two statements are compatible: `nti-conformance` does not need OpenSSL 3.5; the VATE wrapper
does.
