# Fixtures

Everything here is derived from one receipt that already exists in the repository, so there is no
second copy to drift.

| Item | Path (from repository root) | Role |
| :--- | :--- | :--- |
| Anchor receipt | `interop/wimse-v3/receipts/receipt-v3-clean.json` | supplies the leaf, `inclusion_path`, `leaf_index` 3, `tree_size` 4 and `tree_head` `193ca7f7…` |
| Matrix generator | `reports/participant-evaluations/synomosai/proof_matrix.py` | derives ten variants and runs both verifiers |
| Stored matrix output | `reports/participant-evaluations/synomosai/proof-matrix.json` | the same table as data, for a reader who will not run Python |
| Portable negative vector | `reports/participant-evaluations/synomosai/negative-vector.json` | one rejected proof with no NTI code needed to read it |
| Python verifier | `packages/nti-conformance/src/nti_conformance/canonical.py` | `verify_inclusion`, `leaf_digest`, `node_digest` |
| TypeScript verifier | `packages/nti-verify-ts/src/merkle.ts` | `verifyInclusion` |

## Hashes

```console
$ cd reports/participant-evaluations/deliveries/synomosai
$ sha256sum -c MANIFEST.sha256
```

The manifest covers the anchor receipt, the generator, the stored output and the negative vector.
It does not cover the two verifier sources: they change, and a hash of them would be stale by the
time anyone read it. Cite the commit instead.

## The ten variants

Derived from the anchor bytes, each changing one thing:

| Variant | What changed |
| :--- | :--- |
| `honest` | nothing |
| `reversed path` | the two path entries in the other order |
| `entries swapped at one level` | one level's sibling replaced by the other level's |
| `last entry dropped` | path one entry short |
| `first entry repeated` | path one entry long, duplicated at the front |
| `extra entry appended` | path one entry long, appended at the end |
| `leaf_index 2, same path` | index changed, path unchanged |
| `leaf_index 0, same path` | index changed, path unchanged |
| `tree_size 5, same path` | size changed, path unchanged |
| `leaf changed by one field` | one field of the leaf changed |

No variant is copied from anybody's test suite. They are the shapes that a verifier which does not
derive orientation would confuse, chosen before the matrix was run.
