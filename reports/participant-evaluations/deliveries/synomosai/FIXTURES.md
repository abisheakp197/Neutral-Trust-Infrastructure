# Fixtures

Two receipts already exist in the repository, so there is no second copy of either to drift. The
first is the WIMSE inclusion-path shape; the second is the exact VATE recovery receipt Xinghua
evaluated.

| Item | Path (from repository root) | Role |
| :--- | :--- | :--- |
| WIMSE anchor receipt | `interop/wimse-v3/receipts/receipt-v3-clean.json` | supplies the leaf, `inclusion_path`, `leaf_index` 3, `tree_size` 4 and `tree_head` `193ca7f7…` |
| VATE anchor receipt | `conformance/vate-recovery/nti_receipt.json` | 22,164 bytes, `e0e385b8…`; leaf index 2, two siblings (`promoted`, `left`), root `b8eaad91…` |
| WIMSE matrix generator | `reports/participant-evaluations/synomosai/proof_matrix.py` | derives ten variants and runs both WIMSE verifiers |
| Stored WIMSE matrix | `reports/participant-evaluations/synomosai/proof-matrix.json` | the same table as data, for a reader who will not run Python |
| Portable negative vector | `reports/participant-evaluations/synomosai/negative-vector.json` | one rejected WIMSE proof with no NTI code needed to read it |
| VATE variant matrix | `reports/participant-evaluations/deliveries/synomosai/vate_proof_variants.py` | derives the VATE proof variants and runs `conformance/vate-recovery/verify_receipt.py` on each |
| VATE cryptography helper | `reports/participant-evaluations/deliveries/synomosai/verify_vate_signature_cryptography.py` | verifies the same 4,627-byte signature without the openssl CLI |
| Python WIMSE verifier | `packages/nti-conformance/src/nti_conformance/canonical.py` | `verify_inclusion`, `leaf_digest`, `node_digest` |
| TypeScript WIMSE verifier | `packages/nti-verify-ts/src/merkle.ts` | `verifyInclusion` |
| Python VATE verifier | `conformance/vate-recovery/verify_receipt.py` | `fold_proof`; uses the openssl CLI for ML-DSA-87 |

## Hashes

```console
$ cd reports/participant-evaluations/deliveries/synomosai
$ sha256sum -c MANIFEST.sha256
```

The manifest covers both anchor receipts, the two matrix generators, the stored WIMSE output, the
negative vector, the VATE variant matrix, the cryptography helper and this package's VATE document.
It does not cover the verifier sources: they change, and a hash of them would be stale by the time
anyone read it. Cite the commit instead.

## The ten WIMSE variants

Derived from the WIMSE anchor bytes, each changing one thing:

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


## The VATE proof variants

`vate_proof_variants.py` derives these from `conformance/vate-recovery/nti_receipt.json`. It changes
only `merkle_proof`; the ML-DSA signature covers `delegation_chain_root`, not the proof, so each
variant is still a validly signed receipt.

| Variant | Change |
| :--- | :--- |
| honest | the published `[promoted, left]` siblings |
| standard proof | drop the `promoted` entry, leaving `[left]` |
| promoted repeated | duplicate the no-op `promoted` entry |
| siblings reversed | move `promoted` after `left` |
| promoted as ordinary left | treat the leaf hash as a real left sibling |
| left dropped | leave only the no-op `promoted` entry |
| promoted value forged | replace the promoted hash with zeros |

The first three are accepted by the shipped verifier; the rest are rejected. The table is printed by
the script and repeated in `VATE-RECOVERY.md` §D1.
