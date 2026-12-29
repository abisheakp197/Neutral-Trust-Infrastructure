# Authority publication vectors

These vectors answer a different question from the ordinary `/7` cases:

> A current, signed authority-state statement does not prove that no later
> revocation was published. What does a publication record actually establish?

They are not part of `interop/authorization-v7-vectors/` and are not in the
receiver package's 15-case runner.

## Cases

`cases.json` is the machine-readable index. The expected results are:

| Case | Input | Expected |
| :--- | :--- | :--- |
| `endpoint-only` | a fresh `authority-state.json` and no publication | INCONCLUSIVE/2 |
| `published-later-revocation` | a signed checkpoint, its complete entries, and a previous checkpoint; the entries include the bound later revocation | INCONCLUSIVE/2 |
| `published-no-previous-checkpoint` | the same entries and current checkpoint, but no previous checkpoint | INCONCLUSIVE/2 |
| `published-invalid-root` | a correctly signed checkpoint whose root does not match the entries | INCONCLUSIVE/2 |

A publication that cannot be fetched is INCONCLUSIVE. A verified record with no
bound later revocation is INCONCLUSIVE: absence is not proven by one snapshot.

A verified record that does contain the bound later revocation is also
INCONCLUSIVE, and the reason matters: the record establishes that the authority
withdrew the grant, not when this receiver applied the withdrawal. That ordering
comes from the receiver's own signed `nti.revocation.application/1` record —
`interop/revocation-application/` pins the FAIL, PASS and INCONCLUSIVE answers
on one receipt once it exists. Before 2026-12-26 this case returned FAIL/1,
which failed a receiver on the authority's clock.

## Record shape

```json
{
  "schema": "nti.authority-publication/1",
  "log_id": "log:authority:example",
  "checkpoint": {
    "log_id": "log:authority:example",
    "tree_size": 2,
    "root_hash": "<64 hex>",
    "issued_at": "2027-05-01T19:10:00Z",
    "signature": {"alg": "ML-DSA-87", "key_id": "sha256:...", "value": "<hex>"}
  },
  "entries": [
    {"leaf_index": 0, "statement": {"schema": "nti.authority-state/1", "...": "...", "signature": {"...": "..."}}},
    {"leaf_index": 1, "statement": {"...": "..."}}
  ],
  "previous_checkpoint": {
    "log_id": "log:authority:example",
    "tree_size": 1,
    "root_hash": "<64 hex>",
    "issued_at": "2027-05-01T19:05:00Z",
    "signature": {"alg": "ML-DSA-87", "key_id": "sha256:...", "value": "<hex>"}
  }
}
```

`entries` is the complete list at `checkpoint.tree_size`; the verifier
recomputes the root from it instead of trusting a field beside it.
`previous_checkpoint` must be smaller and the first `previous_checkpoint.tree_size`
entries must reproduce its root. The leaf value is
`sha256(canonical_bytes(statement without signature))`; the tree uses the RFC
6962 shape and the project's `nti-s5-leaf-v1:` / `nti-s5-node-v1:` prefixes.

## Run one case

From the repository root:

```bash
D=interop/authority-publication-vectors/later-revocation
.venv/bin/python -m nti_conformance.cli \
  --receipt "$D/receipt.json" --public-key "$D/receipt.pub" \
  --keyring "$D/keyring.json" --policy-file "$D/policy.json" \
  --admission "$D/admission.json" \
  --authority-state "$D/authority-state-0.json" \
  --authority-state "$D/authority-state-1.json" \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf \
  --require-authorized-execution --require-append-only-revocation \
  --authority-publication "$D/publication.json" \
  --authority-publication-key "$D/publication.pub" \
  --authority-publication-log-id log:authority:example --json
```

The TypeScript CLI takes the same flags; see
`reports/evidence-packages/wimse-receiver-evaluation/RUN.md`.

## Regenerate

```bash
.venv/bin/python tools/vectors/make_authority_publication_vectors.py
```

The receipt and statement bytes are copied from the pinned `/7` cases. The
publication key is throwaway, so regenerating changes the publication bytes and
keeps the expected verdicts.
