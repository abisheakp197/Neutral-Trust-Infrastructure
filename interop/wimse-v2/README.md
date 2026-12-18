# WIMSE projection, revision 2

Six receipts that differ only in what the issuer put in the observation, and
what an attacker changed afterwards. Every one is signed with ML-DSA-87 by the
key in `keys/WIMSE-V2-EX-01.pub`.

| Receipt | Integrity | Authority | Final | Exit |
| --- | --- | --- | --- | --- |
| `receipt-v2-clean` | PASS | PASS | PASS | 0 |
| `receipt-v2-stale-status` | PASS | INCONCLUSIVE | INCONCLUSIVE | 2 |
| `receipt-v2-no-source-version` | PASS | INCONCLUSIVE | INCONCLUSIVE | 2 |
| `receipt-v2-no-response-digest` | PASS | INCONCLUSIVE | INCONCLUSIVE | 2 |
| `receipt-v2-swapped-key-id` | FAIL | PASS | FAIL | 1 |
| `receipt-v2-swapped-capability` | FAIL | PASS | FAIL | 1 |

`cases.json` is the machine-readable form of that table, and the test suite reads
it, so a change in behaviour has to be argued with the table and not around it.

## What revision 2 adds to the signed body

| Field | Where | Committed by |
| --- | --- | --- |
| `source_version` | `receiver_observation` | Merkle slot 3 |
| `signing_key_id` | top level | Merkle slot 5 |
| `capability_token_ref` | `action` | Merkle slot 1 |
| `response_digest`, `source_id`, `recorded_at` | `receiver_observation` | Merkle slot 3 |
| `revoked_at` | `receiver_observation` | Merkle slot 3, present and nullable |

The root is five slots:

```text
1  action
2  {"decision": ...}
3  receiver_observation
4  {"receipt_id": ..., "issued_at": ...}
5  {"signing_key_id": ...}
```

Slot 5 is the whole reason for the revision. Revision 1 carried no key
identifier at all. A verifier that selects a key by name is only safe if the
name is inside the root, because otherwise the name can be re-pointed at another
key after signing and every other check still passes.

## Why the two tampered cases keep the clean root

They are the clean receipt with one field changed and the signature left alone,
which is what an attacker can actually do. Re-signing would need the private
key, and then `signing_key_id` would no longer match the key that was supplied.

## Why revision 1 is untouched

`nti.wimse.interop/1` receipts are published interop artifacts with pinned roots
and a four-slot recipe. Adding a fifth slot changes every root, so revision 1
keeps its own recipe and is checked under it. The verifier refuses to check a
receipt under a revision it does not name, because the two recipes are not
interchangeable.

## Regenerating

```console
$ python interop/wimse-v2/generate.py
```

The key is fresh on every run, so regenerating changes `signing_key_id`, the
roots and the signatures. That is why the receipts are committed: the expected
verdicts in `cases.json` are pinned to these bytes, not to whatever the next run
produces.

## Checking

```console
$ nti-conformance --receipt interop/wimse-v2/receipts/receipt-v2-clean.json \
    --public-key interop/wimse-v2/keys/WIMSE-V2-EX-01.pub --json
```

`--json` reports `integrity_verdict`, `authority_verdict`, `final_verdict` and
`exit_code` separately, with the failures and the unknowns listed per layer.
