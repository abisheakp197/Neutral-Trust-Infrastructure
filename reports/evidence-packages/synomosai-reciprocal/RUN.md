# Run

## Prerequisites

- Python 3.9 or newer.
- The `openssl` CLI, version 3.5 or newer, for `fixtures/verify_receipt.py`.
  This package was run with OpenSSL 3.5.10.
- The Python `cryptography` package, 42 or newer, only for
  `fixtures/verify_signature_cryptography.py`.
- No Node.js dependency. The pinned VATE schema is not implemented by
  `nti-verify-ts`; there is no TypeScript command for this fixture.

## Whole package

From this directory:

```bash
PYTHON=$(git rev-parse --show-toplevel)/.venv/bin/python
$PYTHON run_variants.py
$PYTHON fixtures/verify_receipt.py fixtures/nti_receipt.json
$PYTHON fixtures/verify_signature_cryptography.py fixtures/nti_receipt.json
sha256sum -c MANIFEST.sha256
```

`run_variants.py` exits `0` because all seven variants match their expected
verdicts.

Expected proof result for the pinned receipt:

```text
== 4. Merkle inclusion proof ==
   OK   : leaf_sha256 matches the record at leaf_index  index 2
   OK   : proof folds to merkle_proof.root_sha256  b8eaad91f6911a30
   OK   : proof root equals delegation_chain_root
== 5. ML-DSA-87 signature ==
   OK   : signature is tagged ML-DSA-87  4627 bytes
   WARN : using the embedded public key  self-asserted; pin it out of band for a real decision
   OK   : ML-DSA-87 signature verifies over the signing payload
RESULT: receipt is internally consistent and signed, but NOT bound to any operation.
```

The last line is expected. The receipt is validly signed but, without
`--expect-*`, it is not bound to a particular operation or attempt.

Expected signature helper result:

```text
PASS: ML-DSA-87 signature verifies with MLDSA87PublicKey over 421 bytes
NOTE: the embedded public key is self-asserted; pin it out of band for a decision.
```

## One variant by hand

```bash
$PYTHON fixtures/verify_receipt.py variants/siblings-reversed.json
echo $?
```

Expected: `RESULT: VERIFICATION FAILED (1 check(s)).`, exit `1`.

```bash
$PYTHON fixtures/verify_receipt.py variants/promoted-repeated.json
echo $?
```

Expected: `RESULT: receipt is internally consistent and signed, but NOT bound to
any operation.`, exit `0`.

## Binding the receipt to the attempt

The variant table is about proof encodings, so the commands above do not bind
the receipt to an attempt. To make the receipt answer a binding question, add
one of the verifier's `--expect-*` options, for example:

```bash
$PYTHON fixtures/verify_receipt.py fixtures/nti_receipt.json \
  --expect-attempt-id act-20261108-0064-0001
```

Use the attempt id from the request you actually sent. Do not copy this value
and call it a production binding; it is the fixture's attempt id.

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | all checks pass |
| `1` | a check failed, or `--strict` was used on an unbound receipt |
| `2` | the receipt could not be read |

## Checksums

From this directory:

```bash
sha256sum -c MANIFEST.sha256
```

All lines must end in `OK`. The manifest does not cover itself.
