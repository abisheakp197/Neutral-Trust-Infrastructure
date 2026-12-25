# Run

## Prerequisites

- The repository working tree based on `6ef2155d59ed1d96e917b869b897fb171b67c89e`, including the uncommitted A2/A7 freshness fix and the refreshed `interop/authorization-v7-vectors/`. The fix is not committed; use the working tree this package was built from.
- Python 3.9 or newer. This package was executed with CPython 3.13.15.
- `nti-conformance` 0.6.0, with `dilithium-py` and `cryptography`.
- Node 22 or newer for the TypeScript verifier. This package was executed with
  Node v24.22.3.
- No OpenSSL CLI is needed for this package. The VATE package has its own
  OpenSSL dependency; this package does not.

Install the Python verifier from the repository root:

```bash
python3 -m venv .venv
.venv/bin/pip install -e packages/nti-conformance
```

Install the TypeScript dependencies, if they are not already present:

```bash
cd packages/nti-verify-ts
npm ci
cd -
```

The TypeScript verifier runs from source with Node's type stripping. `dist/` is
present in the repository but is not used by the commands below.

## Whole package

From this directory:

```bash
PYTHON=$(git rev-parse --show-toplevel)/.venv/bin/python
$PYTHON run_cases.py
```

The runner prints every case, writes `results/python.json`,
`results/typescript.json` and `results/all.json`, and exits `0` when every actual
verdict matches its expected verdict. A non-zero exit means a mismatch; the
expected values are not edited to make the runner pass.

Python only:

```bash
$PYTHON run_cases.py --python-only
```

TypeScript only:

```bash
$PYTHON run_cases.py --typescript-only
```

## One case by hand

### WIMSE v3, W1

```bash
PYTHON=$(git rev-parse --show-toplevel)/.venv/bin/python
cd fixtures/wimse-v3
$PYTHON -m nti_conformance.cli \
  --receipt receipt-v3-clean.json \
  --public-key WIMSE-V3-EX-01.pub \
  --trust-store trust-store.json \
  --anchor-state state-empty.json \
  --mode high-assurance
```

Expected: `PASS`, exit `0`.

### Authorization v7, A1

```bash
PYTHON=$(git rev-parse --show-toplevel)/.venv/bin/python
cd fixtures/authorization-v7/29-revocation-after-issuance
$PYTHON -m nti_conformance.cli \
  --receipt receipt.json \
  --public-key receipt.pub \
  --keyring keyring.json \
  --policy-file policy.json \
  --admission admission.json \
  --authority-state authority-state.json \
  --require-authorized-execution \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf
```

Expected: `FAIL`, exit `1`, `revocation_status: contradicted`.

### The same signed bytes, A2

From the same directory, change only the authority-state input. This is the
exact statement the grant names by `revocation_ref`; it records no revocation.

```bash
$PYTHON -m nti_conformance.cli \
  --receipt receipt.json \
  --public-key receipt.pub \
  --keyring keyring.json \
  --policy-file policy.json \
  --admission admission.json \
  --authority-state authority-state-referenced.json \
  --require-authorized-execution \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf
```

Observed: `INCONCLUSIVE`, exit `2`, `revocation_status: not_established`. The
signed receipt is unchanged; the referred statement has no `next_update`, so it
is historical evidence and not a current no-revocation claim.

### TypeScript, W1

```bash
REPO=$(git rev-parse --show-toplevel)
cd fixtures/wimse-v3
node "$REPO/packages/nti-verify-ts/src/cli.ts" \
  receipt-v3-clean.json \
  --key WIMSE-V3-EX-01.pub \
  --trust-store trust-store.json \
  --anchor-state state-empty.json \
  --mode high-assurance
```

`REPO` is the repository root. The same command works from a clone at any path.

### TypeScript, A1

```bash
REPO=$(git rev-parse --show-toplevel)
cd fixtures/authorization-v7/29-revocation-after-issuance
node "$REPO/packages/nti-verify-ts/src/cli.ts" \
  receipt.json \
  --key receipt.pub \
  --keyring keyring.json \
  --policy-file policy.json \
  --admission admission.json \
  --authority-state authority-state.json \
  --require-authorized-execution \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf
```

Expected: `FAIL`, exit `1`.

### The same signed bytes, A2, in TypeScript

```bash
REPO=$(git rev-parse --show-toplevel)
cd fixtures/authorization-v7/29-revocation-after-issuance
node "$REPO/packages/nti-verify-ts/src/cli.ts" \
  receipt.json \
  --key receipt.pub \
  --keyring keyring.json \
  --policy-file policy.json \
  --admission admission.json \
  --authority-state authority-state-referenced.json \
  --require-authorized-execution \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf
```

Expected: `INCONCLUSIVE`, exit `2`, `revocation_status: not_established`.

## Checksums

From this directory:

```bash
sha256sum -c MANIFEST.sha256
```

All lines must end in `OK`. The manifest does not cover itself.

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | PASS |
| `1` | FAIL |
| `2` | INCONCLUSIVE / NOT EVALUABLE |
| `64` | usage error |
| `65` | malformed input |

`1` and `2` are kept separate because "the evidence says no" and "the evidence
does not answer the question" are different receiver answers.
