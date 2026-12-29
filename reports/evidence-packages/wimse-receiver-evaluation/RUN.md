# Run

## Prerequisites

- A checkout of `main` that contains `b186f60f1e77e57d39c926bc16c52e151f4d9cff` and `3d3d6e3`. The A2/A7 fix and refreshed `interop/authorization-v7-vectors/` are in `b186f60`; the live URL option is in `3d3d6e3`. The fixture bytes in this package are copied from that tree. The result files were regenerated later and now show the `authorization_status` fields; the A0–A9 verdicts are unchanged. The append-only publication section is newer than the pinned commits and was executed from the working tree.
- Python 3.9 or newer. This package was executed with CPython 3.13.15.
- `nti-conformance` 0.6.1, with `dilithium-py` and `cryptography`.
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

Expected: `INCONCLUSIVE`, exit `2`, `revocation_status: not_established`.
The statement establishes the withdrawal; it does not say when this receiver
applied it. Add `--revocation-application` and
`--revocation-application-key` to reach FAIL or PASS — see
`interop/revocation-application/`.

### Live authority-state lookup, A0

The verifier can fetch the statement at verification time instead of reading a
local file. The response is still schema-checked, signature-checked and
bound to the grant; the HTTP status is not evidence.

```bash
REPO=$(git rev-parse --show-toplevel)
cd "$REPO/reports/evidence-packages/wimse-receiver-evaluation/fixtures/authorization-v7/01-established"
PYTHON="$REPO/.venv/bin/python"
$PYTHON -m http.server 8765 --bind 127.0.0.1 &
SERVER=$!
trap 'kill $SERVER' EXIT

$PYTHON -m nti_conformance.cli \
  --receipt receipt.json \
  --public-key receipt.pub \
  --keyring keyring.json \
  --policy-file policy.json \
  --admission admission.json \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf \
  --authority-state-url http://127.0.0.1:8765/authority-state.json \
  --require-authorized-execution --json
```

Expected: `"final_verdict": "PASS"`, exit `0`, and
`claims.time.authority_state.selected_source` equal to the URL above. The same
option exists in TypeScript:

```bash
node "$REPO/packages/nti-verify-ts/src/cli.ts" receipt.json \
  --key receipt.pub \
  --keyring keyring.json \
  --policy-file policy.json \
  --admission admission.json \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf \
  --authority-state-url http://127.0.0.1:8765/authority-state.json \
  --require-authorized-execution
```

Expected: `verdict: PASS`, exit `0`. A failed fetch is INCONCLUSIVE, not a
usage error; the `--authority-state-timeout` and `--authority-state-max-bytes`
options bound the request. Neither verifier treats a successful HTTP response as
verified evidence without the signed statement checks.

### Append-only publication, endpoint only

This is the separate publication vector set, not A0–A9. The endpoint statement
is fresh, but no append-only record is supplied.

```bash
REPO=$(git rev-parse --show-toplevel)
cd "$REPO/interop/authority-publication-vectors/endpoint-only"
$REPO/.venv/bin/python -m nti_conformance.cli \
  --receipt receipt.json --public-key receipt.pub \
  --keyring keyring.json --policy-file policy.json --admission admission.json \
  --authority-state authority-state.json \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf \
  --require-authorized-execution --require-append-only-revocation --json
```

Expected: `INCONCLUSIVE`, exit `2`, `claims.time.revocation_publication.supplied`
`false`, and `revocation_status: not_established`.

### Append-only publication, later revocation

```bash
cd "$REPO/interop/authority-publication-vectors/later-revocation"
$REPO/.venv/bin/python -m nti_conformance.cli \
  --receipt receipt.json --public-key receipt.pub \
  --keyring keyring.json --policy-file policy.json --admission admission.json \
  --authority-state authority-state-0.json --authority-state authority-state-1.json \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf \
  --require-authorized-execution --require-append-only-revocation \
  --authority-publication publication.json \
  --authority-publication-key publication.pub \
  --authority-publication-log-id log:authority:example --json
```

Expected: `INCONCLUSIVE`, exit `2`, `revocation_status: not_established`, and
`claims.time.revocation_publication.append_only` `true`. Replace
`publication.json` with `publication-no-previous.json` or
`publication-invalid.json` to get INCONCLUSIVE instead; neither is append-only
evidence.

The TypeScript verifier takes the same flags:

```bash
cd "$REPO/interop/authority-publication-vectors/later-revocation"
node "$REPO/packages/nti-verify-ts/src/cli.ts" \
  receipt.json --key receipt.pub \
  --keyring keyring.json --policy-file policy.json --admission admission.json \
  --authority-state authority-state-0.json --authority-state authority-state-1.json \
  --signer-key-id sha256:55338e648d9c57473ac2fd6ca28175d06486720e0d5f2deb9f9b8b5a881750bf \
  --require-authorized-execution --require-append-only-revocation \
  --authority-publication publication.json \
  --authority-publication-key publication.pub \
  --authority-publication-log-id log:authority:example
```

Expected: `verdict: FAIL`, exit `1`.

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
