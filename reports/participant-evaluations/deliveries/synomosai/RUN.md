# Run it

Prerequisites: Python 3.9+ with the repository virtual environment (`.venv`), `cryptography`
51.0.1 for the VATE signature helper, and `openssl` >= 3.5 for the shipped VATE verifier. Node 20+
is only needed for the WIMSE TypeScript column; that build is not required for the VATE half.

```console
$ cd /path/to/Neutral-Trust-Infrastructure

# 1. Prerequisites
$ python3 -m venv .venv && .venv/bin/pip install -e packages/nti-conformance
$ .venv/bin/pip install 'cryptography>=51'
$ (cd packages/nti-verify-ts && npm ci && npm run build)    # only for the WIMSE matrix
```

## VATE recovery receipt — the exact fixture Xinghua evaluated

```console
# 2. The shipped verifier, on the pinned bytes
$ .venv/bin/python conformance/vate-recovery/verify_receipt.py \
    conformance/vate-recovery/nti_receipt.json
# expected: all checks OK, RESULT: internally consistent but NOT bound, exit 0

# 3. The proof variants
$ .venv/bin/python \
    reports/participant-evaluations/deliveries/synomosai/vate_proof_variants.py
# expected: honest, standard proof and promoted repeated accepted (exit 0);
#           siblings reversed, promoted as ordinary left, left dropped and
#           promoted value forged rejected (exit 1)

# 4. The same signature without the openssl CLI
$ .venv/bin/python \
    reports/participant-evaluations/deliveries/synomosai/verify_vate_signature_cryptography.py \
    conformance/vate-recovery/nti_receipt.json
# expected: PASS, ML-DSA-87 signature verifies with MLDSA87PublicKey over 421 bytes

# 5. What happens when openssl is absent
$ PATH=/tmp/no-tools .venv/bin/python conformance/vate-recovery/verify_receipt.py \
    conformance/vate-recovery/nti_receipt.json
# expected: FileNotFoundError: 'openssl', exit 1, no verdict
```

`conformance/vate-recovery/verify_receipt.py` also exits 0 without `--expect-*` or `--strict` when
the receipt is internally consistent but not bound to an operation. That is the verifier's own
message, not a failure of the signature.

## WIMSE inclusion path — the earlier ten-variant matrix

```console
# 6. The matrix (Python + TypeScript + the modelled lenient reading)
$ .venv/bin/python reports/participant-evaluations/synomosai/proof_matrix.py

# 7. The dependency claim: what does nti-conformance need for ML-DSA-87?
$ .venv/bin/python -c "import importlib.metadata as m; print(m.requires('nti-conformance'))"
$ grep -n "dilithium_py\|cryptography" packages/nti-conformance/src/nti_conformance/cli.py | head
```

Expected exit codes: `0` for steps 2, 3, 4, 6 and 7. Steps 2, 3 and 4 are the VATE fixture; step 6
exits `1` if the two WIMSE implementations disagree, which is the point of it. Step 7 prints the
dependency list and import lines; expected content is in `EXPECTED_RESULTS.md` §4.

## If `dist/` is missing

`proof_matrix.py` exits 1 with `ERR_MODULE_NOT_FOUND … dist/merkle.js`. That is not a finding about
the verifier; run the build in step 1. The VATE steps do not need Node.

## Running only the VATE half

Steps 2–5 are self-contained. They do not import the WIMSE verifier and do not need TypeScript.
