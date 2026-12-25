# Run it

Prerequisites: Python 3.9+, the repository virtual environment with `pip install -e
packages/nti-conformance` and `pip install ube-foundation`, and — for step 5 only — Node 20+ with a
built TypeScript package (`cd packages/nti-verify-ts && npm ci && npm run build`). No network for the
verification steps once those are installed, no VAID tooling, no credentials.

`ube-foundation` is the repository's Rust core, published on PyPI. Only `ed25519_receipt.py` imports
it (for the deterministic Ed25519 key pair); the committed vectors verify without it. If it is
missing, step 1 stops with `ModuleNotFoundError: No module named 'ube_foundation'`.

```console
$ cd /path/to/Neutral-Trust-Infrastructure

# 1. Regenerate the vectors and run all three measurements
$ .venv/bin/python reports/participant-evaluations/vaid/ed25519_receipt.py

# 2. The mixed case: an Ed25519 signature in a document that names nti.receipt.pq/4
$ .venv/bin/python -m nti_conformance.cli \
    --receipt reports/participant-evaluations/vaid/vectors/ed25519-receipt.json \
    --public-key reports/participant-evaluations/vaid/vectors/ed25519.pub
# expected: FAIL, exit 1

# 3. The declared classical profile
$ .venv/bin/python -m nti_conformance.cli \
    --receipt reports/participant-evaluations/vaid/vectors/ed25519-receipt-classical-profile.json \
    --public-key reports/participant-evaluations/vaid/vectors/ed25519.pub
# expected: PASS, exit 0

# 4. The raw signature over the canonical bytes
$ .venv/bin/python -m nti_conformance.cli --alg Ed25519 \
    --public-key reports/participant-evaluations/vaid/vectors/ed25519.pub \
    --message reports/participant-evaluations/vaid/vectors/ed25519-attestation.canonical \
    --signature "$(.venv/bin/python -c "import json;print(json.load(open('reports/participant-evaluations/vaid/vectors/ed25519-attestation.json'))['signature']['value'])")"
# expected: PASS Ed25519 signature verifies, exit 0

# 5. The same two receipts through the TypeScript verifier
$ node packages/nti-verify-ts/dist/cli.js \
    reports/participant-evaluations/vaid/vectors/ed25519-receipt.json \
    --key reports/participant-evaluations/vaid/vectors/ed25519.pub
# expected: verdict: FAIL, exit 1
$ node packages/nti-verify-ts/dist/cli.js \
    reports/participant-evaluations/vaid/vectors/ed25519-receipt-classical-profile.json \
    --key reports/participant-evaluations/vaid/vectors/ed25519.pub
# expected: verdict: PASS, exit 0

# 6. Delegation boundaries on NTI's own `nti.receipt.pq/7` vectors, Python then TypeScript
$ for c in 01-established 03-delegation-widens 04-delegation-chain-broken \
           24-link-key-belongs-to-another-principal; do
    ( cd interop/authorization-v7-vectors/$c && \
      ../../../.venv/bin/python -m nti_conformance.cli --receipt receipt.json \
        --public-key receipt.pub --require-authorized-execution \
        --signer-key-id sha256:8e66c075780f8195025976eeb17e7233d15d9d0bb9e72625b09fbd1f360a5e93 \
        --keyring keyring.json --policy-file policy.json --admission admission.json \
        --authority-state authority-state.json >/dev/null; echo "$c python=$?" )
  done
# expected: 01-established python=0, the other three python=1
$ for c in 01-established 03-delegation-widens 04-delegation-chain-broken \
           24-link-key-belongs-to-another-principal; do
    ( cd interop/authorization-v7-vectors/$c && \
      node ../../../packages/nti-verify-ts/dist/cli.js receipt.json --key receipt.pub \
        --require-authorized-execution \
        --signer-key-id sha256:8e66c075780f8195025976eeb17e7233d15d9d0bb9e72625b09fbd1f360a5e93 \
        --keyring keyring.json --policy-file policy.json --admission admission.json \
        --authority-state authority-state.json >/dev/null; echo "$c typescript=$?" )
  done
# expected: 01-established typescript=0, the other three typescript=1
```

## Exit codes

`0` PASS, `1` FAIL, `2` INCONCLUSIVE, `64` usage error. The distinction between `1` and `2` is the
subject of `EXPECTED_RESULTS.md`: `FAIL` means the evidence contradicts itself, `INCONCLUSIVE` means
the verifier could not answer, and reporting absence as `FAIL` is a different accusation.

## If you want to test your own badge

Put a VAID-produced attestation at `reports/participant-evaluations/vaid/vectors/` in the same JSON
shape and run step 1. The script reads `signature.value`, `scope` and `parent_scope` from it. If
your field names differ, the script will fail loudly rather than silently testing nothing — that is
the intended behaviour and the failure message is worth sending to us.
