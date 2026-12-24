# Run it

Prerequisites: Python 3.9+, the repository virtual environment, and nothing else. No network, no
VAID tooling, no credentials.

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
