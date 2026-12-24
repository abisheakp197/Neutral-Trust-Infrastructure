# Run it

Prerequisites: Python 3.9+ with the repository's virtual environment (`.venv`), Node 20+, and a
built TypeScript package. `dist/` is not committed, so build it first.

```console
$ cd /path/to/Neutral-Trust-Infrastructure

# 1. Prerequisites
$ python3 -m venv .venv && .venv/bin/pip install -e packages/nti-conformance
$ (cd packages/nti-verify-ts && npm ci && npm run build)    # required: dist/ is gitignored

# 2. The matrix (Python + TypeScript + the modelled lenient reading)
$ .venv/bin/python reports/participant-evaluations/synomosai/proof_matrix.py

# 3. The dependency claim: what does this verifier actually need for ML-DSA-87?
$ .venv/bin/python -c "import importlib.metadata as m; print(m.requires('nti-conformance'))"
$ grep -n "dilithium_py\|cryptography" packages/nti-conformance/src/nti_conformance/cli.py | head
```

Expected exit codes: `0` for all three. Step 2 exits `1` if the two implementations disagree, which
is the point of it. Step 3 prints a list and some import lines; the expected content is in
`EXPECTED_RESULTS.md` §4.

## If `dist/` is missing

`proof_matrix.py` exits 1 with `ERR_MODULE_NOT_FOUND … dist/merkle.js`. That is not a finding about
the verifier; run the build in step 1.

## Running only the Python half

`proof_matrix.py` runs both implementations in one process. If Node is unavailable, the script
fails rather than silently reporting one column; there is no `--python-only` flag and adding one
would be a change to the artefact under test.
