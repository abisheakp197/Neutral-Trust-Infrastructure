# Run it

Prerequisites: Python 3.9+, the repository virtual environment, the `jcs` package for the oracle
(`pip install jcs`), `pytest` for step 3 (`pip install pytest`), and `rfc8785` for step 4
(`pip install rfc8785`). None is installed by `pip install -e packages/nti-conformance`. No network
needed after that, no Creduent tooling.

```console
$ cd /path/to/Neutral-Trust-Infrastructure

# 1. The two canonicalisers, then the neutral matrix
$ .venv/bin/python reports/participant-evaluations/creduent/jcs_boundary.py \
    --jcs-python .venv/bin/python

# 2. The matrix alone, which is what a participant usually wants first
$ PYTHONPATH=packages/nti-neutral .venv/bin/python -m nti_neutral \
    --vectors reports/participant-evaluations/creduent/vectors

# 3. The oracle doing its job, in the test suite
$ .venv/bin/python -m pytest packages/nti-conformance/tests/test_jcs.py -q

# 4. The oracle cross-checked against a separate RFC 8785 implementation
$ .venv/bin/python reports/participant-evaluations/creduent/jcs_crosscheck.py
```

Expected: step 1 exit 0, step 2 exit 0 with `verdict: gaps` and `gap: 1`, step 3 all pass,
step 4 exit 0 with `15 cases, 0 mismatching`.

## Without `jcs` installed

`--jcs-python` names the interpreter that has it. Without the package, `jcs_boundary.py` prints
`not available` in the canonical column and skips the comparison rather than pretending. Install it
or point `--jcs-python` at an environment that has it.

## If you want to test a real `creduent.json`

Replace the document in `../../creduent/vectors/creduent-integral.json` with yours, keeping the
`demo-rfc8785-ed25519` format and the `signature` field, and run step 2. A rejection there is a
canonicalisation difference and worth sending back with the document; an acceptance means the two
stacks agree on your shape.
