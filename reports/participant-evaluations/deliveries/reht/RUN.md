# Run it

Prerequisites: Python 3.9+ and the repository virtual environment. No network: their bytes are
vendored.

```console
$ cd /path/to/Neutral-Trust-Infrastructure
$ R=reports/participant-evaluations/reht

# 1. The 11-case matrix, default invocation
$ .venv/bin/python $R/run_matrix.py --python .venv/bin/python --label main-2026-12-24
# expected: 11 agree, 0 disagree
# The label only names the output file; any label works.

# 2. Their exact case, asked the authorisation question
$ .venv/bin/python -m nti_conformance.cli \
    --receipt $R/inputs/njal-c2-signed-over-mutation.json \
    --public-key interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub \
    --require-authorized-execution
# expected: INCONCLUSIVE, exit 2

# 3. The same case without the flag, as JSON: PASS is not an authorisation claim
$ .venv/bin/python -m nti_conformance.cli \
    --receipt $R/inputs/njal-c2-signed-over-mutation.json \
    --public-key interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub --json
# expected: final_verdict PASS, authorization_status not_established,
#           authorization_comparison skipped, requires_authorized_execution false
# A recorded run is in transcripts/c2-json.txt.

# 4. The digest recomputation
$ .venv/bin/python reports/participant-evaluations/deliveries/reht/recompute.py
# expected: five PASS lines; observed_effect_digest == rule B, and rule A does not reproduce it

# 5. The tests that keep the matrix honest
$ .venv/bin/python -m pytest $R -q
# expected: 12 passed
```

## Notes on step 2

`--require-authorized-execution` is the flag that turns "are these bytes intact?" into "was this
effect authorised?". Without it the same receipt returns `PASS`/exit 0, and that difference is the
finding.

The key is theirs, from the vendored external material at
`interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub` — that is the key their gate signed
with, and `run_matrix.py` uses the same path (`KEY` at line 25). The authoritative output is:

```
INCONCLUSIVE: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: INCONCLUSIVE
    ?    authorized execution was required and is not established: signer_identity not_established,
         expected_effect_match not_established, authority_validity not_established,
         evaluation_time_validity not_established
```

## Pin

Their material was fetched from `github.com/rrglab/heimel` at commit `2b8df37`
(2026-12-23T12:11:39+01:00). `FIXTURES.md` records what was taken and from where.
