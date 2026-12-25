# Njål — REHT handoff

Draft for delivery. Nothing here has been sent. This handoff describes the corrected REHT package;
it does not claim that Njål has rerun this revision or agreed with the new output.

## Verified source

- Repository: `https://github.com/abisheakp197/Neutral-Trust-Infrastructure`
- Branch: `main`
- Implementation and package commit: `14fd65715f9d097875766d639a0e24f44ee68277`
- Commit date: 2026-12-25
- The commit is on `origin/main`. Their fixture bytes are vendored, so the reproduction does not
  need REHT's repository or network access.

## What was already established, and what is new

**Already established.** REHT's independent run found that a gate can sign a receipt over a
mutated effect and the default verifier still returns `PASS`. That finding reproduces here on
`njal-c2-signed-over-mutation.json`. The digest question was also answered earlier: the published
observer digest is the SHA-256 of the case file's own bytes, while the six-vector fixture's
`595fed…` reproduces under the canonical-effect rule. Those results are REHT's findings or preserved
measurements; this handoff does not relabel them as NTI's independent validation.

**New in `14fd657`.** The JSON report now states whether an authoriser-bound comparison happened.
On the c2 fixture it says the comparison was skipped, because no authoriser-bound digest was
supplied and the receipt carries no authority object. The receipt still returns PASS/0 without the
opt-in flag. With `--require-authorized-execution` it returns INCONCLUSIVE/2. The new fields are
emitted by both implementations, with the implementation-specific top-level names noted below.

Issue #161 is still open. The correction makes the gap visible and makes the authorisation question
askable; it does not make the comparison mandatory or close the issue. The published PyPI wheel is
still not the tagged source; this handoff does not claim otherwise.

## Fixtures and hashes

All paths are relative to the repository root.

| Path | Purpose |
| :--- | :--- |
| `reports/participant-evaluations/reht/inputs/njal-c1-mutated-after-signing.json` | effect changed after signing |
| `reports/participant-evaluations/reht/inputs/njal-c2-signed-over-mutation.json` | **the #161 case**: the gate signed the mutated effect |
| `reports/participant-evaluations/reht/inputs/njal-c3-authorized-retry.json` | authorised retry |
| `reports/participant-evaluations/reht/inputs/njal-d-sealed-zero-arrivals.json` | sealed, zero arrivals |
| `reports/participant-evaluations/reht/inputs/njal-e-no-observation.json` | no observation |
| `reports/participant-evaluations/reht/inputs/observer/` | REHT's 2026-12-22 observer cases for the digest question |
| `reports/participant-evaluations/reht/inputs/reht-six-vectors.fixture.json` | six-vector digest fixture |
| `reports/participant-evaluations/reht/inputs/results.json` | expected verdict table |
| `reports/participant-evaluations/reht/run_matrix.py` | 11-case runner |
| `reports/participant-evaluations/reht/recompute.py` | digest recomputation |
| `reports/participant-evaluations/reht/results-a5513c1.json` | current-tree result: 11 agree / 0 disagree |
| `reports/participant-evaluations/reht/results-published-0.5.1.json` | PyPI 0.5.1 result: 6 agree / 5 disagree |
| `reports/participant-evaluations/reht/results-source-0.6.0.json` | 0.6.0 source result |
| `reports/participant-evaluations/deliveries/reht/MANIFEST.sha256` | 13 fixture, script and transcript entries |
| `interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub` | the key the c2 gate signed with |

The c2 fixture SHA-256 is
`1285502d297e9ab7d6e99a03f116415aa97d12054c7458bf9bd7bac4907e704a`.

## Commands from the pushed checkout

```console
$ git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
$ cd Neutral-Trust-Infrastructure
$ git checkout --detach 14fd65715f9d097875766d639a0e24f44ee68277
$ python3 -m venv .venv
$ .venv/bin/pip install -e packages/nti-conformance pytest
```

Run from the repository root:

```console
$ R=reports/participant-evaluations/reht

# 11-case matrix
$ .venv/bin/python $R/run_matrix.py --python .venv/bin/python --label my-run

# c2 without the flag: PASS must remain PASS and say the comparison was skipped
$ .venv/bin/python -m nti_conformance.cli \
    --receipt $R/inputs/njal-c2-signed-over-mutation.json \
    --public-key interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub --json

# c2 with the authorisation question: INCONCLUSIVE/2
$ .venv/bin/python -m nti_conformance.cli \
    --receipt $R/inputs/njal-c2-signed-over-mutation.json \
    --public-key interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub \
    --require-authorized-execution

# digest recomputation
$ .venv/bin/python $R/recompute.py

# exact machine-readable c2 run (recorded in transcripts/c2-json.txt)
$ .venv/bin/python -m nti_conformance.cli \
    --receipt $R/inputs/njal-c2-signed-over-mutation.json \
    --public-key interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub --json

# package regression tests
$ .venv/bin/python -m pytest $R -q
```

Hashes:

```console
$ cd reports/participant-evaluations/deliveries/reht
$ sha256sum -c MANIFEST.sha256
```

## Expected JSON for c2 without the flag

```json
{
 "integrity_verdict": "PASS",
 "authority_verdict": "PASS",
 "final_verdict": "PASS",
 "authorization_status": "not_established",
 "authorization_comparison": "skipped",
 "authorization_comparison_basis": "no authoriser-bound effect digest was supplied and the receipt carries no authority object",
 "requires_authorized_execution": false,
 "claims": {
  "authorized_execution": "not_established"
 }
}
```

Exit code 0. With `--require-authorized-execution`, the text output starts
`INCONCLUSIVE: nti.wimse.interop/2 decision=Allow`, the authority layer is `INCONCLUSIVE`, and the
exit code is 2. The 11-case matrix remains **11 agree, 0 disagree**; all c2 adjacent rows keep their
previous verdicts.

**Field names.** Python emits `final_verdict`, `integrity_verdict`, and `authority_verdict`.
TypeScript emits the same new fields and the claim map, but its three existing top-level verdict
keys are `verdict`, `integrity`, and `authority`. The new fields compared here are
`authorization_status`, `authorization_comparison`,
`authorization_comparison_basis`, and `requires_authorized_execution`; they match across the two
implementations.

## What the correction does and does not establish

It establishes that the verifier can report a skipped authorisation comparison explicitly instead
of leaving a bare PASS to be over-read. It does not establish that the effect was authorised when
the caller does not supply an authoriser-bound reference, and it does not make that reference part
of the default invocation.

The date on `results-a5513c1.json` was corrected from `2026-12-15` to `2026-12-24`. That is supported
by the repository record: `results-a5513c1.json` was included in commit `28041ba` at
`2026-12-24T15:10:47Z`, and `EXPECTED_RESULTS.md` states the same execution date. The old date
conflicted with both, so it was treated as a transcription error. No other date was inferred.

## Verification performed here

The maintainer ran the commands on the working tree that was pushed as `14fd657`: the matrix
reported 11 agree / 0 disagree; c2 without the flag was PASS/0 with
`authorization_status: not_established` and `authorization_comparison: skipped`; c2 with the flag
was INCONCLUSIVE/2; `recompute.py` printed five PASS lines; the REHT suite passed 12 tests; the
delivery manifest verified 13/13. The Python and TypeScript new fields and every claim dimension
state matched on c2. The full claim objects are not byte-identical: the implementations quote evidence strings differently (for
example `alg=ML-DSA-87` versus `alg="ML-DSA-87"`), and Python's `claims.policy` is `null` where
TypeScript names its default rule `authority-at-signing`. These are pre-existing representation
differences, outside the authorization fields changed here. These are maintainer-run checks, not
Njål's independent rerun and not participant confirmation.
