# Fixtures

All REHT bytes are vendored, so the reproduction does not need their repository. Provenance is in
`../../reht/inputs/PROVENANCE.md`.

| File | What it is |
| :--- | :--- |
| `../../reht/inputs/njal-c1-mutated-after-signing.json` | an effect changed after the signature |
| `../../reht/inputs/njal-c2-signed-over-mutation.json` | **the #161 case**: the gate signs the mutated effect |
| `../../reht/inputs/njal-c3-authorized-retry.json` | the authorised retry |
| `../../reht/inputs/njal-d-sealed-zero-arrivals.json` | sealed, no arrivals |
| `../../reht/inputs/njal-e-no-observation.json` | no observation recorded |
| `../../reht/inputs/observer/case1..case3` + `case2-authorised-baseline` | their 2026-12-22 observer cases, for the digest question |
| `../../reht/inputs/reht-six-vectors.fixture.json` | the six-vector fixture as published |
| `../../reht/inputs/results.json` | the expected verdict table |
| `../../reht/run_matrix.py` | the runner |
| `../../reht/recompute.py` | recomputes the two digest rules side by side |
| `../../reht/results-a5513c1.json` | the current-tree result, 11 agree / 0 disagree |
| `../../reht/results-published-0.5.1.json` | the same matrix against the PyPI wheel: 6 agree / 5 disagree |
| `../../reht/results-source-0.6.0.json` | the 0.6.0 source run |
| `transcripts/c2-json.txt` | exact current-tree `--json` run for c2, including the skipped-comparison fields |

```console
$ cd reports/participant-evaluations/deliveries/reht
$ sha256sum -c MANIFEST.sha256
```

`MANIFEST.sha256` covers the vendored inputs, including their two observer case files, and the c2
JSON transcript, so the digest question and the JSON surface can be checked from the manifest alone.

## The source-vs-tag distinction

Two of the result files above are the same matrix run against two things that should have been the
same:

- `results-published-0.5.1.json` — the wheel on PyPI. Refuses five cases with exit 64.
- `results-a5513c1.json` — the repository. Eleven agree.

That is a release-provenance defect of ours, recorded rather than repaired: a published wheel cannot
be rewritten, only superseded.
