# Running the evaluation package

## Prerequisites

| Need | Why | Check |
| :--- | :--- | :--- |
| Python 3.10 or newer | the verifier and this runner | `python3 --version` |
| `pip` with network access | `dilithium-py`, `cryptography` | `pip --version` |
| Node 20 or newer (optional) | the TypeScript verifier and area 8 | `node --version` |
| `npm` (optional) | to install and build the TypeScript verifier | `npm --version` |

Without Node the package still runs: it reports the Python side only and records
`"node": false` in `results/all.json`. Area 8 is then not evaluated, and the
package does not claim it was.

Nothing here needs a network service, a credential or a signing key of your own.
Every key in the cases is a published test key, and every status statement is a
file.

## Install

```
git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
cd Neutral-Trust-Infrastructure
git checkout evaluation-2026-12-26-r2

python3 -m venv .venv
. .venv/bin/activate
pip install -e packages/nti-conformance

cd packages/nti-verify-ts && npm ci && npm run build && cd ../..
```

`pip install -e` uses the working tree, so what you run is the commit you
checked out. If you would rather test the published artefact, install
`nti-conformance==0.6.1` instead and leave the checkout in place for the cases.

## Run

```
python reports/evidence-packages/ravindra-evaluation/run_evaluation.py
```

Exit codes: `0` every case matched, `1` at least one did not, `64` the runner is
not inside a checkout. It finds the cases relative to its own path rather than the
working directory, so you can invoke it from anywhere; `64` means `interop/` is
missing beside it.

To keep the machine-readable record only:

```
python reports/evidence-packages/ravindra-evaluation/run_evaluation.py --json
```

## What a good run prints

```
ok        1. Receiver-side authorization         v7/01-established                         python=PASS typescript=PASS
ok        1. Receiver-side authorization         v7/02-capability-outside-scope            python=FAIL typescript=FAIL
...
ok        6. Receiver governance and HOLD        10 rows

64 records, 0 mismatches, results in reports/evidence-packages/ravindra-evaluation/results/all.json
```

Each line is one case: the area, the suite and case name, then the verdict each
implementation returned. `ok` means the verdict, the exit code, the layer
verdicts, the dimension states and the reasons all matched the expectation
pinned in the case, *and* that the two implementations returned the same answer.
A `MISMATCH` line names the field that disagreed and both values.

`results/all.json` holds the same thing with the full layer output per case, so
you can read the reasoning rather than the summary. It is rewritten on every run
and is deliberately not pinned in `MANIFEST.sha256`: a re-run on another machine
legitimately produces different bytes.

## Verifying the cases themselves

The runner trusts the cases, so check the cases first. Each suite carries its own
manifest:

```
for m in interop/*/MANIFEST.sha256 interop/external/*/MANIFEST.sha256; do
  (cd "$(dirname "$m")" && sha256sum -c MANIFEST.sha256 --quiet) || echo "FAILED $m"
done
```

A manifest that fails means the case bytes are not the ones the expectation was
written for, and the run below it proves nothing.

## Troubleshooting

| Symptom | Cause |
| :--- | :--- |
| `ModuleNotFoundError: nti_conformance` | the venv is not active, or `pip install -e packages/nti-conformance` was not run |
| every line says `python: exit 64` | the CLI was called without `--public-key`; the runner always passes one, so this means a local edit to `run_evaluation.py` |
| `typescript: ... dist/cli.js` errors | `npm run build` was not run, or `node_modules` is missing |
| `64` exit with no table | `interop/` is missing beside the runner: it was copied out of the checkout, or the checkout is sparse |
| `MISMATCH` on `trust.issuer_authorized` | the receiver's trust store was edited; restore `interop/uibc-eight/trust-store.json` |
| `MISMATCH` on a `dimensions` entry | the verifier's rule set changed after the case was pinned — report it, do not edit the case |

## Reporting a result

Send back `results/all.json`, the commit you ran (`git rev-parse HEAD`) and your
`node --version` / `python3 --version`. `REPORT_TEMPLATE.md` is the short form if
you would rather write prose.
