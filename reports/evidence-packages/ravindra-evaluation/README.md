# Evaluation package — receiver-side authorization, delegation, replay, revocation ordering

For an external engineering team asked to evaluate NTI's authorization and
execution-evidence behaviour. It answers one question with sealed cases and a
command you run yourself: *do both implementations answer these cases the way
the repository says they do, and do they agree with each other?*

It is not a claim that anyone has adopted NTI, and it is not a report on the
reviewer's own system. Nothing in this package was produced by the requester.

## The eight areas

| Area | What it asks | Cases |
| :--- | :--- | ---: |
| 1. Receiver-side authorization | does the receipt's claim match the decision the receiver was admitted to make? | 12 |
| 2. Delegation integrity | does a delegated grant stay inside its parent, in scope, in time and in signature? | 16 |
| 3. Replay resistance | is a second redemption, an equivocating log or a duplicate across logs refused? | 3 |
| 4. Execution evidence verification | does an intact receipt verify, and does an edited one fail? | 6 |
| 5. Revocation and applied-at ordering | was the withdrawal applied by *this* receiver before the instant it answered for? | 17 |
| 6. Receiver governance and HOLD | does the reference receiver turn evidence verdicts into bounded dispositions? | 10 rows |
| 7. Status evidence provenance | is a status response bound to the receipt, fresh, and from the source it names? | 9 |
| 8. Python/TypeScript agreement | do the two verifiers return the same verdict, layers and dimensions on every case above? | all |

Every case already exists in this repository under `interop/`, sealed by its own
`MANIFEST.sha256`. This package adds no fixtures and re-seals nothing, so a case
that changes has to change in one place.

## Run it

```
git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
cd Neutral-Trust-Infrastructure
python3 -m venv .venv && . .venv/bin/activate
pip install -e packages/nti-conformance
(cd packages/nti-verify-ts && npm ci && npm run build)
python reports/evidence-packages/ravindra-evaluation/run_evaluation.py
```

The last command prints one line per case, `ok` or `MISMATCH`, and exits 0 only
if every case matched its pinned expectation in both implementations and the two
implementations agreed. Without a Node build it runs the Python side only and
says so in `results/all.json` (`"node": false`); area 8 is then not evaluated.

`RUN.md` has the prerequisites, the exact commands and what a good run prints.
`EXPECTED_RESULTS.md` has the table of what each case should answer.
`LIMITATIONS.md` says what this package does not establish. `REPORT_TEMPLATE.md`
is the shape of the report to send back.

## Result at the pin

Measured on `evaluation-2026-12-26-r2` (`abcce08`), `nti-conformance` 0.6.1:

```
64 records, 0 mismatches
```

| Area | PASS | FAIL | INCONCLUSIVE |
| :--- | ---: | ---: | ---: |
| 1. Receiver-side authorization | 4 | 8 | 0 |
| 2. Delegation integrity | 3 | 11 | 2 |
| 3. Replay resistance | 0 | 3 | 0 |
| 4. Execution evidence verification | 3 | 2 | 1 |
| 5. Revocation and applied-at ordering | 1 | 3 | 13 |
| 6. Receiver governance and HOLD | 10 rows, dispositions as pinned | | |
| 7. Status evidence provenance | 1 | 3 | 5 |
| 8. Python/TypeScript agreement | 63 cases, 0 disagreements | | |

The three-valued split is the point, not a defect: `INCONCLUSIVE` is what the
verifier says when the evidence cannot answer the question, which is most of
area 5 — a receiver that never recorded a withdrawal cannot be shown to have
applied one.

## What this package is not

- Not an adoption record. A run of this package says the code behaves as
  documented on this machine; it says nothing about who uses NTI.
- Not a security audit. The cases test the rules the repository states; they do
  not test whether those rules are the right rules for your organisation.
- Not a statement about the real world. A `PASS` here means the bytes are
  intact, signed by the expected key and consistent with the authority evidence
  supplied. It does not mean the described action happened.

## Pin

| | |
| :--- | :--- |
| Tag | `evaluation-2026-12-26-r2` |
| Commit | `abcce08` |
| Verifier | `nti-conformance` 0.6.1 |
| Release record | `reports/releases/0.6.1.json` |
| Status of open items | `reports/STATUS.md` |
