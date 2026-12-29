# Pinned evaluation package

Everything an external evaluator needs, pinned to one commit, with expected
outputs and a stated scope. This is the package to hand to a team that has agreed
to evaluate NTI but does not want a call first.

| Field | Value |
| :--- | :--- |
| Repository | `https://github.com/abisheakp197/Neutral-Trust-Infrastructure` |
| Pin | the tag named in `tools/evaluator/PIN.json` (`evaluation-2026-12-26-r2`), which resolves to one commit |
| Verifier | `nti-conformance` source in the pin, or the published wheel `0.6.1`, which carries the same modules (`nti_conformance.reliance` included) |
| Python | 3.13 (3.10 or newer required) |
| Node.js | 22 or newer, only for the TypeScript half |
| Runner | `tools/evaluator/run.py`, see `tools/evaluator/README.md` |
| Report template | `docs/evaluator-report-template.md` |
| Scope | evidence verdicts, receiver decisions, published vectors, two-implementation parity |

## 1. Install

```bash
git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
cd Neutral-Trust-Infrastructure
git checkout "$(python3 -c 'import json;print(json.load(open("tools/evaluator/PIN.json"))["tag"])')"
git rev-parse HEAD

python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install --require-hashes -r requirements/receipt-conformance.txt
.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain
```

Optional TypeScript half:

```bash
cd packages/nti-verify-ts && npm ci && npm run build && npm test && cd -
```

## 2. Run

```bash
.venv/bin/python tools/evaluator/run.py --full --out evaluator-result.json
```

Exit 0 means every check passed. The JSON records the commit and working-tree
state it read, every command with its exit code, and any deviation from the
expected matrix. There are 18 checks: 1 pin, 9 manifest, 2 fixture matrices, 5 receiver
checks, and with `--full` the Python suites as a nineteenth. The first line states whether
the tree you checked out is the pinned commit or how far past it you are.

## 3. Expected results at the pin

| Check | Expected |
| :--- | :--- |
| manifests | every `interop/**` manifest matches |
| sealed matrix (`interop/uibc-eight`) | 8 of 8 as expected |
| review matrix (`interop/review-2026-12`) | 21 of 21 as expected |
| receiver matrix | every disposition, status and trust reading matches `expected-results.json` |
| two policies, one evidence | one `ACCEPT_EVIDENCE_ONLY`, one `REFUSE` over the same `PASS` |
| attestation | verifies, and fails when the record is edited |
| supersede | earlier record unchanged, later record names its digest |
| recorded instant | the decision reproduces from the instant in its record |

Verdict vocabulary you should expect to see, kept separate on purpose:

| Level | Values |
| :--- | :--- |
| overall verdict | `PASS`, `FAIL`, `INCONCLUSIVE` (exit 0, 1, 2) |
| layer state | `PASS`, `FAIL`, `INCONCLUSIVE`, `NOT EVALUATED`, `NOT APPLICABLE` |
| reason code | `NOT_EVALUABLE`, `STALE` |
| receiver disposition | `ACCEPT_EVIDENCE_ONLY`, `HOLD`, `REFUSE` |
| receiver decision status | `COMPLETE`, `NOT_EVALUABLE` |

## 4. What this package can establish

- the published vectors return their pinned verdicts, reasons and exit codes;
- the Python and TypeScript implementations agree over the pins and over generated
  receipts;
- a receiver can be pushed from acceptance to `HOLD` or `REFUSE` by evidence and
  policy alone;
- the report names what an authority answer rests on (`authority_evidence`), and a
  receiver can require the status source's own signature;
- a decision record is reproducible from its recorded instant and cannot be edited
  without failing attestation.

## 5. What it cannot establish

- that any receipt describes something that happened in the world;
- that any organisation has adopted NTI, that any participant has endorsed it, or
  that any body has certified it;
- that the verifier is correct — only that two implementations agree, and that the
  pinned cases behave as published;
- anything about selective disclosure, which is not implemented (see
  `docs/nti-spec-revision-2-plan.md` §5).

## 6. A second package, by area

`reports/evidence-packages/ravindra-evaluation/` is the same evidence organised
by question rather than by suite: receiver-side authorization, delegation
integrity, replay, execution evidence, revocation and applied-at ordering,
receiver governance, status provenance, and Python/TypeScript agreement. One
command runs 63 sealed cases through both verifiers and compares each against the
expectation pinned in the case; see its `README.md`. It adds no fixtures, so it
cannot drift from the suites above.

## 7. Reporting

Use `docs/evaluator-report-template.md`, attach `evaluator-result.json` unchanged,
and include the pin. If a check fails, that is the useful outcome: include the
command, the observed output and the expected value, and open an issue with the
label for interoperability problems (see `docs/technical-evaluation-guide.md` §7).

Nothing in this package requires contacting the maintainer, and no result needs
approval before publication. If you publish, `ADOPTERS.md` §4 is where an
independent reproduction is listed, on your terms, once you say so.
