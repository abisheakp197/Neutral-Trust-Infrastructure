# NTI evaluator runner

This directory is the reproducible evaluation entry point. It runs without the
maintainer present and exits non-zero on any failed check. It is a maintainer
tool until an external organisation runs it and publishes its own result; the
runner records the commit and working-tree state it saw, not who ran it.

## What it checks

| Check | What it establishes |
| :--- | :--- |
| recorded pin | whether the checked-out commit is the one `PIN.json` names, or how far past it you are |
| fixture manifests | every file covered by an `interop/**/MANIFEST.sha256` still hashes to its pinned value |
| sealed UIBC vectors | the eight sealed cases return the verdict and reason they pin |
| review vectors | the twenty-one review cases return the verdict and reason they pin |
| receiver decision matrix | the reference receiver produces the dispositions, statuses and trust readings in `expected-results.json` |
| two policies, one evidence | the same PASS evidence becomes `ACCEPT_EVIDENCE_ONLY` for one receiver and `REFUSE` for another because their issuer authority scopes differ |
| decision attestation | a receiver-signed record verifies, and a tampered record does not |
| later decision supersedes an earlier one | the earlier record is unchanged and the later record names its digest |
| recorded evaluation instant | a decision reproduces from the instant recorded in its first record |
| Python suites (`--full`) | the conformance, three-domain, agentic-datacenter and interop tests pass |

It does **not** establish that a third party has adopted NTI, that a real-world
action happened, or that a receiver's policy is correct. It also does not give
a TypeScript receiver-decision implementation; the TypeScript verifier covers
evidence verdicts only.

## Pinned environment

Use the commit your evaluation names. `PIN.json` records the commit an external
evaluation should check out, and the runner prints both that commit and the one it
actually read, so a stale pin is visible rather than silent. Evaluating a later
`main` is legitimate; report the commit you used. Do not use `main` as a moving pin
without saying so.

Tested environment for this review:

| Component | Value |
| :--- | :--- |
| Python | 3.13.15 (3.10 or newer is required) |
| Node.js (TypeScript optional) | 24.22.3 |
| OS | Linux x86_64 |
| Verifier package | `0.6.0` from this source checkout |
| Published wheel | `nti-conformance==0.5.1` on PyPI, which does **not** contain `nti_conformance.reliance`; do not install it for this kit |

No Docker, database, HSM, GPU or network service is required after installation.
A container is optional. No Dockerfile is shipped because an unpinned base image
would weaken the pin; if a container is required, build from a digest-pinned
`python:3.13-slim` image and use the hashed requirements file below.

```bash
git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
cd Neutral-Trust-Infrastructure
git checkout <the commit your evaluation names>
git rev-parse HEAD

python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install --require-hashes -r requirements/receipt-conformance.txt
.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain
```

`requirements/receipt-conformance.txt` pins every Python dependency by hash.
The two editable installs are required because the published wheel is behind the
source.

## Run

Fast fixture and receiver checks:

```bash
.venv/bin/python tools/evaluator/run.py --out evaluator-result.json
```

Add the Python suites:

```bash
.venv/bin/python tools/evaluator/run.py --full --out evaluator-result.json
```

Exit codes: `0` all checks passed, `1` at least one check failed, `2` wrong
Python version. The JSON result includes the source commit, working-tree state,
environment, every command, exit code and truncated output, and the differences
from the expected matrix. Keep it with your report; do not edit it.

## Expected results

[`expected-results.json`](expected-results.json) is the deterministic matrix for
the reference receiver policy plus `interop/uibc-eight/trust-store.json` at
`--decided-at 2026-12-27T00:00:00Z`. It keeps these vocabularies separate:

| Evidence verdict | Receiver disposition | Receiver decision status |
| :--- | :--- | :--- |
| `PASS`, `FAIL`, `INCONCLUSIVE`, `NOT_EVALUABLE`, `STALE` | `ACCEPT_EVIDENCE_ONLY`, `HOLD`, `REFUSE` | `COMPLETE`, `NOT_EVALUABLE` |

`NOT_EVALUABLE` in the evidence column is a verifier reason code; the receiver
status of the same name means the receiver could not form a complete decision.
They are not interchangeable. A different receiver policy may reach a different
disposition over the same evidence, which is why the matrix names its policy.

## Two receivers, one evidence set

The runner embeds the same public keys and the same evidence in two policies:

- a receiver that scopes the issuer to `capabilities: ["*"]` accepts the clean
  case;
- a receiver that scopes the same issuer to `capabilities: ["reports:read"]`
  refuses the same case with `issuer_not_authorized_for_action`.

Both records carry the same `evidence.final_verdict: PASS`; the difference is in
`disposition`, `trust.issuer_authorized` and `reliance.reason`. NTI does not
decide which receiver is right.

## Attestation

The runner generates a temporary ML-DSA-87 key with mode `0600`, signs one
decision, verifies it with `nti_conformance.reliance.verify_attestation`, and
checks that changing the disposition makes verification fail. The attestation
shows which named receiver signed which policy digest and record digest. It
does not show that the decision was correct.

## Evidence levels

| Level | What it means | What this directory can show |
| :--- | :--- | :--- |
| Maintainer verification | the author ran the checks | yes |
| Independent technical reproduction | an external engineer ran them on their own machine and published the result | only the external engineer can establish this |
| Operational integration | an organisation used NTI in a live workflow and recorded its own reliance decision | not established by any fixture |

Running this runner is maintainer verification until someone else runs it. Do
not describe it as adoption.

## Report

Use [`../../docs/evaluator-report-template.md`](../../docs/evaluator-report-template.md)
for an external report. Send the completed report, the `evaluator-result.json`
and any differences to the public issue tracker. Do not include private keys.
