# Quickstart: run all three domains

Ten minutes, no network, no services. Each domain is two to four programs that
write files into their own `run/` directory and read nothing from each other.

## 0. Prepare

```console
cd /workspace/nti
python -m venv .venv
.venv/bin/python -m pip install --require-hashes -r receipt-conformance.txt
.venv/bin/python -m pip install -e packages/nti-conformance
.venv/bin/python -m pip install -e packages/nti-three-domain
.venv/bin/python -m pip install pytest cryptography
```

Check the baseline before changing anything:

```console
.venv/bin/python -m pytest packages/nti-conformance/tests -q
.venv/bin/python -m pytest integrations/agentic-datacenter -q
```

## 1. Organization to organization

```console
cd examples/organization-evidence-exchange
/workspace/nti/.venv/bin/python demo.py
```

Expected: ten cases, each matching its own expected verdict, ending with
`all cases behaved as expected`. Organization A writes bundles into
`run/bundles/`; organization B verifies them with its own trust store.

What to look at afterwards:

* `run/bundles/clean.json` — the portable bundle, including its `bundle_id`
* `run/reports/clean.verdict.json` — the layered verdict
* `run/trust/org-beta-policy.json` — B's accepted issuers, built from public keys
* `run/state/` — B's replay memory, one file per bundle it has accepted

## 2. Agent to agent

```console
cd examples/agent-to-agent-delegation
/workspace/nti/.venv/bin/python demo.py
```

Expected: twelve cases. The two that matter most:

* `bound` — PASS, with `authorization: PASS` and an authorisation id in the report
* `without-authorization` — INCONCLUSIVE, and the refusal says
  `no_authorization_presented`

The second is the point of the domain. A receipt with a perfect signature and no
authority is not a pass.

Inspect the three documents side by side:

```console
python -m json.tool run/delegations/bound.json     # what A allows
python -m json.tool run/evidence/bound.bundle.json # what B signed, plus the authority
python -m json.tool run/reports/bound.bundle.verdict.json  # what the verifier concluded
```

## 3. Machine to machine

```console
cd examples/machine-to-machine-reconciliation
/workspace/nti/.venv/bin/python demo.py
```

Expected: five reconciliation states, one per case:

```
  clean             MATCHED
  quantity-short    MISMATCH
  output-mismatch   MISMATCH
  no-observation    UNVERIFIED
  dispute           DISPUTED
```

Look at `run/reports/clean.reconciliation.json` and find the `facts` block. The
four entries are the four epistemic categories, and `unverified_external_effect`
stays unverified.

## 4. Prove the three share one protocol

```console
cd /workspace/nti
.venv/bin/python -m pytest tests/three-domain-interop -v
```

Expected: all green. The tests in `test_cross_domain.py` are the interesting
ones: one verifier accepts all three domains, and none of the three accepts
another's evidence as satisfying its own requirement.

## 5. Verify one receipt by hand

A bundle is not a receipt: it is an envelope that contains one. Extract the
receipt first, then verify it:

```console
cd examples/organization-evidence-exchange
/workspace/nti/.venv/bin/python -c "
import json
bundle = json.load(open('run/bundles/clean.json'))
json.dump(bundle['receipt'], open('/tmp/receipt.json', 'w'))"

/workspace/nti/.venv/bin/python -m nti_conformance.cli \
  --receipt /tmp/receipt.json \
  --public-key "$(cat run/keys/org-alpha-2026.pub)"
```

Expected output:

```
PASS: nti.receipt.pq/4 decision=Allow
  integrity: PASS
  authority: PASS
  signer org:alpha (same operator as actor)
```

Add `--json` for the machine-readable form, and
`--expected-payload-hash <digest>` to make the verifier compare the effect the
receipt commits to against one you supply. A different digest is a `FAIL`, and
the message names both.

## 6. Clean up

Every `run/` directory is generated and gitignored. To start over:

```console
rm -rf examples/*/run
```

Nothing outside `run/` is modified by a demonstration, with one exception to be
aware of: `interop/wimse-v3/generate.py` rewrites the published interop vectors
if you run it. Do not run it while preparing a change; the vectors are pinned.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: nti_domain` | package not installed and example run from elsewhere | run the demo from its own directory, or `pip install -e packages/nti-three-domain` |
| `INCONCLUSIVE` where you expected `PASS` | usually a missing observation or a missing authorisation | read the `reasons` of the layer that is not `PASS` |
| `FAIL` on the `replay` layer | the receiver has seen this receipt before | use a fresh `--replay-state` file |
| `nti-conformance not found` | the venv is not active | use the absolute path `/workspace/nti/.venv/bin/python` |
| a demo exits non-zero | a case did not match its expected verdict | the last lines name the case and its expected value |
