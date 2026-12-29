# Quickstart: run all three domains

About ten minutes, no network access once the environment exists, one local HTTPS service on
loopback. Each domain is two to four programs that write files into their own `run/` directory and
read nothing from each other.

Paths below are relative to the repository root. From inside an example directory, the same
interpreter is `../../.venv/bin/python`.

## 0. Prepare

```console
git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
cd Neutral-Trust-Infrastructure
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/receipt-conformance.txt
.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain
```

The lock file already contains `pytest` and `cryptography`. **Install the verifier from the
repository to pin the commit:** the published wheel is `0.6.1` and accepts `--expected-payload-hash`,
but the demonstrations below are the ones in this checkout.

Check the baseline before changing anything:

```console
.venv/bin/python -m pytest packages/nti-conformance/tests -q
.venv/bin/python -m pytest integrations/agentic-datacenter -q
```

## 1. Organization to organization

```console
cd examples/organization-evidence-exchange
../../.venv/bin/python demo.py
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
cd ../agent-to-agent-delegation
../../.venv/bin/python demo.py
```

Expected: fourteen case lines (thirteen cases; the replay case runs twice). The two that matter
most:

* `bound` — PASS, with `authorization: PASS` and an authorisation id in the report
* `without-authorization` — INCONCLUSIVE, and the refusal says
  `no_authorization_presented`

The second is the point of the domain. A receipt with a perfect signature and no
authority is not a pass.

Inspect the three documents side by side:

```console
python3 -m json.tool run/delegations/bound.json     # what A allows
python3 -m json.tool run/evidence/bound.bundle.json # what B signed, plus the authority
python3 -m json.tool run/reports/bound.bundle.verdict.json  # what the verifier concluded
```

## 3. Machine to machine

```console
cd ../machine-to-machine-reconciliation
../../.venv/bin/python demo.py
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
cd ../..    # back to the repository root
.venv/bin/python -m pytest tests/three-domain-interop -q
```

Expected: all green. The tests in `test_cross_domain.py` are the interesting
ones: one verifier accepts all three domains, and none of the three accepts
another's evidence as satisfying its own requirement.

## 5. Verify one receipt by hand

The repository already produced this state in §1; the commands below start from the repository root.

A bundle is not a receipt: it is an envelope that contains one. Extract the
receipt first, then verify it:

```console
cd examples/organization-evidence-exchange
../../.venv/bin/python -c "
import json
bundle = json.load(open('run/bundles/clean.json'))
json.dump(bundle['receipt'], open('/tmp/receipt.json', 'w'))"

../../.venv/bin/python -m nti_conformance.cli \
  --receipt /tmp/receipt.json \
  --public-key "$(cat run/keys/org-alpha-2026.pub)"
```

Expected output:

```
PASS: nti.receipt.pq/4 decision=Allow
  integrity: PASS
  authority: PASS
  note authority PASS rests on status provenance the issuer wrote into the receipt. Those fields are root-bound, so they cannot be edited; they are still the issuer's account. Pass --status-evidence to require the status source's own signature
  authorized execution: not_established
    not_established signer_identity: no expected signer key id was supplied, and the receipt's own key id is a claim by the signer rather than an identity binding
    not_established expected_effect_match: the receipt carries no authority object, so nothing authoriser-bound names the effect that was approved
    not_established authority_validity: the receipt carries no authority object: nothing states who authorised the effect
  NOT-AN-AUTHORIZATION-CLAIM: the verdict above answers whether these bytes are intact and attributable. It does not answer whether the effect was authorised; the dimensions listed are what stands between this receipt and that claim.
  signer org:alpha (same operator as actor)
```

Read the `note` line before the verdict: the authority layer here rests on the
issuer's account of the status, and on nothing the status source signed.

Add `--json` for the machine-readable form, and
`--expected-payload-hash <digest>` to make the verifier compare the effect the
receipt commits to against one you supply. A different digest is a `FAIL`, and
the message names both.

## 6. Over HTTPS instead of files

The exchange service accepts a bundle and answers with the same report the command
line produces. `Receiver` reads one policy file: the trust store, the domain, the
evidence it requires, and the replay policy.

```console
cd ../..    # repository root: the snippet reads the example's generated policy
.venv/bin/python - <<'DEMO'
import json, pathlib
from nti_domain import client, service, state, transport

work = pathlib.Path("/tmp/exchange")
work.mkdir(exist_ok=True)
policy = work / "policy.json"
policy.write_text(json.dumps({
    "schema": "nti.receiver.policy/1",
    "policy_id": "quickstart",
    "domain": "org-to-org",
    # The example's own policy wraps its trust store; the receiver wants the
    # trust store itself, not the wrapper.
    "trust_store": json.loads(pathlib.Path(
        "examples/organization-evidence-exchange/run/trust/org-beta-policy.json"
    ).read_text())["trust_store"],
}))

database = state.Database(work / "state.db")
certificate, key_file = service.make_self_signed_certificate(work / "tls")
http = service.EvidenceServer(
    ("127.0.0.1", 0),
    service.EvidenceService(service.Receiver.load(policy), database),
    certfile=certificate,
    keyfile=key_file,
)
http.run_in_thread()

api = client.EvidenceClient(http.url, ca_file=certificate)
bundle = transport.read("examples/organization-evidence-exchange/run/bundles/clean.json")
print(api.submit(bundle)["final_verdict"])
print(api.submit(bundle)["duplicate"])
http.stop()
database.close()
DEMO
```

Expected: `PASS` then `True`. The second submission is the same bundle, so the
stored report comes back and nothing is adjudicated twice. A receipt presented in a
*different* bundle is a replay, and the receiver's memory fails it.

`three-domain-service.md` documents the endpoints, why a `FAIL` verdict returns
`200`, and what the receiver remembers.

## 7. Replay the published vectors

From the repository root:

```console
.venv/bin/python -m pytest tests/three-domain-interop/test_vectors.py -v
```

Eight delegation cases, three receipt cases and six reconciliation cases, in
`interop/three-domain/cases.json`. A change in behaviour has to change that file on
purpose, which is the point of pinning it.

## 8. Clean up

From the repository root:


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
| `trust_store must be an object with an 'issuers' list` | a whole example policy was passed where a trust store belongs | take the `trust_store` member of the example policy |
| `ModuleNotFoundError: nti_domain` | package not installed and example run from elsewhere | run the demo from its own directory, or `pip install -e packages/nti-three-domain` |
| `INCONCLUSIVE` where you expected `PASS` | usually a missing observation or a missing authorisation | read the `reasons` of the layer that is not `PASS` |
| `FAIL` on the `replay` layer | the receiver has seen this receipt before | use a fresh `--replay-state` file |
| `nti-conformance not found` | the venv is not active | use the absolute path `../../.venv/bin/python` |
| a demo exits non-zero | a case did not match its expected verdict | the last lines name the case and its expected value |
