# Quickstart: run the synthetic example without Browserbase credentials

No Browserbase account, API key, SDK or network access is needed. Every browser
evidence item is synthetic and labelled as such.

All commands below were run from the repository root on Linux with Python 3.12
and the package versions pinned in step 1.

## 1. Environment

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install ube-foundation==0.5.1 cryptography pytest
.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain
```

Check the install:

```bash
.venv/bin/python -c "import nti_conformance, nti_domain, ube_foundation; print('ok')"
```

```
ok
```

The repository's `requirements/receipt-conformance.txt` lock can be used
instead of the direct `pip install` line; the direct line records exactly what
this integration was tested with. Install `nti-conformance` from the repository:
PyPI 0.5.1 does not accept `--expected-payload-hash`, which this receiver path
uses.

## 2. Enter the example directory

```bash
cd examples/integrations/browserbase
```

## 3. Generate the synthetic browser evidence

```bash
../../../.venv/bin/python synthetic_producer.py --out run/synthetic
```

```
synthetic browser evidence written
  out           : run/synthetic
  data origin   : synthetic
  provider      : none (no Browserbase call)
  session id    : synthetic-session-0001 (synthetic)
  events        : 4 (all synthetic)
  content digest: 89f91b03702c30f51a0c729a46da4e7b1cf040a60db1a884d494ca4c6d9e1de6
  note          : not produced by Browserbase
```

`run/synthetic/` contains `evidence.json`, `identity.json` and
`delegation.unsigned.json`. The evidence is deterministic and matches the frozen
fixture in `fixtures/synthetic-evidence.json`:

```bash
(cd fixtures && sha256sum -c MANIFEST.sha256)
```

```
synthetic-evidence.json: OK
```

## 4. Produce the signed export

```bash
../../../.venv/bin/python produce.py --out run/producer
```

```
synthetic browser evidence produced
  out           : run/producer
  data origin   : synthetic (not Browserbase output)
  session id    : synthetic-session-0001 (synthetic)
  events        : 4 (all marked synthetic)
  content digest: 89f91b03702c30f51a0c729a46da4e7b1cf040a60db1a884d494ca4c6d9e1de6
  evidence digest: d9179351effab5065cb05e97d9c617df8d674683ff57f78a8dc69537e46a70f4
  receipt       : nti.receipt.pq/4 rcpt-browserbase-synthetic-0001 (ML-DSA-87)
  bundle        : run/producer/bundle.json (sha256:...)
  published keys: run/producer/published-keys
```

This writes the export (`bundle.json`, `receipt.json`, `evidence.json`,
`identity.json`, `delegation.json`, `authorization.json`), the published public
keys, local demonstration private keys under `run/producer/keys/` (mode `0600`,
gitignored, never exported), and `meta.json`. The bundle id changes when keys are
regenerated; the evidence digests and receipt id do not.

## 5. Write the receiver's own policy

```bash
../../../.venv/bin/python make_receiver_policy.py \
  --published-keys run/producer/published-keys \
  --out run/receiver/policy.json
```

```
receiver policy written: run/receiver/policy.json
  policy id     : receiver:synthetic-browser-evaluation:2026-12
  expected actor: agent:browser-runner@org:nti-reference-harness
  expected eff. : browser:observe / observe_page
  revoked ids   : []
  trust anchors : receiver-pinned public keys (received out of band)
```

The receiver's expected identity and expected task effect are defined on the
receiver side, not copied from the producer's evidence.

## 6. Verify as the independent receiver

```bash
../../../.venv/bin/python receiver.py \
  --bundle run/producer/bundle.json \
  --policy run/receiver/policy.json \
  --replay-state run/receiver/replay.json \
  --now-ms 1766400000000
```

```
PASS: agent-to-agent receipt=rcpt-browserbase-synthetic-0001
  issuer: org:nti-reference-harness
  issuer_trust: PASS
  integrity: PASS
  authority: PASS
  effect_binding: PASS
  authorization: PASS
    note authorization_bound
  replay: PASS
  delegation_signature: PASS
  delegation: PASS
  delegation_scope: PASS
  identity: PASS
  evidence: PASS
  receiver_policy: PASS
  authority_revocation: PASS
  evidence basis:
    synthetic: True (data_origin=synthetic, provider=none)
    asserted:
      - browser execution events and page content (asserted): Producer-declared browser evidence. The receipt binds its digest, but does not prove the events occurred in a real browser or that Browserbase produced them.
      - observed execution effect (asserted_by_issuer): The receipt's own account of the executed effect. No party independent of the producer confirmed the effect.
    independently verified: issuer_trust, integrity, authority, effect_binding, authorization, delegation_signature, delegation, delegation_scope, identity, receiver_policy, evidence, authority_revocation, replay
  reliance: ACCEPT_EVIDENCE_ONLY
    All receiver-required checks passed. The receiver relies on the evidence only within its stated basis: this is synthetic test evidence, and source authenticity is not established.
  note: The receipt signature and Merkle root establish cryptographic integrity of the signed bytes. The evidence digest binds the supplied browser evidence to the receipt. A digest or signature does not prove that Browserbase produced the evidence, and this example does not claim it did.
```

`--json` prints the full `nti.browserbase.receiver-verdict/1` report. Exit codes:
`0` PASS, `1` FAIL, `2` INCONCLUSIVE, `64` usage, `65` unreadable or an edited
envelope.

Run the same command again with the same `--replay-state` and it reports a
replay `FAIL`. Use a fresh replay path to verify again.

Verify after expiry with `--now-ms 1766407200000` and the same bundle: the
receipt is intact, but the delegation and authorisation are expired, so the
receiver returns `FAIL`.

## 7. Run all eight scenarios

```bash
../../../.venv/bin/python demo.py
```

```
case                  final         exit  reliance               expected      status
---------------------------------------------------------------------------------------
valid                 PASS          0     ACCEPT_EVIDENCE_ONLY   PASS          ok
modified-evidence     FAIL          1     REFUSE                 FAIL          ok
missing-evidence      INCONCLUSIVE  2     HOLD                   INCONCLUSIVE  ok
invalid-signature     FAIL          1     REFUSE                 FAIL          ok
identity-mismatch     FAIL          1     REFUSE                 FAIL          ok
delegation-mismatch   FAIL          1     REFUSE                 FAIL          ok
expired-authority     FAIL          1     REFUSE                 FAIL          ok
revoked-authority     FAIL          1     REFUSE                 FAIL          ok

Evidence basis for the valid case
  synthetic: True (data_origin=synthetic, provider=none)
  asserted: browser execution events and page content; observed execution effect
  independently verified: issuer_trust, integrity, authority, effect_binding, authorization, delegation_signature, delegation, delegation_scope, identity, receiver_policy, evidence, authority_revocation, replay
  reliance decision: ACCEPT_EVIDENCE_ONLY

What a PASS does not establish (from the receiver report)
  - that Browserbase produced the browser evidence, or that any Browserbase session existed
  - that the synthetic browser events describe a real browser run or a real page
  - that the page content is true, complete, lawful or of good quality
  - that the receipt signer's identity was verified beyond the receiver's pinned trust store

all cases behaved as expected
```

Per-case reports are written to `run/cases/<case>/receiver/report.json`.

* `modified-evidence` changes the page text, updates the declared content digest
  to match, and rebuilds the transport envelope. The receipt's root-bound
  evidence digest still catches it.
* `missing-evidence` removes the observation attachment. The result is
  `INCONCLUSIVE` / `HOLD`, never `PASS`.
* `identity-mismatch` is genuinely signed and bound, but by an agent the
  receiver does not accept for this task.
* `delegation-mismatch` presents a different signed delegation than the receipt
  references.
* `revoked-authority` is a receiver-policy revocation; see
  [`LIMITATIONS.md`](LIMITATIONS.md) for the scope of that claim.

## 8. Run the tests

```bash
../../../.venv/bin/python -m unittest -v test_browserbase_integration
```

The suite covers the synthetic producer and frozen fixture, the adapter and its
reuse of `nti_domain.receipts.build`, all receiver scenarios, receiver
independence, the contract's fail-closed live behaviour, and secret/fixture
hygiene. It ends with `OK`. The TypeScript parity test runs automatically when
`packages/nti-verify-ts/node_modules` is installed; otherwise it is reported as
skipped.

## Cleanup

```bash
rm -rf run
```

Nothing outside `run/` is generated. Do not commit `run/`; it contains local
demonstration private keys.
