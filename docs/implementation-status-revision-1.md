# Implementation status — revision 1

What this repository implements today, what it deliberately does not, and how to
check either claim. Written for an evaluator who wants a statement they can test
rather than a summary they have to trust.

Pinned facts about this statement:

| Field | Value |
| :--- | :--- |
| Verifier packages | `nti-conformance` (Python), `nti-verify-ts` (TypeScript), `nti-three-domain` (reference domain layer) |
| Report vocabularies | overall `PASS`/`FAIL`/`INCONCLUSIVE`; layer `PASS`/`FAIL`/`INCONCLUSIVE`/`NOT EVALUATED`/`NOT APPLICABLE`; reasons `NOT_EVALUABLE`/`STALE` |
| Exit codes | 0 verified, 1 rejected, 2 undecidable, 64 usage, 65 malformed |
| Reproduction | `tools/evaluator/run.py` (see §4) |

## 1. Implemented

### Evidence verification

* **Receipt schemas.** `nti.receipt.pq/3` (Merkle leaves), `/4` (base receipt with
  `observed_status`), `/5` (authority slot), `/6` (authority slot + authorized
  execution required), `/7` (delegation slot), and `nti.receipt.ed25519/1` for
  classical keys under their own schema. Dispatch is on the `profile`
  discriminator, never on field names.
* **Integrity.** Strict JSON (duplicate keys and non-canonical numbers refused),
  JCS canonicalisation, Merkle-root recomputation under the project's leaf and
  node prefixes, signature verification, and `signing_key_id` against the
  supplied key.
* **Authority.** Status provenance, freshness against a configurable window,
  revocation effective time (not the label), the arrival conclusion, and the
  grant that authorised the effect. Fail-closed: missing or stale provenance is
  `INCONCLUSIVE`, never `PASS`.
* **Independent status source.** `--status-evidence` / `--status-evidence-key` /
  `--status-source` verify a signed `nti.status-response/1` against the receipt:
  signature, subject binding, `response_digest`, source, version, freshness and
  effective revocation time. `--require-status-evidence` makes absence a
  `NOT_EVALUABLE` finding.
* **Provenance.** `authority_evidence` names what an authority answer rests on:
  `issuer_account`, `status_source`, `unverified_status_source`, `absent`, or
  `null` when the layer was not applicable or never reached.
* **Authorization report.** Per-dimension states (`established`, `contradicted`,
  `not_established`) under a named instant policy
  (`authority-at-signing`, `-execution`, `-acceptance`, `-instant`), appended
  publication evidence for authority state, and delegation chains with a depth
  limit.
* **Anchor and clearing layers.** `nti.wimse.interop/3` receipts carry a sixth
  Merkle slot whose value may be `null`; `--trust-store` (`nti.trust.accepted-logs/1`)
  and `--anchor-state` (`nti.anchor.state/1`) are separate inputs by design;
  `--mode high-assurance` makes the anchor mandatory.
* **Two implementations.** Python and TypeScript agree on verdicts, reasons and
  every authorization dimension over the pinned vectors and over generated
  receipts (the 200-case sweep in `test_authorization_parity.py`; recorded results in
  `interop/differential-fuzz`).

### Receiver decisions

* `nti.receiver.decision/1` records: three dispositions
  (`ACCEPT_EVIDENCE_ONLY`, `HOLD`, `REFUSE`), a bounded hold (owner, condition,
  deadline, machine-checkable condition), a recorded evaluation instant that
  reproduces the decision, supersede-without-editing, and receiver-signed
  attestations that fail when the record is edited.
* Receiver policy `nti.receiver.policy/1`, including
  `status_evidence.require_source_signature`, which holds an acceptance that
  rests on the issuer's own account of a status read.

### Published, reproducible artifacts

| Artifact | Directory | Command |
| :--- | :--- | :--- |
| Sealed evidence matrix (8 cases) | `interop/uibc-eight/` | `.venv/bin/python interop/uibc-eight/verify_cases.py` |
| Review matrix (21 cases) | `interop/review-2026-12/` | `.venv/bin/python interop/review-2026-12/verify_cases.py` |
| WIMSE interop vectors (revision 2 and 3) | `interop/wimse-v2/`, `interop/wimse-v3/` | `python -m pytest packages/nti-conformance/tests/test_verdict_layers.py -q` |
| Authorization vectors (15 families) | `interop/authorization-vectors/` | `python -m pytest packages/nti-conformance/tests/test_authorization_vectors.py -q` |
| Delegation vectors | `interop/authorization-v7-vectors/` | `python -m pytest packages/nti-conformance/tests/test_authorization_v7_vectors.py -q` |
| Publication vectors | `interop/authority-publication-vectors/` | `python -m pytest packages/nti-conformance/tests/test_authority_publication.py -q` |
| Three-domain demonstrations | `examples/organization-evidence-exchange/`, `examples/agent-to-agent-delegation/`, `examples/machine-to-machine-reconciliation/` | see `docs/three-domain-quickstart.md` |

Every directory above carries a `MANIFEST.sha256` or `MANIFEST.json`; the
evaluator recomputes them and fails when a file has moved.

## 2. Not implemented

Stated so that its absence is not read as a gap that was overlooked:

* **Selective disclosure / receipt stripping.** No format, no verifier path, no
  test. The design constraint is in `docs/nti-spec-revision-2-plan.md` §5.
* **A receipt profile that mandates the status source's signature.** The
  requirement exists as a receiver policy and as a flag, not as a profile.
* **Refreshing evidence inside a signed receipt.** Records supersede; receipts do
  not change. Re-evaluation produces a new decision.
* **Hardware-backed keys.** `0600` key files only; the provider is a seam for an
  HSM or KMS, and a PKCS#11 path is tested against SoftHSM, not hardware.
* **A production service.** The three-domain service is a reference
  implementation over HTTP with in-memory state; it is not hardened, clustered or
  audited.
* **Any conformance certification, external approval or endorsement.** None is
  claimed anywhere in this repository. Independent evaluations are listed in
  `ADOPTERS.md` as evaluations, not as approvals.
* **Legal or regulatory compliance.** `docs/NTI-EU-AI-Act-MAPPING.md` maps
  artifacts to obligations; it is analysis, not a compliance statement.

## 3. Known limitations

| Limitation | Consequence |
| :--- | :--- |
| Clocks are assumed roughly right | a skewed clock produces `INCONCLUSIVE`, so a receiver may hold evidence that is fine |
| The status source must be a party the receiver chose | a correctly signed answer from an unaccepted source is a `FAIL` |
| `issuer_account` provenance is the default for base receipts | a receiver needing an independent witness must require it, per §2 of the revision-2 plan |
| Keys are files in the demonstrations | key custody is the deployer's problem, and the demos are not an exception |
| The TypeScript implementation covers evidence verdicts only | receiver decisions exist in Python only; a TypeScript decision layer would be a second implementation, not a port |
| Independent evaluations are single-party and pinned to a commit | see `ADOPTERS.md`; none of them is production use |

## 4. One command to check all of it

```bash
.venv/bin/python tools/evaluator/run.py --full --out evaluator-result.json
```

`--full` adds the Python suites. The runner prints the commit and working-tree
state it read, records every command with its exit code, and exits non-zero on
any failed check. It does not tell you the evidence is *true*; it tells you the
implementation still behaves as this statement says.
