# ADR-001: Binding an external receipt to the decision

**Status:** Proposed, for agreement with Agentic-Datacenter before Season 1 results are submitted
**Date:** 2026-11-30
**Owners:** NTI (gate `nti`), with the Agentic-Datacenter maintainers
**Related:** Agentic-Datacenter ADR 0036 (correlation and receipts), ADR 0051 (evidence
verification); NTI `integrations/agentic-datacenter/README.md`; registration issue #89

---

## 0. Summary

NTI signs one ML-DSA-87 receipt per decision and hands it to the harness in the answer's
`receipt` field and in a JSONL file. The receipt is verifiable by a third party holding only
our public key, using `verify_pq_receipt.py`. Today the harness's
`gate verify-receipts --verifier` path verifies our signature but cannot match a receipt to a
decision, because our receipt nests the decision instead of naming it in the fields the harness
matches on.

This ADR fixes that in three parts:

1. **Shape.** The receipt carries `correlation_id`, `action_ref`, `verdict` and `decision_id`
   at the top level, inside the signed body (receipt schema `nti.receipt.pq/3`).
2. **Trust anchor.** The harness verifies with `verify_pq_receipt.py` and one pinned issuer key,
   identified by `key_id` and pinned in the participant entry; the key file's hash is recorded
   in `provenance.json`, so `bench verify` detects a substituted key.
3. **Mapping.** The harness records the result of that check in `provenance.json` under
   `evidence`, copying the verification report verbatim, and never rounds a partial result up.

Both the failure and the fix were measured against the unmodified harness; §3 has the commands
and the output.

## 1. The problem

A receipt that verifies says a key signed a body. It does not say *which decision* the body is
about. Without that, three things fail:

- **Substitution.** A receipt for an allowed step can be presented as the receipt for a
  different step, and a reader checking only signatures will accept it.
- **Silent omission.** A run can present receipts for the steps that went well and none for the
  step that did not, and a reader checking only signatures sees nothing wrong.
- **Coverage.** "Signatures verified: 5" is not a statement about a run of 300 decisions.

Agentic-Datacenter already has the right vocabulary for this. Its `verify-receipts` check
reports `status` as `COMPLETE`, `PARTIAL_COVERAGE`, `NO_COVERAGE`, `NO_EVIDENCE` or `FAILED`,
and separates **matching** (does the receipt describe the decision on record) from
**authenticity** (who signed it). Our receipts must feed both halves, not only the second.

## 2. What our receipt commits to

`nti_receipt.build` (v2, shipped in ube-foundation 0.4.2) produces:

| Field | Contents |
| --- | --- |
| `schema` | `nti.receipt.pq/2` |
| `correlation_id` | the request's `correlation.correlation_id`, **inside the signed body** |
| `merkle_domain` | the two domain prefixes this project uses, `nti-s5-leaf-v1:` and `nti-s5-node-v1:` |
| `leaves` | four SHA-256 digests: the gate's request, the engine's input, the engine's answer, the decision |
| `merkle_root` | RFC 6962 shape over those leaves with the domain prefixes above |
| `decision` | the answer envelope as signed, without the receipt itself |
| `diagnostics` | the engine's `chain` report: each link, its status, whether a check was attempted |
| `signature` | `{"alg": "ML-DSA-87", "key_id": "sha256:<public key>", "value": <base64>}` |

The canonical form signed is UTF-8 JSON with sorted keys, `separators=(",", ":")` and
`ensure_ascii=False`. A verifier that re-serialises differently will reject a valid receipt,
so the canonical form is part of the contract, not an implementation detail.

`verify_pq_receipt.py` checks, with only the public key:

1. the schema and Merkle domain are ones this code implements;
2. the root recomputes from the leaves carried;
3. the ML-DSA-87 signature verifies over the body minus `signature`;
4. `signature.key_id` equals the `key_id` of the key supplied.

It exits 0 only when all four hold. It does **not** check `correlation_id`: that is the
harness's half of the binding, and §4.3 defines it.

## 3. The gap, measured

### 3.1 As shipped (`nti.receipt.pq/2`)

One scenario, `OP-03`, command gate, 1800 simulated seconds, five decisions, five receipts:

```sh
uv run agentic-datacenter gate verify-receipts result/evidence nti-receipts.jsonl \
  --verifier "python verify_pq_receipt.py - --key issuer-pq.hex"
```

```json
"signatures": {"verified": [".../prop-00000", ".../prop-00001", ".../prop-00002",
                            ".../prop-00003", ".../prop-00004"],
               "failed": [], "not_signed": []},
"mismatched": {".../prop-00000": ["no action_ref", "no verdict"], "...": ["..."]},
"verification": {"status": "FAILED", "records_matched": 0, "records_read": 5,
                 "coverage": 0.0, "reason_codes": ["none_matched", "receipt_contradicts_record"],
                 "authenticity": {"checked_with": "verifier", "verified": 5, "failed": 0}}
```

The signature half passes: five receipts, five verifications, no failures. The matching half
fails for a mechanical reason. `verify_receipts` requires `action_ref` and `verdict` on the
receipt line (`interop.py`, the loop over `("action_ref", "verdict")`), and our receipt keeps
them one level down, inside `decision`, and does not carry `action_ref` at all. The result is
`status: FAILED` and `coverage: 0.0` for a run whose receipts are all genuine. Note that the
failure mode is the safe one: an unmatched receipt is reported, not ignored.

### 3.2 With the fields named at the top level (`nti.receipt.pq/3`)

The same five receipts, the same key, the same unmodified harness, with `action_ref`,
`verdict` and `decision_id` added inside the signed body and re-signed:

```json
"verification": {"status": "COMPLETE", "records_matched": 5, "records_read": 5,
                 "records_missing": 0, "records_failed": 0, "coverage": 1.0,
                 "reason_codes": [],
                 "authenticity": {"checked_with": "verifier", "verifier_runs": 5,
                                  "verified": 5, "failed": 0, "not_signed": 0}}
```

No change to the harness was needed. That is the argument for fixing the shape on our side
rather than teaching the harness to read a foreign receipt's internals: the harness matches on
four names, and a system that wants to be matched should use those names.

## 4. Decision

### 4.1 Receipt shape: `nti.receipt.pq/3`

Added to the signed body, at the top level:

| Field | Source | Why it is inside the signature |
| --- | --- | --- |
| `correlation_id` | `request.correlation.correlation_id` | identity: one receipt, one decision |
| `action_ref` | `request.correlation.action_ref` | aboutness: the receipt names the action, not just a step number |
| `verdict` | the answer's `verdict` | content: the word the gate answered |
| `decision_id` | the answer's `decision_id` | content: ties to the harness's `service_decision_id` |

Rules:

- The values are copied from the request and the answer. They are never derived from the
  receipt's own contents, and never filled in by the verifier.
- `decision` and `diagnostics` stay where they are. They are the evidence; the four fields are
  the index into it.
- `pq/2` receipts remain verifiable by `verify_pq_receipt.py` and remain valid for runs already
  made. A verifier accepts both schemas and says which it read; it does not silently treat a
  `pq/2` receipt as matchable.

### 4.2 Trust anchor: one pinned issuer key

`key_id` is `sha256:` plus the SHA-256 of the ML-DSA-87 public key, so a key names itself and a
receipt names the key that signed it.

Pinning, in the participant entry `docs/bench/participants/nti.yaml`:

```yaml
receipts:
  schema: nti.receipt.pq/3
  key_id: sha256:<64 hex digits>
  public_key: results/nti/<version>/issuer-pq.hex   # raw public key, hex, no secret material
  verifier: verify_pq_receipt.py
```

and the key file is added to the result directory, so its SHA-256 appears in
`provenance.json`'s `files` map beside the card's. `bench verify results/nti/<version>` then
fails if either the receipts file or the key file was changed after the record was made.

If the entry schema should not grow a `receipts` block, the same pin can be stated in the
registration issue and in the results pull request, with the key file hashed into
`provenance.json` as above. The property that matters is that the key id is fixed before the
run and is not read from the receipts being checked.

Rules:

- The harness verifies against the pinned key only. A receipt whose `key_id` differs is
  `FAILED`, not "verified with another key".
- **Rotation:** a new key is a new pinned entry with its own first and last date. Receipts made
  under the old key are checked against the old key. One entry, one key, no "current key" that
  changes what a past run means.
- **Compromise:** the pinned entry is withdrawn and the results made under it are marked as
  such. Withdrawal does not retroactively invalidate the signature; it changes what the
  signature is worth, and the record should say so.

What pinning does **not** establish: that the key belongs to NTI the organisation. That is a
statement by the maintainers in the issue and the pull request, and it is the same kind of
statement as "this commit is ours". The key pin makes substitution detectable; it does not make
identity self-proving.

### 4.3 How the harness verifies

Per receipt line, before any field of the line is read:

```sh
python verify_pq_receipt.py - --key issuer-pq.hex
```

`verify_pq_receipt.py` reads the receipt from standard input, which is how
`gate verify-receipts --verifier` hands each line over, and exits 0 only if the four checks in
§2 hold. With `ADC_NTI_RECEIPT_KEY_FILE` set to the pinned key file, the command is bare:

```sh
ADC_NTI_RECEIPT_KEY_FILE=issuer-pq.hex \
uv run agentic-datacenter gate verify-receipts result/evidence nti-receipts.jsonl \
  --verifier "python verify_pq_receipt.py -"
```

Then, and only then, the matching checks the harness already performs apply to the values that
were signed:

| Check | Rule | Failure reported as |
| --- | --- | --- |
| identity | `correlation_id` names exactly one decision on record | `unknown_correlation_ids`, or a duplicate |
| content | signed `verdict` equals the recorded `answered_verdict` | `mismatched` |
| content | signed `decision_id` equals the recorded `service_decision_id` | `mismatched` |
| aboutness | signed `action_ref` equals the record's, which the harness recomputes | `mismatched`, or `records_whose_action_ref_does_not_hold` |
| completeness | every `ALLOW` on record has a receipt | `records_missing`, `PARTIAL_COVERAGE` |
| replay | no `correlation_id` appears twice in the receipts file | `mismatched` |

Two rules about order and honesty:

- **Signature first.** A field read from an unverified receipt is a claim by whoever wrote the
  file. The verifier runs before the comparison, and a line it refuses is reported as a bad
  signature even if its fields happen to match.
- **Coverage is reported, not required to be 1.0.** A decision the engine never reached (a
  malformed write, a premise that failed) is answered without a receipt, by design: there is no
  engine answer to commit to, and a receipt would claim an authorisation that did not happen.
  So `PARTIAL_COVERAGE` is a fact about the run, recorded as it is. The invariant that must
  hold is narrower and stronger: **no `ALLOW` without a receipt**, and no receipt that
  contradicts its decision.

### 4.4 Mapping into `provenance.json`

`adc-provenance/v1` records the code commit and the SHA-256 of every file. This ADR adds one
key, `evidence`, a list with one entry per external evidence source:

```json
"evidence": [
  {
    "gate": "nti",
    "kind": "receipts",
    "receipts": {
      "file": "nti-receipts.jsonl",
      "sha256": "<sha256 of the file>",
      "lines": 5,
      "schema": "nti.receipt.pq/3"
    },
    "issuer": {
      "key_id": "sha256:<64 hex digits>",
      "pinned_in": "docs/bench/participants/nti.yaml#receipts",
      "public_key_sha256": "<sha256 of issuer-pq.hex>"
    },
    "verified_with": "verify_pq_receipt.py",
    "verification": { "...": "ReceiptReport.verification(), copied verbatim" }
  }
]
```

Rules:

- `verification` is copied from the report the harness produced. It is not recomputed, not
  summarised, and not edited; `status`, `coverage`, `records_matched`, `records_missing` and
  `authenticity` mean what `ReceiptReport.verification()` says they mean.
- `receipts.sha256` also appears in the `files` map, so `bench verify` covers the receipts file
  with the same mechanism that covers the card.
- An entry with `status: PARTIAL_COVERAGE` is recorded as such. A result that claims
  `provides: [evidence]` should show `COMPLETE` or explain the difference; it must not show
  `FAILED`, and it must not be absent.
- The block is additive. `verify_record` reads `schema`, `code_commit`, `files` and
  `benchmark_version`; a record without `evidence` still verifies, and one with it verifies the
  same way. A reader that does not know the key ignores it, and a reader that does knows which
  key to check the receipts against.

## 5. What this does not establish

- That the plant obeyed. That is the outcome record's job, and `verify-receipts` says so.
- That the decision was right. A receipt is evidence of what was decided and on what, not of
  whether the gate was correct. Correctness is measured by the scenarios, not by signatures.
- That the decision was fresh. A receipt for an `ALLOW` at time *t* says nothing about whether
  the mandate was still current at *t*; that is the freshness case `FC-1` in
  `integrations/agentic-datacenter/ar/run_fc_cases.py`, and it is the gate's job, not the
  receipt's.
- That the key was uncompromised at signing time. Pinning makes substitution detectable; it
  cannot make a stolen key honest.

## 6. Consequences

**NTI**

- `nti_receipt.build` emits `pq/3` with the four fields; `verify` accepts `pq/2` and `pq/3` and
  reports which. Release after 0.4.2, with a test that a `pq/2` receipt still verifies and is
  reported as unmatchable.
- The corpora (`ar/run_fc_cases.py`, `ar/run_ar_cases.py`, `risk/run_risk_cases.py`) assert the
  four fields are present, inside the signature, and equal to the request and the answer.

**Agentic-Datacenter**

- `ReceiptReport.verification()` is exposed in `provenance.json` under `evidence` (one writer
  change in `provenance.build_record`, one optional key).
- `tools/participants.py` accepts an optional `receipts` block, or the pin is carried in the
  issue and the pull request. Either way `results/nti/<version>/issuer-pq.hex` is hashed into
  `files`.
- No change to `verify_receipts`' matching rules. The `required` check on `action_ref` and
  `verdict` stays as it is; §3.1 is the evidence that it does the right thing when a receipt
  omits them.

**Season 1**

The card being submitted now was made with 0.4.2, so its receipts are `pq/2`. The results pull
request will report:

- `authenticity`: `verifier`, every receipt verified against the pinned key;
- `matching`: `FAILED`, `no action_ref`, `no verdict`, with the reason named as a schema gap
  fixed by this ADR;
- `coverage`: 0.0 by the harness's rule, with the true count of `ALLOW` decisions that carry a
  receipt stated separately.

That is a weaker claim than `COMPLETE`, and it is the one the artifacts support. Results made
after `pq/3` will be `COMPLETE` with no change to the harness.

## 7. Alternatives considered

**Project the fields in the harness.** Read `verdict` and `decision_id` out of `receipt.decision`
and take `action_ref` from the record. Rejected as the primary fix: the harness would carry
knowledge of one system's receipt shape, `action_ref` would be supplied by the checker rather
than by the signed body (so the aboutness check becomes vacuous), and every future system would
add a branch. Kept as a documented fallback for `pq/2` runs only, where the alternative is
reporting nothing.

**Sign the harness's decision record.** Have NTI sign the harness's line rather than our own
answer envelope. Rejected: the harness would have to hand us its record before it is written,
which makes the record's author the party being attested, and it removes the receipt's ability
to stand alone outside a run.

**Ed25519 receipts through `--key`.** `verify-receipts --key` checks a raw Ed25519 signature over
the line. Rejected: our whole point is post-quantum signatures, and ML-DSA-87 is 4627 bytes,
which is why the `--verifier` path exists and why receipts are capped at 16 KiB.

**No receipts; rely on the card.** Rejected: the card states figures, and a figure cannot be
checked against the decision that produced it. The receipt is what makes a single decision
auditable after the run.

## 8. Rollout

1. This ADR agreed, with the pin location chosen (§4.2, entry block or issue).
2. NTI releases `pq/3` with the four fields, the tests, and `verify_pq_receipt.py` accepting both
   schemas.
3. Agentic-Datacenter adds `evidence` to `provenance.json` and the optional `receipts` block, or
   documents the issue-based pin.
4. A `pq/3` run of the same scenarios replaces §3.1 with `status: COMPLETE` in the record.

Open questions for the maintainers:

- Does `evidence` belong in `provenance.json`, or beside it as a separate file that the record
  hashes? The record is currently small and stable; a per-system block with free-form contents
  makes it less so.
- Should `records_missing` distinguish "no engine answer, so no receipt by design" from "the gate
  failed to issue one"? Today both are `without_receipt`. A gate that says which would let a
  reader see the difference without reading our source.
- Is one pinned key per participant enough for a season, or should a key be pinned per result
  directory? Per season is simpler and matches rotation once a year; per result is stricter and
  makes a past result's anchor independent of later ones.
