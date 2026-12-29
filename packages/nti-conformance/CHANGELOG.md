# Changelog — nti-conformance

## 0.6.1 — 2026-12-26

Two corrections reported by an independent baseline evaluation, plus the
`authority_evidence` field that answers the second half of the first one:

- **An unasked authority layer no longer reports `PASS`.** A receipt that poses no status question
  reported `authority_verdict: PASS` with `authority_applicable: false` and
  `authority_evaluated: false`, which reads as "the authority question was answered favourably".
  It now reports `NOT APPLICABLE`, a layer word ranked with `PASS` in the overall aggregation, so
  no published overall verdict or exit code changes. A layer that was asked and not answered stays
  `NOT EVALUATED`; an answered layer is `PASS`, `FAIL` or `INCONCLUSIVE`. The one published case
  whose report changes is the sealed vector `self-declared-pass`, and its expected matrix, parity
  snapshot and fixture manifest are updated with it.
- **The report names what an authority answer rests on.** `authority_evidence` is
  `issuer_account` (the receipt's own root-bound status fields), `status_source` (a supplied
  `nti.status-response/1` that verified and bound to this receipt), `unverified_status_source`, or
  `absent` (required and not supplied); `null` when the layer was not applicable or never reached.
  Requiring the source's own signature stays a receiver decision and is not the default, because
  making it the default would move every published base-receipt `PASS` to `INCONCLUSIVE`. A receiver
  can now say so in policy: `status_evidence: {"require_source_signature": true}` turns an
  `ACCEPT_EVIDENCE_ONLY` over `issuer_account` into a bounded `HOLD` with
  `reliance.reason: "status_source_signature_required"`. A `FAIL` is still refused.

Four answers that were not true of the evidence:

- **A layer that never ran no longer reports `PASS`.** When an integrity check fails, the receipt's
  own status questions were never put, so `authority_verdict` is `NOT EVALUATED`. The same holds for
  a receipt whose signature is absent (`integrity_verdict: INCONCLUSIVE`): nothing about its status
  claim was established. A definite contradiction found in the authority material still fails, so a
  receipt that says two incompatible things is refused even when the bytes also fail. The exit code
  follows `final_verdict`, so `NOT EVALUATED` never exits 0 on its own.
  `NOT EVALUATED` ranks above `PASS` and below `INCONCLUSIVE` when the layers combine, so a receipt
  can never read `PASS` while one of its layers went unasked. A receipt that poses no status question
  at all — a `/3` receipt with no observation block and no `--status-evidence` — is a different case:
  `authority_applicable` is `false`, nothing was skipped, and the layer reads `NOT APPLICABLE`. It
  ranks with `PASS` when the layers combine, so the receipt's own answer is unchanged; the word says
  what happened instead of reporting an answer nobody asked for. The report carries both flags so a
  reader can tell the three cases apart.
- **A withdrawal is ordered against the receiver's own record, not the authority's clock.**
  `evaluation_time_validity` reported `contradicted` whenever the authority's `revoked_at` fell at or
  before the evaluation instant, which failed a decision for a withdrawal that this verifier had never
  applied: a claim about when the grant ended, read as a fact about this verifier's state. The
  dimension now needs `--revocation-application` — a signed `nti.revocation.application/1` record from
  this verifier, bound to the status statement, whose `applied_at` (with its declared uncertainty)
  orders the withdrawal against the instant. Without one the dimension is `not_established` with
  reason `revocation_application_missing`, and the record that was read is reported under
  `revocation_application`. Five published vector expectations move with it (v7 `08`, `14`, `29`,
  `31`, and `authorization-vectors/07`), and `interop/revocation-application/` pins eleven cases over
  the new record in both implementations. A receipt that contradicts itself — status revoked at
  10:15, `decision: Allow` at 10:30 — is still `FAIL`.
- **The effective revocation time decides, not the label.** `decision: Allow` with a status carrying
  `revoked_at` at or before `issued_at` is a failure whatever `reason_code` says, and the single
  message the verifier prints says so. Previously only `reason_code: "revoked"` was compared, so an
  `"executed"` status with an earlier revocation passed. A `Deny` after the withdrawal is the refusal
  working and is not a failure.
- **The arrival count is read with the decision.** A sealed window with zero arrivals is a failure
  under `Allow` (the permitted action never happened) and a pass under `Deny` (the halt worked). An
  arrival after a `Deny` is now a failure; it was previously treated as an ordinary arrival.
- **A status source's own answer can be required.** `--status-evidence`, `--status-evidence-key`,
  `--status-source` and `--require-status-evidence` check a signed `nti.status-response/1` against the
  receipt: signature, subject binding, `response_digest`, source and version, freshness, and the
  effective revocation time. A supplied response that contradicts the receipt is a failure; one that
  cannot be tied to it is INCONCLUSIVE. Without any of the flags a `PASS` on this layer carries a note
  saying it rests on the issuer's account of the status.

- **The reason for a non-`PASS` is printed, not only carried in JSON.** Text output gains a
  `reason:` line naming `NOT_EVALUABLE` or `STALE`, so a reader of the terminal sees which repair a
  verdict needs. A `FAIL` that rests on a finding prints no code; one that also left a layer
  unasked -- a receipt signed by a key its own root does not name -- prints `NOT_EVALUABLE` beside
  the finding.

Expected verdicts for the cases that pin this are in `interop/review-2026-12/cases.json`, and
`interop/review-2026-12/verify_cases.py` reproduces the whole table (verdicts, reason codes, exit
codes) without pytest. The TypeScript implementation is held to the same answers by the parity
suite, which now compares `reasons` as well as the verdict.

Five further cases pin the parts of that reading a signature alone cannot settle:

- **An empty `response_digest` binds nothing.** A receipt that names the source and the version and
  leaves the tie to the answer blank is `INCONCLUSIVE` with `NOT_EVALUABLE`, not `PASS`. A
  correctly signed answer cannot be shown to be the one relied on, so supplying one changes
  nothing.
- **A signed answer about another receipt fails.** The signature, the source and the digest all
  check out and the `receipt_id` is someone else's: `--status-evidence` now compares the subject,
  and a mismatch is `FAIL` rather than an unknown.
- **A fresh receipt over a stale answer is `STALE`.** The receipt's own `recorded_at` and the
  observation time of the answer it points at are two different readings. `allow-response-stale`
  is fresh by the first and 3605s old by the second.
- **The revocation boundary belongs to the failure side.** `revoked_at` equal to `issued_at` is
  `FAIL`: the rule is "at or before", and a comparison written as `<` would pass the one receipt
  that was allowed at the exact moment its authority was withdrawn. A withdrawal after issue is
  `PASS` and carries a note naming the withdrawal, so the receipt is not silent about it.

`interop/uibc-eight/` adds eight cases about what a `PASS` establishes: bytes intact with no key
pinned (`signer_identity: not_established`), the same bytes pinned, an edit after sealing, a
required answer that is absent, another key holder's clean receipt, that receipt with the expected
key pinned (`FAIL`), no signature, and a receipt that declares its own `PASS` (never read). The
TypeScript verifier now reports the authorization dimensions for base `/4` receipts that fail early,
where it previously returned `claims: null`; that was a report-shape difference from the Python
verifier on the same bytes, not a different verdict.

The specification repository's interop notes now name `NOT EVALUATED` as a layer state and
`NOT_EVALUABLE`/`STALE` as reason codes, in `docs/interop/amep-mapping.md`,
`docs/interop/draft-abisheak-nti-execution-provenance-00.md` and
`docs/interop/w3c-cg-contribution-nti-receipts.md`. That is a documentation change: no verdict, exit
code, canonical form, Merkle root or signature rule moved, and a verifier that reports only the
three verdicts is still conformant.

Receiver-side reliance gained a shared implementation. `nti_conformance.reliance` turns a verifier
report into an `nti.receiver.decision/1` record under a `nti.receiver.policy/1`: the evidence
verdict is copied, a `HOLD` names an owner, condition and deadline, a missing or expired hold is
`NOT_EVALUABLE`/`REFUSE`, the policy-selected evaluation instant is recorded beside the other
instants and its source, a receipt's key can be resolved against an `nti.trust.issuers/1` store,
and the record can be attested with the receiver's ML-DSA-87 key. The reference gate in
`interop/uibc-eight/receiver.py` now uses this module and requires `--decided-at`, so a hold
deadline is resolved against a recorded instant rather than the machine's clock.

A receiver policy that declared the earlier `nti.receiver.gate-policy/1` schema must change its
`schema` member to `nti.receiver.policy/1`; the other members are unchanged. The two consumers now
read one schema, so a policy cannot drift into two dialects.

## 0.6.0 — 2026-12-24

Corrects six findings from the participant evaluations. Two of them changed a
verdict on artefacts that were already published, so the version is minor rather
than patch, and every affected report now carries the correction.

- **RFC 8785 (JCS) canonicalisation is implemented**, in `nti_conformance.jcs`, and
  cross-checked against the `jcs` package on PyPI. Expected octets for both canonical forms are in
  `interop/jcs-vectors/`, and the TypeScript verifier implements the same rule against the same
  vectors. The form NTI signs was never JCS; the new module is, and the two are now kept apart by
  name (see the Creduent finding).
- **A receipt that contradicts itself no longer passes.** `decision: Allow` with
  `observed_status.revoked_at` not later than `issued_at` is `FAIL`, naming both timestamps. Until
  this version `reports/participant-evaluations/emilia` shipped a receipt that did exactly that and
  received `PASS`; that test asserted the defect and now asserts the fix.
- **`PASS` says what it is not.** Every verdict now carries a `NOT-AN-AUTHORIZATION-CLAIM` line and
  the eight authorization dimensions, so a reader cannot take a byte-integrity verdict for an
  authorization answer. The JSON form also carries `authorization_status` and
  `authorization_comparison` (`matched`, `failed`, `skipped`), so a consumer that reads only
  `--json` sees that an absent authoriser-bound reference skipped the comparison rather than
  inferring authorization from `final_verdict: PASS`.
- **Ed25519 is in the verifier.** `--alg Ed25519` verifies, and a receipt under the new classical
  profile `nti.receipt.ed25519/1` passes. The library could always mint one; the verifier could not
  check one, which made "NTI supports Ed25519" true of one component and false of the other.
- **Algorithms are admitted by rule set.** A classical signature under a `.pq` schema is `FAIL`, not
  `INCONCLUSIVE`: the document does not conform to the profile it names. `--require-authorized-execution`
  turns an unresolved authorization dimension into `INCONCLUSIVE` rather than a pass.
- **The neutral matrix's `demo-jcs-ed25519` format was misnamed** and is now
  `demo-sorted-json-ed25519`, with the old name still verifying and saying why. A real
  `demo-rfc8785-ed25519` format was added, with vectors in both directions.
- **Inclusion paths are checked against index and tree size**, in Python and TypeScript, with the
  negative matrix that found the gap.
- **The wheel and sdist carry the licence and the notice.** `license = { text = "Apache-2.0" }` put
  the licence in the metadata and nowhere in the archive, and setuptools 77 or later warns on the
  form. The field is now the PEP 639 `license` expression with `license-files`, so both artefacts
  ship `LICENSE` and `NOTICE` and the metadata says `License-Expression: Apache-2.0`.

Two further corrections, found while reviewing the six above before the release was published:

- **A failed signature is reported as one.** `signature_validity` followed the whole integrity
  layer, so a receipt refused for a wrong profile label or a stale merkle root was reported as a
  contradicted signature, and one refused before the signature was examined was reported as a
  valid one. It now has three answers: `established` (examined, verified), `contradicted`
  (examined, failed), `not_established` (never examined, with the earlier refusal named).
- **The recorded outputs are replayed by the test suite.** The EMILIA transcripts and the REHT
  matrix results are evidence, and one of them quoted a sentence the verifier no longer printed.
  Both are now replayed against the current code on every run, so a document cannot drift from
  what the tool says.
- **A revision 2 or 3 receipt keeps the answers it has.** Those schemas carry no decision and no
  observed status, and every dimension was reported `not_applicable`, including integrity and the
  signature — which the verifier had just checked. "We did not look" is a different statement from
  "we looked and this is inconclusive", and only the five dimensions that read a decision, a status
  or an authority object are genuinely not asked. `signer_identity` is not one of them: every
  revision carries `signing_key_id`, so it answers whenever the caller names the key it expects.
- **`not_applicable` is decided by the schema, not by a missing field.** The first version of the
  fix above keyed on the absence of an observed status, so a revision 4 receipt that simply omitted
  the block was reported `not_applicable` for six dimensions, and a caller who passed
  `--signer-key-id` was ignored. It now keys on the schema revision, and a revision 4 receipt that
  omits a field answers `not_established` with the field named. A dimension that cannot see a status
  no longer claims the authority was live at the instant: `evaluation_time_validity` is
  `not_established` when the receipt carries no status block and no signed snapshot.
- **The draft's dimension table is checked against the verifier, in both directions.** A test reads
  the table out of the draft and asserts that every state the verifier reports is listed, and that
  every state the table lists is reachable from some receipt. The first version of that test ran the
  vectors without `--public-key`, so every run exited 64 with no output and the comparison passed on
  an empty string; it now runs them as their `expected.json` says and reads `--json`.

## 0.5.1 — 2026-12-23

Security fix. A receipt that repeats a JSON key is now refused instead of read.

- **Duplicate keys are rejected at parse time.** `json.loads` keeps the last of two duplicate keys
  and drops the first, so `{"decision": "Deny", "decision": "Allow", …}` parsed as `Allow` here while
  a reader that keeps the first saw `Deny` — one file, two readings, and this tool reported PASS on
  the reading the file's author chose. Every verifier input now goes through `loads_strict`, which
  raises `DuplicateKeyError` on the second occurrence of a key in any object, at any depth.
- **New exit code 65 (EX_DATAERR) for malformed input.** 0 PASS, 1 FAIL and 2 INCONCLUSIVE keep their
  meanings. 64 stays EX_USAGE. A file that cannot be read is neither a verdict nor a wrong
  invocation, and a CI gate must not treat it as either.
- **Applied to receipts, trust stores and anchor state.** The same parse path is used for `--pair`,
  `--trust-store` and `--anchor-state`, so a duplicated key in a policy file is refused too.
- **Evidence.** Against the released 0.5.0, a copy of the published `WIMSE-EX-01` fixture with
  `"decision": "Deny"` prepended returned `PASS` and exit 0. The same bytes return
  `error: duplicate_key: JSON object repeats the key "decision"` and exit 65 on 0.5.1, and the
  unmodified fixture still returns PASS and exit 0.

Reported privately by Larry Lewis, whose report described the parse behaviour and the prepended-field
construction. No further detail from that report is reproduced here. Fix, tests and verifier unchanged
in every other respect: no schema change, no new profile, no fixture edited.

Tests: 65 pass, including four CLI vectors (duplicate `decision`, duplicate `receipt_id`, duplicate in
a trust store, and the same receipt without the duplicate still passing) and five parser unit tests.

## 0.5.0

Bound a redemption to a neutral log and to a single-use position (#160).

Entries before 0.5.1 were never written here; this file starts at the 0.5.1 security fix and is not
a complete history. Release notes for earlier tags are on the repository's releases page.
