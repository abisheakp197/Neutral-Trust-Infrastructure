# Changelog — nti-conformance

## 0.6.0 — 2026-12-15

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
  authorization answer.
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
  "we looked and this is inconclusive", and only the six dimensions that read a decision or a
  status are genuinely not asked.
- **The draft's dimension table is checked against the verifier.** A test reads the table out of
  the draft and asserts that nothing the verifier prints is missing from it and that every value
  the two effect dimensions can take is listed. The table had two rows wrong before it existed.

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
