# Changelog — nti-conformance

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
