# PENDING: the two adapted cases

**This file records an input that does not exist yet. Nothing in this package depends on it, and
no expected result is claimed for it.**

## What is known

- The collaborator (Lars Kroehl, MolTrust) is adapting two cases for a shared handover example.
- He expects to publish them in the first week of January 2027.
- They were not included in the correspondence that set up this test, so their inputs, ids and
  expected results are unknown on the NTI side.

## What is not known, and must not be guessed

- The case ids, the input AAE, the `context` documents, and the expected results.
- Whether they extend the existing `revocation-report-without-lookup-v1` class or start a new
  one.
- Whether they exercise delegation, which the current class does not.
- Whether they ask a question NTI can answer at all. Some AAE questions (transport failure, for
  instance) have no NTI analogue, and the honest answer in that case is "not comparable"
  rather than a forced mapping.

## How to slot them in when they arrive

The package is built so that this is an addition, not a rebuild. Four files change and no code
does:

1. **`crosswalk.json`** — add one row per case under `cases`, using the same keys as the
   existing seven: `aae_input`, `aae_question`, `aae_expected`, `nti_construct`, `nti_case`,
   `nti_expected`, `nti_agrees`, `why`. Add the case ids to `AAE_CASE_IDS` in `verify_cases.py`
   and to the crosswalk check in `packages/nti-conformance/tests/test_moltrust_interop.py`; both
   lists are deliberately written out rather than read from upstream, so an unmapped case fails
   the run.
2. **`cases.json`** — only if a new NTI question is needed to answer them. A case whose answer
   is already pinned (a, b, c or d) needs no new entry; point the crosswalk row at it.
3. **`scenario/`** — only if the adapted cases need new NTI evidence. Regenerate with
   `generate.py` and re-verify `MANIFEST.sha256`. A new question usually means one more
   application record and one more commit, not a new format.
4. **`README.md`** — add the cases to the executed-checks table with who ran what.

Then:

```bash
.venv/bin/python interop/moltrust/generate.py                  # only if scenario/ changed
.venv/bin/python interop/moltrust/verify_cases.py --verifier both
.venv/bin/python -m pytest packages/nti-conformance/tests/test_moltrust_interop.py -q
```

Expected when the work is complete: the runner reports the new total in
`N/N cases as expected`, the crosswalk check passes with the new ids present, and
`REPORT-TEMPLATE.md` §2 has rows for them — **filled in by MolTrust, not by NTI**.

## What must not be done

- Do not invent the two cases, their ids, their inputs or their expected results.
- Do not add a row to `crosswalk.json` with `nti_agrees` guessed.
- Do not change an NTI verifier or a pinned answer so that an adapted case agrees.
- Do not report the test as complete before the MolTrust side has run it. Until then,
  `REPORT-TEMPLATE.md` §2 and §3 stay empty.
