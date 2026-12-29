# 0.6.0 release review — verdict

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-24. This is a
review of the repository state, not a statement by the project. Nothing here was
tagged, pushed, published, or sent to anyone.*

Reviewed commit: `7db9250` (`main`, 9 commits ahead of `origin/main` at `660a169`).
Build commit named by the record: `be891a5`. These two documents are added in the
commit after the one reviewed: they change no code, and neither is inside the
artefact.

This review covers `0.6.0`, which was never published. A later change moved five
published vector expectations, so the build that carries it is `0.6.1`:
`reports/releases/0.6.1.json` names that commit, its digests and its test counts,
and `reports/STATUS.md` explains what moved. Read this document as the 0.6.0
record, not as the current state.

## Verdict

**Ready to tag, with three conditions.** The code and the artefacts stand up: every
suite passes, both artefacts rebuild to the same content digest, the wheel installs
clean and verifies a vector, and the record names the commit it was built from and
the date it was built on.

It was **not** ready in the state I received. The review found one regression that
the guard test could not catch, and one date that could not be true. Both are fixed
in `be891a5` and the record is rebuilt in `9fa2f84`; the detail is below.

Conditions on tagging, none of them code:

1. **The tag and the PyPI upload are decisions for a person, not for this review.**
   Publishing runs through `.github/workflows/release.yml` on a published GitHub
   Release, with PyPI Trusted Publishing over OIDC. That is a publication act, and
   it was not performed.
2. **The draft was edited in place.** `docs/ietf/draft-abisheak-nti-receipts-01.md`
   changed in this revision. If `-01` has already been submitted to the IETF, these
   edits belong in a `-02`, because a submitted draft is immutable. I could not
   determine submission status from the repository.
3. **The draft declares `ipr: trust200902`.** An IETF submission carries an IPR
   declaration the author makes. That is a legal statement, and it is the same
   constraint that stops CLAs and IPR agreements being signed on this project before
   2028-05-18. It does not block a tag or a PyPI upload; it blocks a submission.

## What was wrong in the state I received

### 1. `not_applicable` was decided by a missing field, not by the schema

`56a4e7b` was meant to stop a revision 2 or 3 receipt from being told that its
integrity and signature were "not applicable" when they had just been checked. It
keyed the decision on the absence of `observed_status`. Revision 4 receipts that
omit the block are common — nine of the eleven REHT cases are exactly that — so on
those receipts the verifier reported six dimensions as "not part of its rule set":

```
not_applicable  signer_identity: schema 'nti.receipt.pq/4' carries no observed status, so it does not record an effect and this dimension is not part of its rule set
not_applicable  authority_validity: ... (the same sentence, five more times)
```

Every one of those six is a question `nti.receipt.pq/4` asks. The schema asks and
the receipt does not answer; that is `not_established`. A caller who passed
`--signer-key-id` was also ignored, because the gate returned before the comparison.
The claim is worse than a missing answer: `not_applicable` tells a reader the
verifier has no opinion, when the verifier has an opinion and it is "this receipt
does not say".

Fixed in `be891a5`: the gate keys on the schema revision. `not_applicable` now
appears only on revisions 2 and 3, and `signer_identity` is answered on every
revision, before the gate.

### 2. Two dimensions answered for fields the receipt does not have

Same class, one layer down, and found by reading the output rather than by a test:

- `authorization_decision` compared `decision` against an absent status and reported
  `established` — "the status evidence does not contradict it" — with no status
  evidence in the document.
- `evaluation_time_validity` reported `established`, basis "no revocation is recorded
  in the receipt's own status field", for a receipt with no status field.

Both now answer `not_established` and name the absent block. Verdicts and exit codes
did not move: `authorized_execution` was already `not_established` on those receipts
for other reasons.

### 3. The test that was supposed to catch this could not

`test_dimension_values_match_draft.py` was added in `56a4e7b` to hold the draft's
dimension table to the verifier. It ran each vector as

```
python -m nti_conformance.cli --receipt receipt.json <args from expected.json>
```

without `--public-key`. The tool exits 64 with no output on that command line, so the
test compared an empty string against the table and passed. It never ran the verifier
successfully on any vector, and the only other assertion in the file checked two
dimensions for reachability, using `{"schema": "nti.receipt/2"}`, a schema that does
not exist.

The rewritten file asserts both directions for all eight dimensions, runs the vectors
as their `expected.json` says, reads `--json` so that `established` states are
compared too, asserts that the text report still explains itself, and mints a signed
revision 3 receipt so that the revision 2/3 branch has a case at all.

### 4. The release date was earlier than its own predecessor

The record said `built_on 2026-12-15`, and the changelog dated 0.6.0 `2026-12-15`.
0.5.1 is dated `2026-12-23`, and the 0.5.1 wheel was uploaded 2026-12-23T04:26Z. A
release cannot precede the one before it. Every commit in this revision, every file
mtime, and the machine clock at build time read 2026-12-24. The record now carries
`built_on 2026-12-24` and `built_at 2026-12-24T10:52:10Z`, taken from the clock that
stamped the commits.

One deviation worth naming: the session prompt stated the current date as
2026-12-15. I did not use it, because the commit timestamps, the filesystem and the
build clock all disagreed with it, and the record has to match what a rebuild sees.

### 5. The record pointed at the wrong commit

It named `56a4e7b`, the commit before the correction in this revision, so the code
it pointed at was not the code the correction produces. It now names `be891a5`, and
the only difference between `be891a5` and `HEAD` is documentation:
`reports/releases/0.6.0.json` and `reports/STATUS.md`. Neither is inside the
artefact — the sdist carries `packages/nti-conformance` only.

### 6. The artefacts did not carry the licence

`license = { text = "Apache-2.0" }` put the licence in the metadata and nowhere in
the archive: no `LICENSE`, no `NOTICE`, in the wheel or in the sdist, on a project
whose whole argument is that claims should be checkable. The same field is
deprecated by setuptools 77 or later. Now `license = "Apache-2.0"` with
`license-files = ["LICENSE", "NOTICE"]`, `LICENSE` and `NOTICE` shipped inside the
package directory, and the metadata says `License-Expression: Apache-2.0`.

## What was verified, and how

- **Every suite, run from this tree.** conformance 188 passed; neutral 34; participant
  reports 25; three-domain 52; firecrawl 49; TypeScript 89 passed and 1 skipped.
  With `NTI_PYTHON_VERIFIER` set, the TypeScript parity test runs instead of
  skipping: 6 of 6 pass, including the cross-implementation comparison over 20+
  vectors. Commands and output in `EVIDENCE.md`.
- **Two builds from `be891a5`.** The wheel content digest is `061e1736…` both times
  and the sdist content digest is `c408e9dd…` both times, while the file digests
  differ and the sdist differs in byte count. That is what the record now says to
  expect, and the record's own reproduction commands return the recorded values.
- **The wheel, installed into a clean venv.** Reports 0.6.0 on Python 3.13.15, ships
  `licenses/LICENSE` and `licenses/NOTICE`, and returns `PASS`, exit 0,
  `authorized execution: established` on
  `interop/authorization-vectors/01-authorized-execution-established` with that
  vector's own arguments.
- **The REHT matrix, re-run.** 11 agree, 0 disagree, same verdicts and exit codes as
  the published run. The regenerated transcript is
  `reports/participant-evaluations/reht/results-source-0.6.0.json`, and the replay
  test compares it against the current code on every run.
- **The SynomosAI matrix, re-run.** Python and TypeScript disagree on nothing.
- **Repository state.** `HEAD 7db9250`, `origin/main 660a169`, 9 ahead and 0 behind,
  tags through `v0.5.1`, no `v0.6.0` tag, working tree clean, nothing pushed.

## What this review did not cover

- **The Rust crate.** `ube-foundation` was not built: `cargo` is not installed in
  this environment. The 0.6.0 artefacts are the pure-Python `nti-conformance`
  distribution, so the crate is outside this release, but its state is not verified
  here.
- **`/5` and `/6` in TypeScript.** `nti-verify` implements profiles 1, 2 and 3 and
  base `pq/2`–`pq/4`, and returns `INCONCLUSIVE` for `pq/5` and `pq/6` with "schema
  not implemented". That is documented scope, and the README now says so instead of
  claiming every vector in the repository.
- **A real PyPI upload.** Not performed, by instruction, and not reproducible
  locally: it runs through OIDC in CI.
- **The participant-facing documents** (`reports/participant-evaluations/*/RESPONSE.md`)
  were updated where this revision changed what they quote; they remain drafts, and
  none of them has been sent.

## Small things noted, not fixed

- `authorization.evaluate()` takes a required `authority_verdict` argument it never
  reads. Harmless, and removing it changes a public signature, so it is left for a
  cleanup rather than a release revision.
- `packages/nti-conformance/build/` is a stale, gitignored build directory from
  2026-12-23. It is not shipped and does not affect a build from a clean checkout,
  but `python -m build` run in-tree will reuse it.

## Outcome: 0.6.1 was tagged and published

The review above is the 0.6.0 record. The release that carries the
revocation-ordering change went out afterwards, and the parts this review listed
as not performed were performed:

| | |
| :--- | :--- |
| Tag | `nti-conformance-v0.6.1`, annotated, at `685d13b` — the commit `reports/releases/0.6.1.json` names |
| Workflow | [run 52579969083](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/actions/runs/52579969083), `build` and `publish` both `success` |
| PyPI | `nti-conformance` 0.6.1, uploaded 2026-12-29, with a provenance attestation for each artefact |
| Wheel | `4cccc82c…`, 97601 bytes, content digest `de58b00c…` — the digest the local build recorded |
| sdist | `bac40757…`, 144037 bytes, content digest `69c57427…` — the digest the local build recorded |

The wheel is the same size to the byte as the local build and the two content
digests are identical, which is the claim the record makes: the artefacts on PyPI
are a build of that commit. The sdist differs in file size because tar member
times and the gzip header are not reproducible, exactly as
`reports/releases/0.6.1.json` says to expect.

Checked after publishing: `pip install nti-conformance==0.6.1` in a clean venv
reports `0.6.1`, imports `nti_conformance.reliance`, accepts
`--expected-payload-hash`, and `interop/revocation-application/verify_cases.py`
returns 11/11 as expected when run with that venv's interpreter.
