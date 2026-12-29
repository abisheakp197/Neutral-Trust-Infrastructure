# Evidence for the 0.6.0 release review

Commands run from `/workspace/nti` on 2026-12-24, and what they returned. A reader
who runs them from the same commit should get the same answers, except for the
timings and the file digests that carry timestamps.

## Repository state

```
$ git rev-parse HEAD origin/main
7db925013c2a7906e3a7d7f4a249adf15287c5e9
660a169a535501b6d6715c94f56191ff02652f9b

$ git rev-list --count origin/main..HEAD
9

$ git tag --sort=-v:refname | head -1
v0.5.1

$ git status --porcelain
                      # empty
```

`git rev-list --count HEAD..origin/main` is 0.

## Test suites

```
packages/nti-conformance                 188 passed
packages/nti-neutral                      34 passed
reports/participant-evaluations           25 passed
tests/three-domain-interop                52 passed
examples/firecrawl-evaluation             49 passed
```

```
$ cd packages/nti-verify-ts && node --test test/*.test.ts
ℹ tests 90   ℹ pass 89   ℹ fail 0   ℹ skipped 1

$ NTI_PYTHON_VERIFIER="/workspace/nti/.venv/bin/python -m nti_conformance.cli" \
    node --test test/parity.test.ts
ℹ tests 6    ℹ pass 6    ℹ fail 0   ℹ skipped 0
```

The skip is the cross-implementation comparison, which skips itself when no Python
verifier is on `PATH`. Setting `NTI_PYTHON_VERIFIER` runs it; it compares 20+ vectors
and passes. It must name the module as well as the interpreter: with a bare path the
harness calls `python --public-key …` and every case reports exit 2.

## Builds

Two worktrees at the recorded commit, built one after the other:

```
$ git worktree add /tmp/rel-1 be891a5
$ cd /tmp/rel-1 && python -m build --outdir /tmp/dist-1 packages/nti-conformance
$ git worktree add /tmp/rel-2 be891a5
$ cd /tmp/rel-2 && python -m build --outdir /tmp/dist-2 packages/nti-conformance
```

| | build 1 | build 2 |
|---|---|---|
| wheel `sha256` | `1f6d46261171051b14bedfe3b4e4ce2b47cbbd327d8dd258d1b2e55c67d28545` | `74dfe20d3536a3cb859227241c4c07112e19d0d81043f6dd854bf87d492fd5b6` |
| wheel bytes | 41408 | 41408 |
| wheel `content_sha256` | `061e1736c2d50ee6e684396f348e9a0d214abe3d5ae92ca31485f90d3c3e8457` | `061e1736c2d50ee6e684396f348e9a0d214abe3d5ae92ca31485f90d3c3e8457` |
| sdist `sha256` | `22628c20c15334de9f79b789c128c9f0b734685cd35337b77ba14c709fd643d9` | `20043fcc1c1a819d428b789b0d155395518bcbb4e1d6874ebdd3cdbf422177bb` |
| sdist bytes | 59060 | 59038 |
| sdist `content_sha256` | `c408e9dda5a62f9416274bd1c0146b21c43f6bb11aa4ae0784122593058fa175` | `c408e9dda5a62f9416274bd1c0146b21c43f6bb11aa4ae0784122593058fa175` |

The content digests are the ones in `reports/releases/0.6.0.json`, and the record's
own commands return them:

```
$ python3 -c "import hashlib,zipfile,sys;z=zipfile.ZipFile(sys.argv[1]);print(hashlib.sha256(chr(10).join(sorted(f'{n}:{hashlib.sha256(z.read(n)).hexdigest()}' for n in z.namelist())).encode()).hexdigest())" nti_conformance-0.6.0-py3-none-any.whl
061e1736c2d50ee6e684396f348e9a0d214abe3d5ae92ca31485f90d3c3e8457

$ python3 -c "import hashlib,tarfile,sys;t=tarfile.open(sys.argv[1]);print(hashlib.sha256(chr(10).join(sorted(f'{m.name}:{hashlib.sha256(t.extractfile(m).read()).hexdigest()}' for m in t.getmembers() if m.isfile())).encode()).hexdigest())" nti_conformance-0.6.0.tar.gz
c408e9dda5a62f9416274bd1c0146b21c43f6bb11aa4ae0784122593058fa175
```

The wheel carries `nti_conformance-0.6.0.dist-info/licenses/LICENSE` and `…/NOTICE`,
and its `METADATA` says `Metadata-Version: 2.4`, `License-Expression: Apache-2.0`,
`License-File: LICENSE`, `License-File: NOTICE`, `Requires-Dist: cryptography>=42`.

## Installed wheel

```
$ python -m venv /tmp/venv-check
$ /tmp/venv-check/bin/pip install /tmp/dist-1/nti_conformance-0.6.0-py3-none-any.whl
$ /tmp/venv-check/bin/python -c "import nti_conformance,sys;print(nti_conformance.__version__, sys.version.split()[0])"
0.6.0 3.13.15

$ cd interop/authorization-vectors/01-authorized-execution-established
$ /tmp/venv-check/bin/nti-conformance --receipt receipt.json --public-key receipt.pub \
    --require-authorized-execution --authorizer-key authorizer.pub \
    --signer-key-id sha256:37f9a6998a0a93b9d9eee64b93f63e00c7c123194a4d34cfaca73615f529d6db \
    --policy authority-at-execution --authority-state authority-state.json
PASS: nti.receipt.pq/5 decision=Allow
  integrity: PASS
  authority: PASS
  authorized execution: established
# exit 0
```

## REHT matrix

```
$ cd reports/participant-evaluations/reht
$ python run_matrix.py --python /workspace/nti/.venv/bin/python \
    --label source-0.6.0 --out results-source-0.6.0.json
source-0.6.0: nti-conformance 0.6.0, 11 agree, 0 disagree
```

Verdicts and exit codes are unchanged from the published run. What changed in the
recorded output:

- nine rows gained `not_established evaluation_time_validity: the receipt carries no
  status block and no signed authority-state snapshot was supplied, …`;
- the two `e no observation` rows replaced six `not_applicable` lines with six
  `not_established` lines, each naming the block it could not find.

## Dimension behaviour

```
$ python -m nti_conformance.cli --receipt reports/participant-evaluations/reht/inputs/njal-e-no-observation.json \
    --public-key interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub
INCONCLUSIVE: nti.wimse.interop/2 decision=Allow
  integrity: INCONCLUSIVE
    ?    receipt is missing receiver_observation
  authority: PASS
  authorized execution: not_established
    not_established receipt_integrity: integrity layer answered INCONCLUSIVE
    not_established signature_validity: the signature was not checked: an earlier rule refused the receipt first, so the bytes were never put to the key
    not_established signer_identity: no expected signer key id was supplied, and the receipt's own key id is a claim by the signer rather than an identity binding
    not_established authorization_decision: the receipt carries no status block, so the decision cannot be compared with the status it claims to answer
    not_established expected_effect_match: the receipt carries no authority object, so nothing authoriser-bound names the effect that was approved
    not_established authority_validity: the receipt carries no authority object: nothing states who authorised the effect
    not_established evaluation_time_validity: the receipt carries no status block and no signed authority-state snapshot was supplied, so whether the authority was live at the instant is not answered
    not_established observed_execution_effect: no status block records an observed effect
# exit 2
```

`tests/test_dimension_values_match_draft.py` covers the rest: revisions 2 and 3 are
`not_applicable` for the five decision dimensions and answer integrity, signature and
signer identity; a revision 4 receipt that omits the block is `not_established` for
all five; and every state in the draft's table is reachable from some receipt. It
also mints and verifies a signed `nti.receipt.pq/3` receipt end to end.

## SynomosAI matrix

```
$ python reports/participant-evaluations/synomosai/proof_matrix.py
...
python and typescript disagree on: nothing
```

## The vacuous test, as found

Before the rewrite, the draft-consistency test ran each vector without
`--public-key`:

```
$ cd interop/authorization-vectors/01-authorized-execution-established
$ python -m nti_conformance.cli --receipt receipt.json --require-authorized-execution \
    --authorizer-key authorizer.pub --signer-key-id sha256:37f9a699… \
    --policy authority-at-execution --authority-state authority-state.json
nti-conformance: error: --public-key is required unless --canonical is given
# exit 64, no stdout
```

The test read `stdout`, found no dimension lines, iterated over none of them, and
passed.

## After the review: what 0.6.1 records

Everything above is the 0.6.0 record: reviewed commit `7db9250`, build commit
`be891a5`, artefact digests in `reports/releases/0.6.0.json`. `0.6.0` was never
published.

Work continued past `be891a5`, and the last change moves published expectations:
`evaluation_time_validity` no longer fails a decision on the authority's
`revoked_at` alone, because that compares two claims made by other parties; it
needs the receiver's own signed `nti.revocation.application/1` record.
`reports/STATUS.md` lists every expectation that moved and why, and
`interop/revocation-application/` pins the new rule in eleven cases.

The build that carries that change is `reports/releases/0.6.1.json`, at commit
`685d13b`. Its `test_state` block holds the counts measured at that commit, and
its `verified` block records the checks run against the installed wheel,
including the eleven ordering cases and `interop/authorization-vectors/01`. Where
this document and that record disagree, the record is later.

Published 2026-12-29: tag `nti-conformance-v0.6.1` at `685d13b`, workflow run
52579969083, `nti-conformance` 0.6.1 on PyPI with provenance. The wheel PyPI
serves is 97601 bytes — the same size as the local build — with content digest
`de58b00c…`, and the sdist's content digest is `69c57427…`; both are the values in
`reports/releases/0.6.1.json`. File digests differ, as the record says they will.
