# Technical evaluation guide

For an engineering team that has been pointed at this repository and asked to decide whether NTI is
worth a second day. It is written so that no meeting is required, and so that a maintainer is not in
the loop while you decide.

What this guide can do: tell you exactly what to run, what the output should be, what the tests do
not cover, and how to report a difference.

What it cannot do: tell you NTI is production-ready. It is not. Neither the maintainer nor any
external party has completed a production integration.

- Time: 20 minutes for the full reproduction, plus the exercise.
- Prerequisites: Python 3.10+, git, ~300 MB disk, network once.
- Output: a local verdict you produced yourself, and a list of gaps you can check.

---

## 1. Repository setup

```bash
git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
cd Neutral-Trust-Infrastructure
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install --require-hashes -r requirements/receipt-conformance.txt
.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain
```

| Step | What it installs | Why the pinned lock |
| :--- | :--- | :--- |
| `requirements/receipt-conformance.txt` | `ube-foundation`, `cryptography`, `dilithium-py`, `pytest`, `build` | every version is hashed, so two people install identical bytes |
| `-e packages/nti-conformance` | the verifier (`0.6.1`, also published as `nti-conformance==0.6.1`) | installing from the repository pins the commit the counts below were measured on; the PyPI wheel of the same version behaves the same but is not the pin |
| `-e packages/nti-three-domain` | receiver-side layers, service, state | used by the three demonstrations |

Optional, only if you want the TypeScript verifier and the parity checks:

```bash
cd packages/nti-verify-ts && npm ci && npm run build && cd ../..
```

`packages/nti-neutral` is not a pip package. Run it with `PYTHONPATH=packages/nti-neutral`.

## 2. Dependencies that are not installed, and what that means

Some tests skip when a dependency is absent. Each skip states its reason; a skip is **not** a
satisfied requirement and this guide does not count one as a pass.

| Absent | Affects | How to enable |
| :--- | :--- | :--- |
| `softhsm2` + PKCS#11 module | the HSM signing path (`test_keys_hsm.py`, 4 tests) | install SoftHSM and set `SOFTHSM2_CONF` |
| PostgreSQL + `NTI_POSTGRES_DSN` | shared receiver state (`test_state_postgres.py`, 3 tests) | run a PostgreSQL instance and set the DSN |
| `jcs` (not in the lock) | 13 canonicalisation comparison cases in `packages/nti-conformance/tests` | `pip install jcs`; without it those cases skip and the RFC 8785 comparison is not live |
| `NTI_PYTHON_VERIFIER` | the TypeScript live comparison test (1 test) | `NTI_PYTHON_VERIFIER="$(pwd)/.venv/bin/python -m nti_conformance.cli"` |
| Node.js dependencies of `interop/second-implementation` | 5 cross-implementation parity tests in `tests/three-domain-interop` | `npm ci --prefix interop/second-implementation` |
| built `dist/` in `packages/nti-verify-ts` | the neutral matrix TypeScript column | `npm ci && npm run build` in `packages/nti-verify-ts` |

## 3. Reproduction commands

Run each of these and compare against the counts below. These numbers were produced on
2026-12-26, Linux, Python 3.13, with the dependency lock installed and `dist/` built.

| Command | Expected (measured 2026-12-27) |
| :--- | :--- |
| `.venv/bin/python -m pytest packages/nti-conformance/tests -q` | `610 passed, 13 skipped` |
| `.venv/bin/python -m pytest packages/nti-three-domain/tests -q` | `119 passed, 7 skipped` |
| `.venv/bin/python -m pytest examples/firecrawl-evaluation -q` | `49 passed` |
| `.venv/bin/python -m pytest integrations/agentic-datacenter -q` | `81 passed` |
| `.venv/bin/python -m pytest reports/participant-evaluations -q` | `29 passed` |
| `PYTHONPATH=packages/nti-neutral .venv/bin/python -m pytest packages/nti-neutral/tests -q` | `35 passed` |
| `.venv/bin/python tools/evaluator/run.py --full --out evaluator-result.json` | all evaluator checks pass; exit 0 |
| `.venv/bin/python interop/external/njal-2026-12/run_all.py "$(pwd)/.venv/bin/nti-conformance"` | 31 lines `ok`, ends `31/31 as expected` |
| `cd interop/review-2026-12 && sha256sum -c MANIFEST.sha256` | every line `OK` |
| `.venv/bin/python interop/review-2026-12/verify_cases.py` (21 cases) | `21/21 as expected`, each line showing its reason code |
| `cd interop/uibc-eight && sha256sum -c MANIFEST.sha256` | every line `OK` |
| `.venv/bin/python interop/uibc-eight/verify_cases.py` (8 cases) | `8/8 as expected`, with the `signer_identity` dimension per case |
| `.venv/bin/python interop/uibc-eight/receiver.py --decided-at 2026-12-27T00:00:00Z` (8 cases + 2 halt cases) | one line per case, each `evidence` verdict beside the gate's `disposition`; every `HOLD` names an owner, a condition and a deadline |
| `.venv/bin/python interop/revocation-application/verify_cases.py` (11 cases) | `11/11 as expected`, one line per case with its verdict and exit code |
| `.venv/bin/python interop/revocation-application/verify_cases.py --verifier both` (11 cases, two implementations) | `11/11 as expected`, and no case where the Python and TypeScript verdicts differ |
| `.venv/bin/python interop/verifier-ordering/verify_cases.py --verifier both` (17 cases, two implementations) | `17/17 as expected`, and no case where the Python and TypeScript verdicts differ |
| `.venv/bin/python reports/evidence-packages/ravindra-evaluation/run_evaluation.py` (63 cases in eight areas, both implementations) | `64 records, 0 mismatches`, exit 0 |
| `cd packages/nti-verify-ts && npm test` | `141 tests, 140 pass, 1 skipped` |
| `NTI_PYTHON_VERIFIER="$(pwd)/.venv/bin/python -m nti_conformance.cli" npm test` (same directory) | `141 tests, 141 pass, 0 skipped` |
| `cd packages/nti-verify-ts && npx tsc --noEmit -p tsconfig.json` | no output, exit 0 |
| `cd packages/nti-verify-ts && npm run build` | exit 0 |

The skip counts are what this Linux/Python 3.13 environment produces with the lock installed and no
optional services. A higher skip count is not a failure, and a lower one is not a success: read the
`SKIPPED` lines with `-rs` and decide whether the thing you wanted tested actually ran.

The three demonstrations, which assert an expected verdict per case:

| Command | Expected |
| :--- | :--- |
| `cd examples/organization-evidence-exchange && ../../.venv/bin/python demo.py` | 10 case lines, all `ok`, ends `all cases behaved as expected`, exit 0 |
| `cd examples/agent-to-agent-delegation && ../../.venv/bin/python demo.py` | 14 case lines, all `ok`, same ending, exit 0 |
| `cd examples/machine-to-machine-reconciliation && ../../.venv/bin/python demo.py` | 5 reconciliation states, all `ok`, same ending, exit 0 |
| `.venv/bin/python -m pytest tests/three-domain-interop -q` | `52 passed`, once the Node dependencies below are installed; `47 passed, 5 skipped` without them |

Two things to know before you start, both of which are pre-existing and recorded here rather than
hidden:

- **`tests/three-domain-interop` needs the organisation demo's generated state.** On a completely
  fresh clone, two tests in `test_cross_domain.py` fail with `FileNotFoundError:
  examples/organization-evidence-exchange/run/trust/org-beta-policy.json`, because the module-scoped
  fixture produces receipts but the policy file is written by `consume.py --init-policy`. Run the
  three demos first (as above), or run the demos and then the suite. This is a test-ordering defect,
  not a verification defect; it is reported separately rather than patched into a documentation
  change.
- **The neutral matrix needs the TypeScript build.** Without `packages/nti-verify-ts/dist`, the
  TypeScript column reports `undecidable` and the matrix reports two mismatches. That is the matrix
  correctly reporting a missing verifier, not a disagreement between implementations.
- **`packages/nti-neutral/tests` passes with or without `nti-conformance`.** A format that needs RFC
  8785 canonicalisation reports `unsupported` (`RFC 8785 canonicalisation is unavailable: install
  nti-conformance`) when the package is absent, which the matrix counts as a gap in the suite rather
  than as a contradicting answer. Measured both ways: `35 passed` with `nti-conformance` importable
  and `35 passed` without it. Until commit `5c20a9b` the adapter said `undecidable` in that state and
  the standalone job in the `nti-neutral` workflow, which installs only what the repository contains,
  was red from 2026-12-25 for exactly that reason. The workflow is green since that commit; a
  verifier that cannot run is now reported as a gap, which is what the job's own comment asks for.

Cross-implementation parity, three independent parsers on the same bytes:

| Pair | Command | Expected (measured) |
| :--- | :--- | :--- |
| Python ↔ TypeScript (`packages/nti-verify-ts`) | `NTI_PYTHON_VERIFIER="$(pwd)/.venv/bin/python -m nti_conformance.cli" npm test` in `packages/nti-verify-ts` | 140/140, no disagreement on any vector |
| Python ↔ independent Node verifier (`interop/second-implementation`) | `npm run parity` in that directory | `5 passed`: both implementations return the same verdict on every published case |
| Python ↔ neutral matrix | `PYTHONPATH=packages/nti-neutral .venv/bin/python -m nti_neutral --vectors interop/neutral-vectors` | every row agrees; `gap: 2` |

A green parity run means the two parsers agree with each other, not that either is right; the
expected-verdict table is what makes the agreement meaningful.

The neutral matrix, spelled out: `jcs-ed25519`, `demo-rfc8785-ed25519` and
`demo-sorted-json-ed25519` agree in every row once `dist/` exists; `nti-wimse-receipt` agrees between
Python and TypeScript; two `gap:` lines (`demo-hmac-chain`, `demo-rfc8785-ed25519` have one verifier
and no second opinion) and one deliberately `undecidable` row (`jcs-ed25519-unknown-key`, a vector
whose key is not in the trust list). A `gap` is reported, not hidden.

Interoperability vectors with published expected verdicts:

```bash
.venv/bin/python interop/external/njal-2026-12/run_all.py "$(pwd)/.venv/bin/nti-conformance"
.venv/bin/python -m pytest tests/three-domain-interop/test_vectors.py -q
```

## 4. A simple integration exercise

Do the [first integration kit §D](first-integration-kit.md#d-first-integration-exercise). It is the
smallest complete workflow — one producer, one receiver, one bundle — and it ends with five
distinct outcomes (PASS, replay FAIL, effect-mismatch FAIL, untrusted-key FAIL, edited-envelope
exit 65). Do not substitute a unit test for it: the point is to exercise the cross-party path, not
the signature primitive.

If you want only the cryptographic core, this is the one-liner:

```bash
.venv/bin/python -c "from ube_foundation import PqcKeyPair as K; k=K(); print(k.verify(b'hi', k.sign(b'hi')))"
```

## 5. How to inspect verification reports

Human-readable:

```bash
cd examples/organization-evidence-exchange
../../.venv/bin/python consume.py --bundle run/bundles/clean.json
```

Machine-readable:

```bash
../../.venv/bin/python consume.py --bundle run/bundles/clean.json --json | python3 -m json.tool
```

Read it in this order:

1. `final_verdict` and `exit_code`. The verdict is one of three words:

   | `final_verdict` | Meaning | Exit |
   | :--- | :--- | :--- |
   | `PASS` | every layer that applies answered, and none found a contradiction | 0 |
   | `FAIL` | a layer established that the condition is absent | 1 |
   | `INCONCLUSIVE` | a layer could not answer, including one that was never reached | 2 |

2. `reasons` — the codes that say why the verdict came out as it did: `NOT_EVALUABLE` (the evidence
   needed to ask is absent or not bound to this receipt) or `STALE` (it was read and does not
   describe the instant). `[]` for `PASS`, and for a `FAIL` that rests only on a finding: a `FAIL`
   carries `NOT_EVALUABLE` as well when a layer above it refused the document before this layer's
   questions could be put.
3. `layers[*].verdict` — which layer refused. `integrity`/`authority` came from `nti-conformance`;
   the rest are receiver-side. `NOT EVALUATED` means the layer's questions were never put, because a
   layer above it refused the document. `NOT APPLICABLE` means the receipt asks that layer nothing at
   all: nothing was skipped, and `PASS` there would claim an answer nobody asked for. Both are layer
   states, not a fourth verdict: `NOT EVALUATED` makes the overall answer `INCONCLUSIVE`, while
   `NOT APPLICABLE` ranks with `PASS`, so a receipt never reads `PASS` while one of its layers went
   unasked.
4. `layers[*].reasons` — the sentences that name what was wrong in that layer, with the digests
   involved. At the top of the report `reasons` holds codes; inside a layer it holds sentences.
   Four vocabularies are kept apart: the overall verdict (three words), the layer state (five,
   including `NOT EVALUATED` for a layer that was never asked and `NOT APPLICABLE` for one the
   receipt does not engage), the `/7` dimension state
   (`established`/`contradicted`/`not_established`/`not_applicable`) and the reason code (two).
   Collapsing any two of them is how a refusal turns into a pass; see
   [../README.md](../README.md) §7.
5. `evidence.effect.status` — `provider_claim_only` or `confirmed_by_observation`.
6. `policy.decision` — always `accept`/`reject` derived from the verdict, with the note that the
   tool does not decide what your application does next.

With the verifier alone: `nti-conformance --receipt r.json --public-key k.pub --json`, which reports
`integrity_verdict`, `authority_verdict`, their reasons, `final_verdict`, `reasons`,
`authority_evidence` and `claims.authorized_execution`.

`authority_evidence` says what an authority answer rests on, which matters more than the verdict when
you are deciding what to rely on: `issuer_account` (the receipt's own root-bound status fields),
`status_source` (a supplied `nti.status-response/1` that verified and bound to this receipt),
`unverified_status_source`, `absent`, or `null` when the layer was not applicable or never reached.
A `PASS` over `issuer_account` is unedited and consistent, and it is still the issuer's account of
what a status source said. A receiver that needs the source's own word sets
`status_evidence: {"require_source_signature": true}` in its `nti.receiver.policy/1`, which turns an
acceptance over `issuer_account` into a bounded `HOLD` with
`reliance.reason: "status_source_signature_required"`. The design reasoning, and the alternative of
making it the default, is in [nti-spec-revision-2-plan.md](nti-spec-revision-2-plan.md) §3.

Two more fields answer the question a `PASS` does not: `claims.dimensions.signer_identity.state` is
`established`, `contradicted` or `not_established` for the key you pinned with
`--signer-key-id sha256:...`, and `authorization_status` is the receipt's own claim about
permission. A `PASS` with `signer_identity: not_established` means intact bytes by an author you
never named; a `PASS` with `authorization_status: not_established` means the signature is the
pinned party's and nothing in the evidence says the action was permitted. Neither is a defect in
the verifier, and a gate that turns either into an admission has moved beyond what the evidence
establishes.

`interop/uibc-eight/` pins the eight combinations of those two fields as signed artifacts with a
`cases.json`, so you can check the reading rather than take it from this paragraph.
`interop/uibc-eight/receiver.py` then shows one receiver converting the same reports into
`ACCEPT_EVIDENCE_ONLY` / `HOLD` / `REFUSE`, which is where an integrating team's own policy starts.
`nti_conformance.reliance` beside it writes a `nti.receiver.decision/1` record: the verifier's answer
under `evidence`, the gate's answer under `disposition`, and a `HOLD` that names its owner,
condition and deadline. A hold missing any of those is `NOT_EVALUABLE`; a hold past its deadline is
`REFUSE`; only a new decision over current evidence reaches `ACCEPT_EVIDENCE_ONLY`. The same record
names the evaluation instant the receiver's policy selected and the member it came from, so a later
reader can reproduce the freshness and revocation reading instead of guessing at the verifier's
clock. With `--trust-store`, the gate stops pinning one key and resolves the receipt's key against
the receiver's own `nti.trust.issuers/1` issuers, so a key that is unknown or was revoked before the
receipt refuses even a valid signature. With `--sign-key`, the record is attested with the
receiver's ML-DSA-87 key, so the decision can be shown to another organization without trusting the
database it came from. `--decided-at` is required, which keeps the hold deadline reproducible
rather than dependent on the machine's clock.

## 6. How to report an interoperability issue

An interoperability defect is the most valuable report this project can receive: a receipt that one
implementation accepts and another refuses means one of them misreads the protocol. Open an issue at
<https://github.com/abisheakp197/Neutral-Trust-Infrastructure/issues/new> with:

1. **The artefact** — the receipt or bundle, or the smallest fragment that reproduces it. Redact
   anything sensitive; the fields that matter are structural.
2. **The two commands and both outputs**, including exit codes.
3. **The expected verdict and which document says so** (profile, vector file, or case name).
4. **Your environment** — OS, `python3 --version`, `pip freeze | grep -E "nti|ube|cryptography"`,
   and the Node version if the TypeScript verifier is involved.
5. **Whether the receipt is real, synthetic, or produced for the report.** A synthetic receipt is
   fine; an unlabelled one wastes everyone's time.

Please do not report a security vulnerability in the issue tracker; see [SECURITY.md](../SECURITY.md).

## 7. How to propose an integration

Open an issue using the template below. It is deliberately short: if the answers are thin, the
integration is not ready and the issue is still a useful conversation.

### Integration proposal template

```markdown
### Integration proposal — <organisation or project>

**Existing application or workflow**
(one paragraph: what the system does, who operates it, what step would produce evidence)

**Existing identity and authorization mechanisms**
(service identities, keys, policy engine, human approvals, delegation, and how they are trusted today)

**Evidence currently produced**
(logs, database rows, tickets, PDFs, screenshots — and who can currently check them, and how)

**Receiving organisation or system**
(who verifies, in which organisation, under whose policy; or "same organisation, different team" if
that is the case)

**What NTI might add**
(the specific question the receiver cannot answer today, e.g. "was this effect the one we ordered",
"did anyone other than the producer see it", "can we refuse a second delivery")

**Expected integration effort**
(where the receipt would be built, where it would be verified, what has to be stored, roughly how much
code and how many teams)

**Security and trust assumptions**
(who holds the private key, how the public key reaches the receiver, clock assumptions, what happens
when a key is retired, what the receiver does for FAIL versus INCONCLUSIVE)

**How success will be measured**
(what the receiver could not do before and can now do, and what evidence would show it — number of
runs, refusals caught, manual steps removed. Not "interest", not "a pilot was discussed".)
```

Do not include a logo, a quote, or a commitment you cannot make. Nothing is published as an
integration, and nobody is added to [ADOPTERS.md](../ADOPTERS.md), without the evaluator's written
agreement and a publicly verifiable artefact.

## 8. Evidence required before claiming an adopter

This repository's rule, applied to everyone including the maintainer:

An organisation appears under "Actual organisational adopters" in [ADOPTERS.md](../ADOPTERS.md) only
when **all** of the following are true:

1. NTI runs in a real workflow that the organisation operates, not a demonstration, not a fork, not
   a research notebook.
2. There is a publicly verifiable artefact — a repository, a published receipt, a report, a
   deployment document — that a third party can reach without asking permission.
3. The organisation has confirmed, in writing, that it wants to be listed and what the entry says.

Anything short of that belongs in one of the other categories: active integration, independent
technical evaluation, independent reproduction, standards participation, or registered evidence.
An evaluation is not adoption. A reproduction is not adoption. Registration in a third-party ledger
is not adoption, approval or certification.

## 9. What is worth your scepticism

The claims in the README that you should test hardest:

| Claim | How to test it | Where it can fail |
| :--- | :--- | :--- |
| "the verifier shares no signing code with the producer" | read `packages/nti-conformance/src/nti_conformance/*` and search for signing | the verifier imports `dilithium-py` for verification; it must not import `ube_foundation` for signing |
| "editing any byte of the envelope is detected" | edit one byte of a bundle and run `consume.py` | editing the receipt only is caught by the signature; editing the envelope is caught by `bundle_id` |
| "the receiver's expectation is its own" | change `agreed_effect` in the receiver's policy | the demo passes `--expected-payload-hash` from the receiver's record |
| "replay is refused" | deliver the same receipt twice | the second verdict must fail the `replay` layer |
| "a genuine signature from an unaccepted key fails" | run the `untrusted` case | `issuer_trust FAIL`, `integrity PASS` under its own key |
| "published verdicts are unchanged" | run the conformance suite | `test_expected_payload_hash.py` asserts the table |
| "no production adoption" | search this repository for an adopter claim | [ADOPTERS.md](../ADOPTERS.md) lists none; if you find a claim elsewhere, report it as a documentation defect |

If any of these tests fails on your machine, that is an issue worth opening before you write any
code. Report it with the commands and outputs from §6.
