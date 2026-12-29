# Delivery readiness — seven participant packages

Prepared 2026-12-25 from the working tree in `/workspace/project`. Every package command that could
run in this environment was executed on this tree; the clean-clone install lines and the cases
needing a participant's own tooling or service are listed as exceptions below. Nothing has been
sent, published, tagged, pushed or committed.

The seven packages are in `deliveries/`, one directory per participant. This file is the index and
the honest status board; each package's `LIMITATIONS.md` remains authoritative for its own gaps.

## Status board

| Participant | Request fulfilled | Package path | Tests run | Missing items | Ready to send |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Xinghua Zhao — SynomosAI | Yes, with the VATE finding reproduced | `reports/participant-evaluations/deliveries/synomosai/` | VATE verifier exit 0; 7 variant rows (3 accepted); cryptography signature PASS; WIMSE matrix 10/0; `uibc-core` gate PASS while manifest command fails; manifest 9/9 OK | VATE proof bytes still non-unique; no VATE openssl fallback; `uibc-core` verifier not run; full exchange not run | **Yes**, with the nonclaims in `VATE-RECOVERY.md` and `LIMITATIONS.md` |
| Allan Smeyatsky — VAID | Partly: NTI side measured, VAID side absent | `reports/participant-evaluations/deliveries/vaid/` | `ed25519_receipt.py` exit 0; 3 receipt/raw checks; 4 v7 delegation vectors in Python and TypeScript; manifest OK | No VAID tooling or badge; no VAID chain; no VAID reference vectors/verifier received; replay unaddressed; NTI-side hybrid only, VAID's hybrid not run | **Yes, with a stated reduction**: a mapping and NTI measurement, not a completed bidirectional test |
| Kashish Kanojia — Creduent | Yes on canonicalisation and boundaries; cross-implementation only on NTI | `reports/participant-evaluations/deliveries/creduent/` | `jcs_boundary.py` exit 0; neutral matrix `gaps`/1; 53 `test_jcs.py` pass; `jcs_crosscheck.py` 15 cases, 0 mismatches; manifest OK | One verifier for the RFC 8785 profile; no Creduent SDK, signed document or verifier received; no VAID; replay not built | **Yes**, with the `gap: 1` stated rather than hidden |
| Iman — EMILIA | Yes | `reports/participant-evaluations/deliveries/emilia/` | Case A exit 0, Case B exit 1, Case C exit 2; control D1 exit 0, D2 exit 1 (received 10:10, accepted 10:30), D3 exit 2; bundle hashes 7/7 OK after both runs; 17 tests pass; manifest 35/35 OK; Iman reports independently rerunning `6ef2155` with 14 matching hashes and all three results | No EMILIA product was evaluated; bundle keys and supplier acceptance records are synthetic; control D1-D3 are new NTI tests, not previously delivered Case A/B/C results; Iman's rerun predates the `received_at` rebuild, so his 14 hashes are not the current 35-entry manifest | **Yes** |
| Laura — Firecrawl | Yes, as independent evaluation material | `reports/participant-evaluations/deliveries/firecrawl/` | 49 tests pass; live bundle `PASS` exit 0; synthetic bundle `PASS` exit 0; manifest OK | Firecrawl has not integrated NTI or signed with its own key; no production-integration claim | **Yes**, as material for her engineering team |
| Njal Gaute Soll — REHT | Yes; digest question answered | `reports/participant-evaluations/deliveries/reht/` | 11-case matrix 11 agree / 0 disagree; 12 tests pass; `recompute.py` 5/5 PASS; current-tree JSON labels `authorization_status: not_established` and `authorization_comparison: skipped`; transcript included; manifest 13/13 OK | The PyPI 0.5.1 wheel still differs from its tag (0.6.1, published 2026-12-29, matches a build of its tag); #161 remains open; v3 duplicate redemption acknowledged, not re-tested | **Yes** |
| Buzz — Hive Life | Yes, with a network prerequisite | `reports/participant-evaluations/deliveries/hive-life/` | All 8 documented commands re-run at their commit; outputs match stored transcripts apart from exit lines and random ports; pins PASS; live `REVERIFY: PASS` | Their repository is not vendored, so the run needs a clone and network | **Yes**, given a clone at `0a9a3b0` |

"Tests run" means commands executed by the maintainer on this tree unless explicitly labelled as a
participant report. It does **not** mean a participant ran them. Two participant-reported
independent reruns are on record: Buzz / Hive Life's 2026-12-23 reproduction at NTI 0.5.0/0.5.1,
and Iman's rerun of `6ef2155` reported on 2026-12-25 with 14 matching hashes and all three control
results. Neither was observed by the maintainer, and Iman's rerun predates the `received_at` rebuild;
none of the seven current packages has been independently validated byte for byte.

## Dependency and executability inventory

Used as documented in this environment: Python 3.13.15 and the repository `.venv`;
`nti-conformance` 0.6.0 installed editable; `jcs`; `rfc8785` 0.1.4; `pytest`;
`ube-foundation`; `cryptography`; `dilithium-py`; Node v24.22.3 with
`packages/nti-verify-ts/dist` already built.

Not installed, so the matching feature was not exercised: `vaid-mint` or any VAID SDK;
a Creduent SDK or CLI; an installed/executed `uibc-core` verifier (only the 0.5.12 sdist gate was run); any EMILIA product; a Firecrawl provider key.

Not re-run here, and disclosed rather than implied: the clean-clone install lines in
`synomosai/RUN.md` and `firecrawl/RUN.md` (the environment was already provisioned) and
`npm ci`/`npm run build` (the existing `dist/` was used). The VATE wrapper's openssl absence was
simulated by emptying `PATH`, not by testing on a host with OpenSSL older than 3.5. Hive Life needs
their repository; it was cloned to `/tmp/aah` for verification, but it is not vendored.

Every other command in every `RUN.md` was executed. Where output is abridged in an
`EXPECTED_RESULTS.md`, the file now says so.

## 1. Xinghua Zhao — SynomosAI

**Requested.** In his 2026-12-24 emails and attached report: an answer to which NTI layer accepts a
correct and an incorrect artefact identically, a first test target, the exact VATE receipt and its
proof-order variants, the OpenSSL qualification, Python commands, and a reciprocal `uibc-core`
test, with the full exchange in both directions.

**Prepared.** `README.md`, `REQUEST.md`, `FIXTURES.md`, `RUN.md`, `EXPECTED_RESULTS.md`,
`LIMITATIONS.md`, `VATE-RECOVERY.md`, `RECIPROCAL-uibc-core.md`, `COVER-NOTE.md`,
`vate_proof_variants.py`, `verify_vate_signature_cryptography.py`, and a manifest over both
receipts, the matrices and the scripts.

**Verified.** The VATE receipt hashes to `e0e385b8…`; its payload, leaf, root and proof reproduce,
and the 4,627-byte signature verifies. `vate_proof_variants.py` shows the shipped VATE verifier
accepting the published proof, the standard proof with `promoted` removed, and a proof with
`promoted` repeated, while rejecting the reversed order and forged promoted value. The cryptography
helper verifies the same signature without openssl; with an empty `PATH`, the shipped VATE verifier
raises `FileNotFoundError`. The WIMSE `proof_matrix.py` still exits 0 with 10/10 agreement. The
`uibc-core` 0.5.12 gate exits 0 while its own manifest command
`python -m check_lab_bundle.py <dir> <zip>` does not resolve. The manifest verifies 9/9.

**Incomplete.** The VATE proof layer still accepts more than one byte form for the same root, and
the VATE verifier still has no openssl fallback. The reverse-order claim was corrected: this
verifier rejects it; Xinghua's skip-anywhere verifier accepts it. The `uibc-core` verifier was not
run, and the full exchange has not happened.

**Ready.** Yes, with the nonclaims in `VATE-RECOVERY.md` and `LIMITATIONS.md`: one finding is
reproduced and one is reproduced with a correction; neither is fixed.

## 2. Allan Smeyatsky — VAID

**Requested.** In his 2026-12-24 email: bidirectional NTI ↔ VAID interoperability; identity and
delegation exchange; valid and modified evidence; signature verification; delegation boundaries;
replay; authorization boundaries; ML-DSA-87 versus VAID's Ed25519 and its documented Ed25519 +
ML-DSA hybrid; and a first bundle exchange, with reference vectors and a verifier he can bring.

**Prepared.** `README.md`, `REQUEST.md`, `FIXTURES.md`, `RUN.md`, `EXPECTED_RESULTS.md`,
`LIMITATIONS.md`, `MAPPING.md`, `FIRST-BUNDLE.md`, `COVER-NOTE.md`, and a manifest over the five
NTI vectors. `REQUEST.md` now restates Allan's 2026-12-24 email; `FIRST-BUNDLE.md` defines what is
ready now and the minimum VAID artifacts needed for the return half.

**Verified.** `ed25519_receipt.py` exits 0 and prints the four measurements in
`EXPECTED_RESULTS.md` §1: library PASS; receipt under `nti.receipt.pq/4` FAIL/1; classical profile
PASS/0; raw `--alg Ed25519` PASS/0. TypeScript matches both receipt verdicts and exit codes. Four
of NTI's own `nti.receipt.pq/7` delegation vectors run through both implementations with the stated
results: `01-established` PASS/0 in both; `03-delegation-widens`,
`04-delegation-chain-broken`, and `24-link-key-belongs-to-another-principal` FAIL/1 in both. The
manifest verifies.

**Incomplete.** No VAID tooling exists here: no `vaid-mint`, no badge produced by VAID, no VAID
delegation chain, and no VAID reference vectors or verifier received. Replay is not implemented
anywhere in NTI. NTI has no hybrid profile; VAID's documented Ed25519 + ML-DSA hybrid was not run.
The package states each of these in `LIMITATIONS.md` and `FIRST-BUNDLE.md`.

**Ready.** Yes as a mapping plus a measured NTI-side boundary, with the reduction stated up front.
It is not a completed bidirectional interoperability test and must not be described as one.

## 3. Kashish Kanojia — Creduent

**Requested.** In his 2026-12-24 email: a Creduent-side interoperability test over DNS-bound
`creduent://` identities, Ed25519 attestations and RFC 9421 wire signatures; verification and
delegation boundaries against both NTI (ML-DSA-87) and VAID (Ed25519); cross-implementation and
replay/tamper testing; and an offer to align vectors and run verification on Creduent's side.

**Prepared.** `README.md`, `REQUEST.md`, `FIXTURES.md`, `RUN.md`, `EXPECTED_RESULTS.md`,
`LIMITATIONS.md`, `MAPPING.md`, `FIRST-BUNDLE.md`, `COVER-NOTE.md`, two vectors, the boundary
script, the RFC 8785 cross-check script, and a manifest. `REQUEST.md` now restates Kashish's email;
`FIRST-BUNDLE.md` defines the minimum Creduent artifacts for the return half.

**Verified.** `jcs_boundary.py` exits 0 and reproduces the side-by-side forms. The neutral matrix
exits 0 with `verdict: gaps` and `gap: 1`; both Creduent vectors accept under
`demo-rfc8785-ed25519`. `pytest packages/nti-conformance/tests/test_jcs.py -q` gives 53 passed.
`jcs_crosscheck.py` reports 15 cases, 0 mismatches, with `rfc8785` 0.1.4 as a separate
implementation. The manifest verifies. The package was corrected where it implied the `jcs` oracle
was the only second opinion; `rfc8785` is now named alongside it.

**Incomplete.** The RFC 8785 profile still has one NTI verifier, so the matrix keeps reporting a
gap; two oracles check the canonicaliser, not a second verifier. No Creduent SDK or VAID tooling
was installed. Cross-implementation tests with VAID were not run. Replay is not built.

**Ready.** Yes, because the unresolved item is named in the package and in the matrix output. The
sorted-key format is not described as RFC 8785; the RFC 8785 profile is separate and tested.

## 4. Iman — EMILIA

**Requested.** In her 2026-12-24 emails: join the first round from the receiving side; one order
authorised at signing, with purchasing authority lost before acceptance; decide whether the
company committed at signing or whether the employee's authority must be checked again; run the
same order twice with only the company's rule changed (signing -> PASS, acceptance -> FAIL); and
provide receiver-side trust setup, commands, machine-readable reports and a guide. If only a
timestamp is available, record "can't tell".

**Prepared.** `README.md`, `REQUEST.md`, `FIXTURES.md`, `RUN.md`, `EXPECTED_RESULTS.md`,
`LIMITATIONS.md`, `RECEIVING-GUIDE.md`, `COVER-NOTE.md`, one bundle, a second bundle with the
withdrawal time removed, the D1-D3 control bundles and supplier acceptance records, three policies,
and a manifest.

**Verified.** Case A exits 0 with `FINAL: PASS`; Case B exits 1 with `FINAL: FAIL`; Case C exits 2
with `FINAL: INCONCLUSIVE`. `sha256sum -c` over the bundle and keys reports every line OK after
both runs, so the signed evidence is unchanged between the cases. The control D1/D2/D3 commands
return PASS/0, FAIL/1 and INCONCLUSIVE/2 with the signing receipt and withdrawal fixed and only the
supplier acceptance record changing. The 17 tests under `reports/participant-evaluations/emilia`
pass. The manifest verifies 35/35. Iman separately reports that he ran `6ef2155` locally: the 14
file hashes matched before and after, D1 passed, D2 failed, and D3 was inconclusive with the
withdrawal time absent. That is participant-reported, not maintainer-observed. It also predates
the `received_at` rebuild in this tree, so the 14 hashes he checked are not the current 35-entry
manifest; the current control has fresh keys, acceptance records and hashes. The earlier false statement
that `--public-key` is mandatory was removed from the receiving guide; the verifier does not
require it, and the guide now says what is actually needed.

**Incomplete.** The order and keys are synthetic; no EMILIA product was evaluated. Because keys are
generated per build, the bundle is verifiable byte for byte but not reproducible byte for byte.

**Ready.** Yes. This is the most complete package of the seven.

## 5. Laura — Firecrawl

**Requested.** The existing Firecrawl evaluation package, reproducible installation and execution
instructions, a synthetic example, verification commands and expected results, recorder workflow,
provider-signing explanation, known limitations, and a clear separation of recorder-signed
evidence, provider-signed evidence, provider response bytes and recorder claims.

**Prepared.** `README.md`, `REQUEST.md`, `FIXTURES.md`, `RUN.md`, `EXPECTED_RESULTS.md`,
`LIMITATIONS.md`, `EVIDENCE-KINDS.md`, and a manifest. The package points at the existing
`examples/firecrawl-evaluation/` trees rather than copying them.

**Verified.** `pytest examples/firecrawl-evaluation -q` gives 49 passed. `verify_bundle.py` on
`live-run-20261224` returns `verdict: PASS (exit 0)` with the three dimensions PASS and the
bundle-local trust-anchor caveat printed. The same command on `sample-bundle` returns PASS/0 and
shows the committed 404 as a failed request, not a verifier failure. The manifest verifies. A claim
that "no provider signature exists anywhere" was narrowed to "no Firecrawl provider signature";
the synthetic provider key exists only inside a test.

**Incomplete.** Firecrawl has not integrated NTI and has not signed evidence with its own key. The
synthetic bundle is invented by the harness, and the live bundle is recorder-signed, not
provider-signed. `nti-verify` is not published on npm. The PyPI 0.5.1 wheel is not the tagged code.

**Ready.** Yes as material for Firecrawl's engineers to evaluate NTI independently. It does not
demonstrate, and must not be read as, a live Firecrawl integration.

## 6. Njal Gaute Soll — REHT

**Requested.** In his 2026-12-24 email: reproduce the finding; answer whether a PASS may be issued
when the executed effect does not match the authoriser-bound expected digest; confirm the
`--expected-payload-hash` behaviour, the opt-in qualification, and the 0.5.1 wheel difference; and
answer whether the published effect digests can be independently recomputed.

**Prepared.** `README.md`, `REQUEST.md`, `FIXTURES.md`, `RUN.md`, `EXPECTED_RESULTS.md`,
`LIMITATIONS.md`, `EFFECT-DIGEST.md`, `COVER-NOTE.md`, a local `recompute.py` entry point, and a
manifest over the vendored inputs and the canonical recomputation script.

**Verified.** `run_matrix.py` reports 11 agree / 0 disagree. The 12 tests pass. `recompute.py`
prints the three-case table, the four published values and five PASS lines shown in
`EXPECTED_RESULTS.md` §4: the observer's `47264b3c…` is the SHA-256 of the case file's own bytes,
while the six-vector fixture's `595fed…` reproduces under the canonical-effect rule. The manifest
verifies 13/13, including the current-tree c2 JSON transcript. A defect was found here: the delivery-local `recompute.py` had drifted into a
different two-case script whose output did not match the package. It now delegates to the canonical
implementation at `reports/participant-evaluations/reht/recompute.py`, and the documented output is
what actually prints. On the current tree, the bare-PASS output prints `authorized execution:
not_established`, the `expected_effect_match` reason and `NOT-AN-AUTHORIZATION-CLAIM`; Njal's
observation that this was absent matches `562bbe99`. The reply states the difference rather than
claiming their observation was wrong. The `--json` form now carries `authorization_status`,
`authorization_comparison: skipped` and `authorization_comparison_basis`, and both Python and
TypeScript regression tests assert those fields on the c2 fixture.

**Incomplete.** The published PyPI wheel remains different from the tagged code; the package
records this as a release-provenance defect rather than hiding or rewriting it. The v3 duplicate-
redemption case Njal reports is acknowledged but not re-tested here.

**Ready.** Yes. The digest question is answered, including the discrepancy and its cause.

## 7. Buzz — Hive Life

**Requested.** A reproducible command sequence, pinned fixture references, an expected output
transcript, PASS/FAIL/INCONCLUSIVE explanations, verification instructions, and known limitations
and version information, while preserving the difference between our reproduction and Buzz's
independent evaluation.

**Prepared.** `README.md`, `REQUEST.md`, `FIXTURES.md`, `RUN.md`, `EXPECTED_RESULTS.md`,
`LIMITATIONS.md`, and a manifest over the stored transcripts and the trace they refer to.

**Verified.** Their repository was cloned at `0a9a3b06ebdba7cc867f7435cdddc972a7a4e182` and all
eight documented commands were re-run. `verify-pins.py` reports `PINS: PASS`; the calibration
self-test reports `DISCRIMINATION: PASS`; the live transcript re-scores 6 PASS / 2 INDETERMINATE
(AA-05, AA-08) and prints `REVERIFY: PASS`; the transcript SHA-256 is
`337bfcd5e7764e01790aceaf3955adaacae81eb858b9fb2e0c93e5ee20e57f90`, matching the filename
prefix. The re-run outputs match the stored transcripts apart from the `EXIT=` lines and random
mediation ports; the mediation excerpt now says explicitly that the port differs per run.

**Incomplete.** Their repository is not vendored, so the sequence needs a clone and network. This
package records our reproduction; Buzz's own independent evaluation was at 0.5.0/0.5.1 and is
referenced, not reproduced here.

**Ready.** Yes, with the clone/network prerequisite stated in `RUN.md`.

## Cross-package verification performed

| Check | Result |
| :--- | :--- |
| `sha256sum -c MANIFEST.sha256` in all seven packages | every listed file OK |
| `pytest packages/nti-conformance/tests -q` | 343 passed |
| `npm test` in `packages/nti-verify-ts` | 103 tests: 102 pass, 1 skip without `NTI_PYTHON_VERIFIER`; 103 pass, 0 skip with it |
| Python/TypeScript parity with `NTI_PYTHON_VERIFIER` set | "the Python verifier and this one agree on every vector" |
| `pytest reports/participant-evaluations/emilia -q` | 17 passed |
| `pytest reports/participant-evaluations/reht -q` | 12 passed |
| `pytest examples/firecrawl-evaluation -q` | 49 passed |

### Final command pass, 2026-12-24

Every command below that can run in this environment was re-run on the working tree that became the
verified commit; the base before the corrections was `fc5435b`. Exit codes are the observed ones,
not the ones the package hoped for.

| Package | Commands re-run | Observed |
| :--- | :--- | :--- |
| SynomosAI | VATE verifier; proof variants; cryptography helper; WIMSE matrix; `uibc-core` shipped-command gate | 0; 0; 0; 0 (10/10); 0 (gate PASS, 18 entries) |
| SynomosAI | VATE verifier with an empty `PATH`; `uibc-core` manifest command | 1 with `FileNotFoundError: openssl`; 1 with `No module named 'check_lab_bundle'` |
| VAID | `ed25519_receipt.py`; mixed receipt; classical profile; raw `--alg Ed25519` | 0; 1; 0; 0 |
| VAID | TypeScript mixed and classical; four v7 delegation vectors in Python and TypeScript | 1, 0; Python 0/1/1/1; TypeScript 0/1/1/1 |
| Creduent | `jcs_boundary.py`; neutral matrix; `test_jcs.py`; RFC 8785 cross-check | 0 (`gap: 1`); 0 (`gaps`/1); 53 passed; 15 cases, 0 mismatches |
| EMILIA | Case A; Case B; Case C; control D1/D2/D3; bundle hash before/after A and B; package tests | 0 PASS; 1 FAIL; 2 INCONCLUSIVE; 0/1/2; 7/7 OK; 17 passed |
| Firecrawl | package tests; live bundle; synthetic bundle; four tamper walkthroughs | 49 passed; 0 PASS; 0 PASS; 1/1/1/1 (all correctly refused) |
| Firecrawl | TypeScript suite with `NTI_PYTHON_VERIFIER` | 103 pass, 0 fail, 0 skip |
| REHT | 11-case matrix; c2 authorisation question and current-tree JSON transcript; digest recomputation; package tests | 11 agree / 0 disagree; 2 INCONCLUSIVE; `authorization_comparison: skipped`; five PASS lines; 12 passed |
| Hive Life | local transcript checks; fresh clone at `0a9a3b0`, all eight commands | 0; 0 for `verify-pins`, self-test, observed, ablation, mediation, verdict, reverify and digest |
| All seven | `sha256sum -c MANIFEST.sha256` | every listed file OK; 9/5/4/35/30/13/8 files by package (104 total) |

Not executed because the tool or service is absent: any command against VAID's own tooling, any
Creduent SDK command, any EMILIA product command, a Firecrawl provider key or live re-fetch, and a
VM with OpenSSL older than 3.5. Those absences are stated in the individual `LIMITATIONS.md` files and are not converted into
a result.

These are maintainer-run checks. Differential parity and fuzzing by the maintainer are not
third-party validation. No participant has run these packages, agreed with them, adopted anything,
or endorsed anything.

The full suites include the current authorization-v7 work: the `next_update` rule for a statement
that leaves the grant live (`b186f60`), and receiver-side live lookup with
`--authority-state-url` in both the Python and TypeScript CLIs (`3d3d6e3`, tests in
`test_authority_state_lookup.py` and `authority-state-lookup.test.ts`). The participant packages
use local authority-state files, so none of them requires network access; the live lookup is part
of the shared verifier the packages exercise, not a claim that any participant tested a live
endpoint. `interop/authorization-v7-vectors/` remains the source for the delegation boundary
cases used in the VAID package.

## Working-tree notes

- Documentation and package fixes are committed in the verified commit. The final push hash is
  recorded in the participant handoffs and the final audit report; this file does not self-reference
  its own commit.
- The seven delivery directories, their manifests, and this report are committed. The only untracked
  item observed at final verification was `NTI_独立评估_20261224.html`; it is unrelated to the
  packages and was left in place. `.venv` is an environment directory, not package content.
- `reports/participant-evaluations/FINAL_DELIVERY_STATUS.md` and
  `reports/participant-evaluations/STATUS.md` are earlier status records. Their participant names,
  HEAD hash, test counts and `recompute.py` transcript are out of date; they are marked superseded
  and are not delivery instructions.
- No unrelated working-tree changes were removed or overwritten.

## Post-readiness verification added on 2026-12-24

The seven packages above were not re-sent or re-run as part of the later
authorization `/7` work. This section records what changed in the repository after
the readiness table was written, so a reader does not mistake it for evidence that
a participant received it.

- `interop/authorization-v7-vectors/33-…` through `38-…` pin arrival-instant
  delegation and authority-expiry cases. They are exercised in Python by
  `test_authorization_v7_vectors.py`, in TypeScript by
  `authorization-v7.test.ts`, and by the Python/Node parity test.
- `interop/authority-publication-vectors/` adds the optional append-only
  publication path. An endpoint statement alone is INCONCLUSIVE; a verified
  record containing a bound later revocation is FAIL; a record without a
  verifiable previous checkpoint, or with a root that does not match its
  entries, is INCONCLUSIVE. The path does not prove absence of revocation.
- The human-readable CLI report now adds `NOT-AN-AUTHORIZATION-CLAIM` when a
  PASS is not an authorized-execution claim. The machine-readable fields are
  unchanged: `verdict`/`final_verdict`, `authorization_status`,
  `requires_authorized_execution` and `claims.authorized_execution`.

These are additions to the repository and its tests. No participant package was
edited by this work, and nothing was sent, published, tagged, pushed or
committed.
