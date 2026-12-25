# Delivery report — WIMSE receiver and SynomosAI reciprocal packages

Prepared 2026-12-24. The A2/A7 fix is on `main` in
`b186f60f1e77e57d39c926bc16c52e151f4d9cff`; the live-lookup change is the
follow-up commit on `main`. Nothing in this report has been sent, published or
tagged.

## 1. Files created

| Path | Purpose |
| :--- | :--- |
| `reports/evidence-packages/README.md` | Index and separation note. |
| `reports/evidence-packages/DELIVERY_REPORT.md` | This report. |
| `reports/evidence-packages/wimse-receiver-evaluation/` | WIMSE v3 baseline plus Steven's four v7 authorization scenarios. |
| `reports/evidence-packages/wimse-receiver-evaluation/README.md` | Purpose, quick start, result summary and pin. |
| `reports/evidence-packages/wimse-receiver-evaluation/REQUEST.md` | The request, including the four scenarios and interpretations. |
| `reports/evidence-packages/wimse-receiver-evaluation/FIXTURES.md` | Exact fixture paths and receipt hashes. |
| `reports/evidence-packages/wimse-receiver-evaluation/TRUST.md` | Receiver configuration and required external inputs. |
| `reports/evidence-packages/wimse-receiver-evaluation/RUN.md` | Prerequisites and exact commands. |
| `reports/evidence-packages/wimse-receiver-evaluation/EXPECTED_RESULTS.md` | Expected/actual table and case notes. |
| `reports/evidence-packages/wimse-receiver-evaluation/LIMITATIONS.md` | Residual limits and nonclaims. |
| `reports/evidence-packages/wimse-receiver-evaluation/cases.json` | Machine-readable case definitions. |
| `reports/evidence-packages/wimse-receiver-evaluation/run_cases.py` | Runs Python and TypeScript on all cases. |
| `reports/evidence-packages/wimse-receiver-evaluation/fixtures/` | Pinned WIMSE v3 receipts, keys, states, policy, and the selected v7 case directories. |
| `reports/evidence-packages/wimse-receiver-evaluation/results/` | Generated Python, TypeScript and combined result reports. |
| `reports/evidence-packages/wimse-receiver-evaluation/MANIFEST.sha256` | Checksums for 85 files. |
| `reports/evidence-packages/synomosai-reciprocal/` | NTI half of the VATE proof-order exchange. |
| `reports/evidence-packages/synomosai-reciprocal/README.md` | Purpose, short answer, quick start and pin. |
| `reports/evidence-packages/synomosai-reciprocal/REQUEST.md` | Xinghua's request and the boundary of this package. |
| `reports/evidence-packages/synomosai-reciprocal/FIXTURES.md` | Pinned receipt, verifier and variant hashes. |
| `reports/evidence-packages/synomosai-reciprocal/RUN.md` | Prerequisites and exact commands. |
| `reports/evidence-packages/synomosai-reciprocal/EXPECTED_RESULTS.md` | Variant expectation table and proof-order comparison. |
| `reports/evidence-packages/synomosai-reciprocal/LIMITATIONS.md` | OpenSSL dependency, nonclaims and the unrun `uibc-core` side. |
| `reports/evidence-packages/synomosai-reciprocal/HANDOFF.md` | What Xinghua should run against `uibc-core` and what to send back. |
| `reports/evidence-packages/synomosai-reciprocal/run_variants.py` | Generates seven proof variants and runs the pinned VATE verifier. |
| `reports/evidence-packages/synomosai-reciprocal/fixtures/` | Pinned receipt, VATE verifier and optional cryptography helper. |
| `reports/evidence-packages/synomosai-reciprocal/variants/` | Seven generated proof variants. |
| `reports/evidence-packages/synomosai-reciprocal/results/` | Verifier transcript, signature transcript and variant JSON. |
| `reports/evidence-packages/synomosai-reciprocal/MANIFEST.sha256` | Checksums for 21 files. |

Unrelated working-tree change: `NTI_独立评估_20261224.html` was already untracked before this task. It was left untouched and was not committed. The A2/A7 correction is committed in `b186f60`; the live-lookup code and this package update are in the follow-up commit on `main`.

The WIMSE package copies selected canonical inputs; it does not change them.
The copies were compared with their source files by `diff`. The only added file
inside a copied v7 case is
`29-revocation-after-issuance/authority-state-referenced.json`, which is a copy
of `31-two-statements-latest-wins/authority-state-0.json`, the historical
statement the grant names by `revocation_ref`. It makes A2 share A1's receipt
bytes while supplying only that no-revocation statement, without a
`next_update`.

## 2. Exact commits and versions

| Item | Value |
| :--- | :--- |
| Repository | `https://github.com/abisheakp197/Neutral-Trust-Infrastructure` |
| Base commit | `6ef2155d59ed1d96e917b869b897fb171b67c89e` |
| A2/A7 fix | `b186f60f1e77e57d39c926bc16c52e151f4d9cff` on `main` |
| Live lookup | the follow-up commit after `b186f60` on `main`; adds `--authority-state-url` to both verifiers |
| Python verifier | `nti-conformance` 0.6.0 |
| TypeScript verifier | `nti-verify` 0.1.0 |
| Python | CPython 3.13.15 |
| Node.js | v24.22.3 |
| `dilithium-py` | 1.5.1 |
| `cryptography` | 51.0.1 |
| OpenSSL CLI | 3.5.10 |
| Source of WIMSE v3 | `interop/wimse-v3/` |
| Source of v7 cases | `interop/authorization-v7-vectors/` |
| Source of VATE receipt | `conformance/vate-recovery/` |

The package is pinned to the commits above. A recipient cannot reproduce the
A2/A7 verdicts from `6ef2155` alone: that commit contains the old rule. Check out
`b186f60` or later on `main`; the live-lookup commands need the follow-up
commit.

## 3. Checksums

| Package | Manifest | SHA-256 of manifest | Files covered |
| :--- | :--- | :--- | :--- |
| WIMSE receiver | `reports/evidence-packages/wimse-receiver-evaluation/MANIFEST.sha256` | `cb63eb6f3b9379316e07b64c95c39b6904026ab849a381e212a8e26078801e14` | 85 |
| SynomosAI reciprocal | `reports/evidence-packages/synomosai-reciprocal/MANIFEST.sha256` | `ed2365ed177f3ad137d84bedb2dbb7b916ac111c66ce2d963238f35c96824a3a` | 21 |

Both manifests verify with:

```bash
cd reports/evidence-packages/wimse-receiver-evaluation && sha256sum -c MANIFEST.sha256
cd reports/evidence-packages/synomosai-reciprocal && sha256sum -c MANIFEST.sha256
```

Key pinned hashes:

| Item | SHA-256 |
| :--- | :--- |
| VATE receipt | `e0e385b84e5cace66ec63c55377e18b989e79cddc850ab168cc017072a2b5aef` |
| VATE verifier | `602c83710d45cb6f90d2f9121e9363f288027aa72f455340cd0965183be1e4b8` |
| WIMSE clean receipt | `bb27936633fdaecaee86b7183c5717b0146909e421b2b8db0d024616e7033235` |
| v7 `01-established` receipt | `358cb3de5a96bd319e5c0c26daebf685d80dbdb9b759abbbf5b1e8cfb284b2b8` |
| v7 `29-revocation-after-issuance` receipt | `a709511b7a8bc952d6b73f0b6ba662707deb101020308b461e0d3cd899f9ff9d` |
| v7 `31-two-statements-latest-wins` receipt | `04e031c5b60e7f414f7d3630986c20d7d445aad61fda4a3e6bad9b5f59838e08` |

Every other file hash is in the two manifests and in `FIXTURES.md`.

## 4. Tests actually executed

### WIMSE receiver package

Executed from `reports/evidence-packages/wimse-receiver-evaluation/` with the
repository `.venv`:

```bash
PYTHON=$(git rev-parse --show-toplevel)/.venv/bin/python
$PYTHON run_cases.py
```

This runs 15 cases through both verifiers: 5 WIMSE v3 cases and 10
`nti.receipt.pq/7` cases. It ran Python and TypeScript, wrote
`results/python.json`, `results/typescript.json` and `results/all.json`.

Result:

- 15 cases matched the expected verdict in both implementations.
- 0 mismatches.
- 0 execution errors.
- Runner exit code: `0`.

The additional Python tests in `packages/nti-conformance/tests` also pass
(343 tests), including the freshness regressions and eight live-lookup tests.
The TypeScript suite passes (102 tests; the parity test is skipped when no
Python verifier is on PATH, and with `NTI_PYTHON_VERIFIER` set the run is
102/102 with no skips), including `test/authorization-v7.test.ts` and
`test/authority-state-lookup.test.ts`. The documented local HTTP commands were
executed for both verifiers: Python and TypeScript each returned PASS/0 and
recorded the URL as the selected statement's source.

Measured results:

| Area | Result |
| :--- | :--- |
| WIMSE v3 clean, duplicate, equivocation, bad inclusion | PASS, FAIL, FAIL, FAIL as documented |
| WIMSE v3 no-anchor high-assurance | INCONCLUSIVE/2 |
| v7 positive control A0 | PASS/0 |
| v7 replay with current revocation state A1 | FAIL/1 |
| v7 replay with only the historical no-revocation statement A2 | INCONCLUSIVE/2 |
| v7 delegation lifetime A3 | FAIL/1 |
| v7 revocation before action A4 | FAIL/1 |
| v7 scope outside A5 | FAIL/1 |
| v7 no authority state A6 | INCONCLUSIVE/2 |
| v7 restored old state only A7 | INCONCLUSIVE/2 |
| v7 old + later revocation A8 | FAIL/1 |
| v7 authentic bytes only A9 | INCONCLUSIVE/2, not a silent PASS |

The SHA-256 check of the WIMSE package passed after the manifest was regenerated
for the corrected fixtures and documents.

### SynomosAI reciprocal package

Executed from `reports/evidence-packages/synomosai-reciprocal/` with the
repository `.venv`:

```bash
PYTHON=$(git rev-parse --show-toplevel)/.venv/bin/python
$PYTHON run_variants.py
$PYTHON fixtures/verify_receipt.py fixtures/nti_receipt.json
$PYTHON fixtures/verify_signature_cryptography.py fixtures/nti_receipt.json
sha256sum -c MANIFEST.sha256
```

Results:

- `run_variants.py`: all 7 variants matched their expected verdict; exit `0`.
- Three accepted proofs: honest, standard RFC 6962, promoted-repeated.
- Reversed order, promoted-as-ordinary-left, left-dropped and forged-promoted:
  all FAIL/1.
- Original VATE receipt verifier: exit `0`; receipt is internally consistent
  and signed, but not bound to any operation.
- `cryptography` signature helper: PASS, over 421 bytes; embedded key is
  self-asserted.
- SHA-256 check of the VATE package passed 21/21 files.

The exact verifier transcript is in
`reports/evidence-packages/synomosai-reciprocal/results/verify-original.txt`.

No `uibc-core` command was run. No TypeScript command was run for the VATE
schema, because `nti-verify-ts` does not implement that schema.

## 5. Missing evidence and residual limits

1. **A2/A7 — fixed in `b186f60`; live lookup added in the follow-up commit.**
   The defect was a shared rule: a no-revocation statement with no `next_update`
   was read as current. The draft now clarifies that a statement leaving the
   grant live at the instant must carry `next_update`; a statement recording a
   revocation at or before the instant may omit it. Both Python and TypeScript
   now return INCONCLUSIVE/2 when the receiver holds only the historical
   no-revocation statement, and A0 still returns PASS/0 with a current
   statement. The CLIs now accept `--authority-state-url`; the fetched object
   goes through the same signature, binding, timeliness and freshness checks.
   Residual: one fetch is not an append-only proof, and `next_update` still
   bounds it. This does not establish that no later statement exists.
2. **A3 is not a literal expiry-at-receipt case.** It proves that a delegation
   link cannot outlive its parent grant. No fixture tests a link that expires
   between issuance and arrival. A4 covers revocation before the action.
3. **WIMSE v3 does not carry authorization.** The four scenarios are answered
   under `nti.receipt.pq/7`, not under the WIMSE v3 projection. This boundary is
   stated in the package.
4. **OpenSSL dependency remains.** `conformance/vate-recovery/verify_receipt.py`
   requires OpenSSL 3.5+ and raises `FileNotFoundError` if the CLI is absent.
   The `cryptography` helper verifies the same signature but is not a full
   verifier.
5. **`uibc-core` was not run.** The SynomosAI package is only the NTI half.
6. **No independent third-party validation.** All runs were by the NTI
   maintainer. Python and TypeScript share no code but were written by the same
   author. No W3C, IETF, WIMSE, ISO, CEN or company approval is claimed.

## 6. Does the WIMSE package satisfy Larry and Steven?

| Person | Request | Package | Tests run | Missing / unresolved | Ready to send |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Larry | Pinned, checksummed, reproducible receiver evaluation with exact bytes, expected verdicts, verifier commit, trust configuration and a case table | `reports/evidence-packages/wimse-receiver-evaluation/` | 15 cases, Python and TypeScript; 15 match, 0 mismatches; manifest regenerated; live HTTP lookup PASS/0 in both | A3 is lifetime not literal expiry; no third-party run; a single fetch is not an append-only proof | **Yes as an evaluation package**, with the commits stated. This report does not establish that a separate Larry-specific case list exists in the repository; none was found. |
| Steven | Four authorization scenarios with the stated receiver interpretations | Same | A0–A9, both verifiers; A2/A7 now INCONCLUSIVE/2; live lookup PASS/0 | A3 is partial; WIMSE v3 itself does not implement authorization; one fetch is not an append-only proof | **Yes as an evaluation package.** It answers the scenarios it can and states the residual single-fetch limit. It is not a completed conformance result and must not be described as one. |
| Xinghua | NTI side of the VATE proof-order exchange | `reports/evidence-packages/synomosai-reciprocal/` | 7 variants, VATE verifier, cryptography signature check; all match; 21/21 manifest | `uibc-core` not run; OpenSSL dependency; no TypeScript VATE path | **Yes, as the NTI half only.** It is ready to share with the boundary stated. |

The WIMSE package now matches the supplied interpretation on A2/A7 without
changing the signed receipt bytes. It remains an evaluation package, not a
conformance certificate, and the residual single-fetch limit is still stated
rather than hidden.

## 7. Proposed email

Do not send this until the residual limits above have been reviewed. It is a
request for a short technical-evaluation slot, not a claim of approval.

```text
Subject: Request for a short independent technical-evaluation slot — NTI WIMSE receiver package

This note was prepared with AI assistance on behalf of Abisheak.

Hello Larry, Steven, Gaowei, and Song,

I have prepared a small, pinned receiver-evaluation package for NTI and would
like to ask for a short slot to have it evaluated independently.

The package is prepared in the repository at
`reports/evidence-packages/wimse-receiver-evaluation/`. The A2/A7 fix is on
`main` in `b186f60`; the live-lookup change is the follow-up commit on `main`.

It contains the exact receipt bytes, the receiver trust inputs, Python and
TypeScript commands, SHA-256 checksums, and a case table with expected and
actual verdicts. It covers the WIMSE v3 receiver baseline and the four
authorization scenarios Steven supplied: replay after a state change, a
delegation validly signed but revoked or lifetime-invalid, evidence restored
from before a revocation, and identity that verifies while scope does not cover
the action.

The authorization set includes the case where the receiver holds only a
historical no-revocation statement and not the separate revocation statement.
Both implementations now return NOT EVALUABLE for that case, because a statement
with no `next_update` is not a claim about the present. I would value an
independent read on whether the residual freshness rule is strong enough for
your receiver.

This is not a certification request, an adoption proposal, or a claim of W3C,
IETF, or company approval. It is a request for technical review of the evidence
and the residual freshness limit.

Would a 20-minute slot in an upcoming WIMSE call be possible? I can send the
package link and a one-page summary in advance.

Best,
Abisheak
```

For Xinghua, the separate package is at
`reports/evidence-packages/synomosai-reciprocal/`. It is in the same repository
commit; no release tag has been created.

No email to Xinghua has been sent either.
