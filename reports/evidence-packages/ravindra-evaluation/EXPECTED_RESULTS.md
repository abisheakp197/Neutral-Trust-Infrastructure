# Expected results

What each case should answer at the pin (`evaluation-2026-12-26-r2`, `abcce08`,
`nti-conformance` 0.6.1). Every row is also pinned inside the case itself — in
`expected.json` for a directory case, in `cases.json` for a suite — so this table
is a reading aid, not the source of truth. The runner compares against the case.

Verdicts are three-valued. `PASS` means the evidence establishes the claim,
`FAIL` means it contradicts it, `INCONCLUSIVE` means it cannot answer. Exit codes
follow: `0` PASS, `1` FAIL, `2` INCONCLUSIVE.

## 1. Receiver-side authorization

| Suite | Case | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| v7 | `01-established` | PASS | 0 |
| v7 | `02-capability-outside-scope` | FAIL | 1 |
| v7 | `11-policy-different-document` | FAIL | 1 |
| v7 | `12-policy-requires-delegation` | FAIL | 1 |
| v7 | `15-admission-rejects-authorizer` | FAIL | 1 |
| v7 | `19-direct-grant` | PASS | 0 |
| v7 | `21-grant-subject-mismatch` | FAIL | 1 |
| v7 | `27-amount-at-the-boundary` | PASS | 0 |
| v7 | `32-scope-names-no-capability` | FAIL | 1 |
| v5 | `01-authorized-execution-established` | PASS | 0 |
| v5 | `02-allow-with-revoked-authority` | FAIL | 1 |
| v5 | `05-expected-effect-mismatch` | FAIL | 1 |

## 2. Delegation integrity

| Suite | Case | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| v7 | `03-delegation-widens` | FAIL | 1 |
| v7 | `04-delegation-chain-broken` | FAIL | 1 |
| v7 | `05-delegation-cycle` | FAIL | 1 |
| v7 | `06-delegation-outlives-parent` | FAIL | 1 |
| v7 | `07-delegation-unkeyed` | INCONCLUSIVE | 2 |
| v7 | `20-delegation-too-deep` | FAIL | 1 |
| v7 | `22-link-introduces-capability` | FAIL | 1 |
| v7 | `23-capability-spelling-narrows` | PASS | 0 |
| v7 | `24-link-key-belongs-to-another-principal` | FAIL | 1 |
| v7 | `25-link-signature-forged` | FAIL | 1 |
| v7 | `26-link-schema-unreadable` | INCONCLUSIVE | 2 |
| v7 | `33-delegation-valid-at-arrival` | PASS | 0 |
| v7 | `34-delegation-expired-before-arrival` | FAIL | 1 |
| v7 | `35-delegation-expiry-boundary` | PASS | 0 |
| v7 | `36-delegation-expired-after-boundary` | FAIL | 1 |
| v7 | `38-parent-grant-expiry` | FAIL | 1 |

## 3. Replay resistance

| Suite | Case | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| v3 | `duplicate-redemption` | FAIL | 1 |
| v3 | `equivocation` | FAIL | 1 |
| v3 | `cross-silo-duplicate` | FAIL | 1 |

## 4. Execution evidence verification

| Suite | Case | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| v3 | `clean-local` | PASS | 0 |
| v3 | `clean-high-assurance` | PASS | 0 |
| v3 | `bad-inclusion` | FAIL | 1 |
| review | `allow-clean` | PASS | 0 |
| review | `unsigned` | INCONCLUSIVE | 2 |
| review | `wrong-signing-key` | FAIL | 1 |

## 5. Revocation and applied-at ordering

| Suite | Case | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| revocation | `applied-after` | PASS | 0 |
| revocation | `applied-at-instant` | FAIL | 1 |
| revocation | `applied-before` | FAIL | 1 |
| revocation | `applied-before-required` | FAIL | 1 |
| revocation | `conflicting` | INCONCLUSIVE | 2 |
| revocation | `no-record` | INCONCLUSIVE | 2 |
| revocation | `other-revocation` | INCONCLUSIVE | 2 |
| revocation | `tampered` | INCONCLUSIVE | 2 |
| revocation | `uncertainty-spans` | INCONCLUSIVE | 2 |
| revocation | `unsigned` | INCONCLUSIVE | 2 |
| revocation | `wrong-verifier` | INCONCLUSIVE | 2 |
| v7 | `08-revoked-before-instant` | INCONCLUSIVE | 2 |
| v7 | `09-revocation-statement-unbound` | INCONCLUSIVE | 2 |
| v7 | `10-revocation-evidence-missing` | INCONCLUSIVE | 2 |
| v7 | `14-revoked-before-acceptance` | INCONCLUSIVE | 2 |
| v7 | `29-revocation-after-issuance` | INCONCLUSIVE | 2 |
| v7 | `31-two-statements-latest-wins` | INCONCLUSIVE | 2 |

## 7. Status evidence provenance

| Suite | Case | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| review | `allow-clean-with-response` | PASS | 0 |
| review | `allow-clean-response-required-absent` | INCONCLUSIVE | 2 |
| review | `allow-clean-tampered-response` | FAIL | 1 |
| review | `allow-clean-wrong-source` | FAIL | 1 |
| review | `allow-response-stale` | INCONCLUSIVE | 2 |
| review | `allow-response-unbound` | INCONCLUSIVE | 2 |
| review | `allow-response-wrong-subject` | FAIL | 1 |
| review | `allow-stale-status` | INCONCLUSIVE | 2 |
| v3 | `missing-source-version` | INCONCLUSIVE | 2 |

## 6. Receiver governance and HOLD

| Case | Disposition | Decision status | Trust accepted |
| :--- | :--- | :--- | :--- |
| `attacker-no-pin` | REFUSE | COMPLETE | False |
| `attacker-pinned` | REFUSE | COMPLETE | False |
| `clean-no-pin` | ACCEPT_EVIDENCE_ONLY | COMPLETE | True |
| `clean-pinned` | ACCEPT_EVIDENCE_ONLY | COMPLETE | True |
| `edited-after-sealing` | REFUSE | COMPLETE | True |
| `evidence-removed-declared` | HOLD | COMPLETE | True |
| `self-declared-pass` | HOLD | COMPLETE | True |
| `unsigned` | HOLD | COMPLETE | None |
| `deny-sealed-zero-arrivals` | ACCEPT_EVIDENCE_ONLY | COMPLETE | True |
| `deny-with-arrival` | REFUSE | COMPLETE | True |

## 8. Python/TypeScript agreement

Area 8 is not a separate set of cases: it is the 63 verifier cases above, each
run a second time through `packages/nti-verify-ts/dist/cli.js`, compared field by
field with the Python answer. What is compared is the verdict, the exit code, the
integrity and authority layers, the anchor and clearing layers where the case has
them, `authorized_execution`, and every dimension state both implementations
report. Zero disagreements is the expected result.

A case is not counted for area 8 when Node is absent, when the build is missing,
or when one implementation returns no JSON; the runner records that as an error
and exits non-zero rather than counting a skip as agreement.

## What a verdict here does and does not mean

`PASS` on `revocation/applied-after` means: the receipt is intact, signed by the
expected key, and the receiver’s own signed record says it applied the withdrawal
after the instant it answered for. It does not mean the withdrawal was
legitimate, that the authority told the truth, or that the action described
happened.

`INCONCLUSIVE` on `revocation/no-record` is the interesting row. The same receipt
and the same authority state that pass with a record cannot be decided without
one, and the verifier says so instead of guessing. A receiver that treats that
`INCONCLUSIVE` as a `PASS` has made a policy decision the verifier did not make.
