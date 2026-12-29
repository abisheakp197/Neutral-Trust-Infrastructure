# Architecture — the authority model

How an NTI report is put together, which input answers which question, and where
the verifier's authority to say anything stops. This is the document to read
before changing a layer, adding a field to a report, or telling a receiver what a
`PASS` means.

## 1. The two questions a receipt is asked

A receipt is a signed statement by an issuer about a decision it took. Two
questions are asked of it, in this order:

1. **Integrity** — are these the bytes the issuer signed? Structure, strict JSON,
   canonicalisation, Merkle root, signature, `signing_key_id`.
2. **Authority** — does the claim stand, at the instant this receiver asked
   about? Status provenance, freshness, the revocation's effective time, the
   grant that authorised the effect, the arrival conclusion, delegation.

Everything else — anchor, clearing, trust, authorization dimensions — either
refines question 2 or belongs to a party that is not the verifier (§6).

```
 receipt bytes ──► strict parse ──► JCS ──► Merkle root ──► signature ─┐
                                                                       ├─► integrity
                                     signing_key_id vs supplied key ───┘
                                                                       │
 status response (optional, independently signed) ──┐                  ▼
 trust store (receiver's) ──────────────────────────┼─► authority layer
 authorization report (grant, delegation, instant) ─┘   (PASS/FAIL/
                                                          INCONCLUSIVE/
                                                          NOT EVALUATED/
                                                          NOT APPLICABLE)
                                                                       │
                                                                       ▼
                                             final verdict  ──► exit code
                                                                       │
                            receiver policy, trust reading, decision ──┘
```

## 2. The five layer words

| Word | Meaning | Rank when layers combine |
| :--- | :--- | :--- |
| `FAIL` | a definite contradiction was found | 3 |
| `INCONCLUSIVE` | the question was put and could not be answered | 2 |
| `NOT EVALUATED` | the question was never put, because an earlier layer refused the document | 1 (above `PASS`: an unasked question must not read as answered) |
| `NOT APPLICABLE` | the receipt asks this layer nothing at all | 0 (with `PASS`) |
| `PASS` | asked, answered, nothing found | 0 |

Combination rule: **a definite contradiction wins; an unasked question outranks a
pass.** `NOT APPLICABLE` is equal to `PASS` on purpose: nothing was skipped, so
the receipt's own answer is unchanged, but the word no longer claims an answer.

A layer may also carry a reason code — `NOT_EVALUABLE` (the evidence needed is
absent or unbound) or `STALE` (read, and does not describe the instant asked
about) — because the two repairs are different: supply evidence, or ask the
source again. An overall `INCONCLUSIVE` without a code would lose that.

Reproduction: `packages/nti-conformance/tests/test_layer_applicability.py`
(`clean → PASS PASS True True PASS`, `self-declared → INCONCLUSIVE NOT APPLICABLE
False False INCONCLUSIVE`), `packages/nti-conformance/tests/test_cli.py`.

## 3. Where the authority answer comes from

The module `nti_conformance.status_evidence` holds the vocabulary and the checks;
`nti_conformance.cli` places the findings in the report.

| Input | Effect on the authority layer | Provenance reported |
| :--- | :--- | :--- |
| receipt's own `observed_status` / `receiver_observation` | freshness, revocation effective time, arrival conclusion, grant | `issuer_account` |
| `--status-evidence` (a signed `nti.status-response/1`) | additionally compares subject, `response_digest`, source, version, and the source's own freshness | `status_source` or `unverified_status_source` |
| `--require-status-evidence` with no response | `INCONCLUSIVE` + `NOT_EVALUABLE` | `absent` |
| nothing, and the receipt has no status block | layer not asked | `null`, layer `NOT APPLICABLE` |
| an earlier integrity failure | layer never reached | `null`, layer `NOT EVALUATED` |

A supplied response that contradicts the receipt is a **failure**, not an unknown:
an answer edited after signing is not the source's statement. A response that
cannot be tied to this receipt (wrong digest, wrong subject) is a failure too when
it was correctly signed and sourced but about something else; when it cannot be
verified at all it is an unknown. The distinction is in
`interop/review-2026-12/cases.json`.

## 4. The authority layer is not the trust layer

Three separate questions, three separate inputs:

1. **Do the bytes verify?** The receipt's own key material, supplied by the
   caller: `--public-key`.
2. **Is this the party I expected?** `--signer-key-id`, pinned by the receiver.
3. **May this party speak for this actor and capability?** The receiver's
   `nti.trust.issuers/1` store, applied by the *receiver*, not by the verifier.

The verifier answers 1 and, when given the pin, 2. Question 3 is what
`nti_conformance.reliance.decide` records under `trust`, and it produces
`issuer_not_authorized_for_action` when a scope does not cover the action. Two
receivers, one evidence set, two dispositions — that is the intended behaviour, and
`tools/evaluator` reproduces it.

## 5. Authorization is a report, not a boolean

`--policy` selects the instant the authority is evaluated at
(`authority-at-signing`, `-execution`, `-acceptance`, `-instant`, with
`--evaluate-at`). The report carries one state per dimension —
`established`, `contradicted`, `not_established` — plus
`authorization_comparison` (the claimed effect against the authorized effect) and
`authorization_status`. A `contradicted` dimension outranks a `not_established`
one; `NOT EVALUATED` is used when no signature reached the dimensions at all.

That shape is deliberate: "no grant was presented" and "a grant was presented and
the effect is not in it" are different findings with different repairs, and a
receiver's policy may treat them differently.

`revocation_status` and `evaluation_time_validity` follow one more rule: a
withdrawal is the authority's claim, and ordering it against the receiver's own
decision needs the receiver's own signed `nti.revocation.application/1` record.
Without that record the dimension is `not_established`, not `contradicted`, so a
receiver is never failed on a clock it does not control. A contradiction inside
one signed document — a receipt whose own status block records a revocation at or
before its `issued_at` — still returns `contradicted` through
`authorization_decision`.

## 6. Where the verifier stops

| Statement | Who may make it |
| :--- | :--- |
| these bytes are the ones signed | verifier |
| the status source said this, at this time, about this decision | verifier, when `authority_evidence: status_source` |
| the issuer said the source said this | verifier, when `authority_evidence: issuer_account` |
| the action happened in the physical world | nobody in this system; a receipt records a claim about an action |
| this party is trustworthy | the receiver |
| this action is permitted under a contract or a regulation | counsel, not code |
| the decision is current | the receiver, by following `supersedes` links |

A valid signature proves the bytes; it proves nothing about whether the signed
statement is true. Every claim in a report is a claim about a document, a key and
a clock.

## 7. Module map

| Module | Responsibility |
| :--- | :--- |
| `nti_conformance.cli` | argument parsing, receipt dispatch by profile, layer combination, report and exit code |
| `nti_conformance.canonical`, `...merkle*` | strict JSON, JCS, Merkle prefixes and root recipes |
| `nti_conformance.status_evidence` | `nti.status-response/1` checks, provenance vocabulary |
| `nti_conformance.authorization`, `authorization_v7` | grant, delegation, dimension states |
| `nti_conformance.authority_publication`, `authority_state_lookup` | append-only authority state |
| `nti_conformance.anchor` | accepted logs, anchor state, `--mode high-assurance` |
| `nti_conformance.reliance` | receiver policy, decision record, bounded hold, attestation |
| `nti_domain.verify` | three-domain layer over `nti_conformance`, with the same vocabulary |
| `nti-verify-ts/src/verify.ts` | second implementation of the evidence verdicts |

Anything that changes a layer word, a provenance value or a combination rule
touches `cli.py`, `verify.ts`, `nti_domain/verify.py`, the published matrices and
their manifests. The checklist is in `docs/invariants.md`.
