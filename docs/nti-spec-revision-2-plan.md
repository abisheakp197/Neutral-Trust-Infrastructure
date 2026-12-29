# NTI specification, revision 2 — status, corrections and open questions

Status: proposal, written from the implementation in this repository at the time
of the independent baseline evaluation. It is not a ratified revision. Nothing
here changes a published revision-1 vector, a Merkle recipe, a signature
algorithm or an authorization semantic. Where a sentence says "the
implementation now does X", there is a test named beside it; where it says
"proposed", nothing has been shipped.

Audience: the specification maintainers, a second implementer, and any receiver
that has to decide what an NTI report licenses it to do.

---

## 1. What revision 1 is

| Thing | Revision 1 position |
| :--- | :--- |
| Receipt schemas | `nti.receipt.pq/3`, `/4`, `/5`, `/6`, `/7` plus `nti.receipt.ed25519/1` |
| WIMSE projections | `nti.wimse.interop/1` (four Merkle slots), `/2` (five slots: adds `signing_key_id`, requires status provenance), `/3` (six slots: adds `anchor`, always present, value may be `null`) |
| Report vocabulary | overall verdict three-valued: `PASS`, `FAIL`, `INCONCLUSIVE`, exit 0/1/2 |
| Layer states | `PASS`, `FAIL`, `INCONCLUSIVE`, `NOT EVALUATED`, and — since the correction in §3 — `NOT APPLICABLE` |
| Reason codes | `NOT_EVALUABLE` (the evidence needed is absent or unbound), `STALE` (read, and does not describe the instant asked about) |
| Exit codes | 0 verified, 1 rejected, 2 undecidable, 64 usage, 65 malformed input |

Revision 1 is frozen as an artifact set: the published receipts, roots and
vectors keep their recipe. A revision-2 receipt is a different recipe, and a
verifier must refuse to check one under the other's rules — the implementation
dispatches on the `profile` discriminator and treats a mismatch as out of scope
(`packages/nti-conformance/tests/test_profile_dispatch.py`).

Vocabulary note: the verdict is three-valued, the *layer* is five-valued. A
consumer that switches on `final_verdict` needs no change for anything in this
document. A consumer that logs one word per layer does.

## 2. The authority evidence model

The authority layer answers one question: *does the claim stand at the instant
the receiver asked about?* It is fed by four different kinds of evidence, and
they are not interchangeable:

| Provenance (`authority_evidence`) | What produced it | What it licenses |
| :--- | :--- | :--- |
| `status_source` | a supplied `nti.status-response/1` that verified under a key the receiver pinned and bound to this receipt (subject, `response_digest`, source, version) | "the status source said this about this decision at this time" |
| `issuer_account` | the receipt's own `observed_status` / `receiver_observation` block, committed by the Merkle root | "the issuer said the source said this; the fields cannot have been edited after signing" |
| `unverified_status_source` | a response was supplied and could not be verified or bound | nothing on its own; the layer carries the finding |
| `absent` | a response was required (`--require-status-evidence`) and none arrived | nothing; the layer is `INCONCLUSIVE` with `NOT_EVALUABLE` |
| `null` | the layer was not applicable, or was never reached | nothing; there was no answer to source |

The verdict says whether the answer held. The provenance says who gave it. A
`PASS` over `issuer_account` is a real result: the issuer's account is
root-bound, so it is consistent and unedited. It is not the status source's own
word, and a receiver that needs the source's word has to say so.

Reproduction: `packages/nti-conformance/tests/test_receiver_governance.py`
(`test_a_clean_receipt_reports_the_issuers_own_account`,
`test_a_verified_status_response_reports_the_source`,
`test_a_tampered_status_response_is_not_reported_as_the_source`,
`test_a_required_but_absent_response_reports_absent`,
`test_a_stale_status_answer_keeps_its_provenance_and_its_reason`).

### Who decides that `issuer_account` is enough

Not the verifier. Two receivers over identical bytes can and should differ:

* a receiver that treats the issuer as a party it already contracts with may
  accept `issuer_account` for the authority question;
* a receiver that needs a witness independent of the issuer sets
  `status_evidence: {"require_source_signature": true}` in its
  `nti.receiver.policy/1`, and an `ACCEPT_EVIDENCE_ONLY` over `issuer_account`
  becomes a bounded `HOLD` with `reliance.reason:
  "status_source_signature_required"`. A `FAIL` is still refused.

That is a receiver-side policy, not a verdict change: the evidence answer is
copied into the decision record unchanged
(`packages/nti-conformance/tests/test_receiver_governance.py`,
`test_a_receiver_that_requires_the_source_signature_holds_the_issuers_account`).

## 3. Findings from the independent baseline evaluation

The findings below were reported against a pinned baseline commit, with a self
contained runner and the expected matrix attached. They are recorded here with
their current state so a later reader can see what was accepted, what was
answered, and what is still design.

### Finding A — update semantics and status evidence provenance

**Reported.** The evaluation asked what revision 2 does about status evidence
provenance: whether verification of the status source's own signature stays a
receiver opt-in, or becomes the default. It noted that an authority `PASS` can
rest on status provenance written by the receipt issuer, and that this should be
observable to a receiver.

**Answer.** Opt-in stays the default for revision 2, and the distinction is now
in the report instead of only in a note.

Reasons, in order of weight:

1. **A default-on change breaks published outcomes.** Every base receipt that
   carries a root-bound status block and no separately signed response currently
   reaches `PASS`. Making the source signature mandatory would move those to
   `INCONCLUSIVE` (`NOT_EVALUABLE`) without any of their bytes changing. That is
   a revision-2 behaviour change for every producer that has no status
   infrastructure, and it would invalidate the expected matrices of the review
   and sealed-evidence vectors we publish.
2. **The requirement is receiver-specific.** "I need a witness independent of the
   party under examination" is a property of a receiver's reliance policy, not of
   the evidence format. Two receivers over the same bytes differ legitimately.
3. **A silent default hides the choice in the wrong place.** The failure the
   evaluation identifies — a reader taking `PASS` to mean "the source answered" —
   is a *reporting* failure, and it is fixed by naming the provenance. It is not
   fixed by forcing one policy on every receiver.

Consequences, stated plainly:

* `--require-status-evidence` remains the sender-agnostic way to demand the
  source's signature; with it, absence is `INCONCLUSIVE` + `NOT_EVALUABLE`.
* `status_evidence.require_source_signature` is the receiver-policy way to demand
  it at the decision layer, and it is enforced there even if the verifier was
  invoked without the flag.
* The note printed beside a `PASS` over `issuer_account` still says what the
  answer rests on, and now the JSON carries `authority_evidence` so a consumer
  does not have to parse prose.

**Still open for the maintainers.** If revision 2 defines a "high-assurance"
receipt profile in which the source signature is mandatory *by profile*, that is
a new profile with its own dispatch, not a change to the base rules. Nothing in
this repository claims that profile exists.

### Finding B — an unevaluated authority layer could read `PASS`

**Reported.** A receipt with `authority_applicable: false` and
`authority_evaluated: false` reported `authority_verdict: PASS` while the overall
verdict was `INCONCLUSIVE`. The evaluation observed that this contradicts the
rule that an unevaluated layer must not report `PASS`.

**Accepted and corrected.** The layer now has a fifth word, `NOT APPLICABLE`:

| Situation | `authority_applicable` | `authority_evaluated` | Layer reads |
| :--- | :--- | :--- | :--- |
| the receipt poses no status question at all | `false` | `false` | `NOT APPLICABLE` |
| an earlier layer refused the document | `true` | `false` | `NOT EVALUATED` |
| asked and unanswerable | `true` | `true` | `INCONCLUSIVE` |
| asked, answered, nothing found | `true` | `true` | `PASS` |
| a definite contradiction | any | any | `FAIL` |

`NOT APPLICABLE` ranks with `PASS` when layers combine, so no overall verdict and
no exit code changes. `NOT EVALUATED` still ranks above `PASS` and below
`INCONCLUSIVE`.

The one published report that changes is the sealed vector `self-declared-pass`
(`interop/uibc-eight/`), whose expected matrix, parity snapshot and manifest are
updated together. Both implementations carry the same five words and the same
ranking (`packages/nti-conformance/tests/test_layer_applicability.py`,
`packages/nti-verify-ts/src/verify.ts`).

### Finding C — evidence replacement after signing

**Reported.** Whether a receipt can be re-evaluated after its status evidence is
replaced or refreshed, what that means for parity with what was signed, and what
role maintenance is required.

**State: design only, no implementation claim.** The current model is
append-and-supersede, not refresh:

* a decision record is never edited; a later record names the `record_digest` of
  the one it replaces (`supersedes`), so "which decision is current" is a link a
  reader can follow rather than a mutable flag;
* a receipt's signed content does not change; new evidence is new evidence, and
  re-evaluation produces a *new* record over current evidence and current policy;
* therefore "parity with what was signed" is preserved by construction for the
  signed part, and only the decision layer moves.

What is **not** provided, and must not be claimed: refreshing a status response
inside an already-signed receipt, re-signing a receipt with new evidence, or
re-deriving a verdict from evidence that arrived after signing. A receiver that
needs a fresh answer takes a new decision (`reliance.decide`) and either
supersedes or holds. The `nti.receiver.decision/1` record shape is documented in
the module that writes it
(`packages/nti-conformance/src/nti_conformance/reliance.py`), applied in the
reference gate (`interop/uibc-eight/receiver.py`), and reproduced by
`tools/evaluator` (supersede-without-editing, reproduce-from-recorded-instant).

Role maintenance is a receiving-organisation question: who may sign a decision,
whose key is pinned, and what the bounded `HOLD` names (owner, condition,
deadline). The implementation can express all three; it cannot supply the people.

### Coverage the evaluation asked for, and where it lives

The evaluation listed behaviours it expected to be covered by tests: applied
authorization order, four variant families, revocation before and after
execution, selective disclosure, and stale status. The mapping below is the
authority; each row names the directory and command that reproduces it. If the
evaluation's own V1–V4 numbering names different families, these rows still say
what is covered.

| Behaviour | Where | Reproduce |
| :--- | :--- | :--- |
| applied authorization order (`authority-at-signing`, `-execution`, `-acceptance`, `-instant`) | `interop/authorization-vectors/` (15 families), `--policy`, `--evaluate-at` | `python -m pytest packages/nti-conformance/tests/test_authorization_vectors.py -q` |
| authority established, revoked, contradictory, missing reference, effect mismatch, expired, revocation before/after instant, revocation time unknown, acceptance instant missing, unverified authority state, v6 unauthorized, classical signature under a PQ schema | `interop/authorization-vectors/01..13-classical-signature-under-pq-schema` | same suite |
| delegation and chain depth (`/7`) | `interop/authorization-v7-vectors/` | `python -m pytest packages/nti-conformance/tests/test_authorization_v7_vectors.py -q` |
| append-only publication of authority state | `interop/authority-publication-vectors/` | `python -m pytest packages/nti-conformance/tests/test_authority_publication.py -q` |
| revocation after issue, revocation before issue with an executed action, revocation at the issue instant, no label at all | `interop/review-2026-12/` rows `revoked-*`, `revoked-at-equals-issued` | `.venv/bin/python interop/review-2026-12/verify_cases.py` |
| stale status, stale signed response, unbound response, wrong subject, wrong source, required-but-absent | `interop/review-2026-12/` rows `allow-*` | same |
| sealed evidence matrix (identity, key pinning, tampering, self-declared verdict) | `interop/uibc-eight/` | `.venv/bin/python interop/uibc-eight/verify_cases.py` |
| selective disclosure / stripping | **not implemented**; see §5 | — |
| two independent implementations agree | `packages/nti-conformance/tests/test_authorization_parity.py`, `interop/second-implementation`, `interop/differential-fuzz` | `python -m pytest packages/nti-conformance/tests/test_authorization_parity.py -q` |

Selective disclosure is the one item on that list with no implementation and no
test. The repository should not be read as covering it.

## 4. The six status information states

A receipt can stand in six distinguishable relations to status information. The
verifier's answer must follow from which one holds, and a receiver must not have
to guess:

| State | What the receipt carries | Verifier answer |
| :--- | :--- | :--- |
| `none` | no status block, and the profile asks for none | `NOT APPLICABLE` (`authority_applicable: false`) |
| `referenced` | a name or digest of a status source, and no status content | `INCONCLUSIVE` + `NOT_EVALUABLE`: a reference is not an answer |
| `present-present` | the block is present and every required member is present | `PASS` / `FAIL` / `INCONCLUSIVE` over `issuer_account`, plus the freshness check |
| `present-absent` | the block is present and a required member is missing or empty | `INCONCLUSIVE` + `NOT_EVALUABLE`; the absence is named |
| `stripped-recoverable` | content removed, a digest of the removed content retained | verifiable against the supplied content: `status_source` if the recovered content verifies, otherwise `absent` |
| `stripped-unsupported` | content removed, nothing retained that binds it | `INCONCLUSIVE` + `NOT_EVALUABLE`; never `PASS` |

Only `present-present`, `stripped-recoverable` and `none` can end in a
non-`INCONCLUSIVE` verdict, and `none` ends in `NOT APPLICABLE`. The rule behind
the table is one sentence: **an answer is reported only for the state the receipt
is actually in.**

Reproduction: the `present-*` states are in `packages/nti-conformance/tests/fixtures/v2`
(`receipt-v2-no-source-version`, `receipt-v2-no-response-digest`); the `none`
state is the `self-declared-pass` and `/3` cases; the two stripped states are
described here and not implemented.

## 5. Stripping and re-evaluation

Selective disclosure is not implemented. The design constraint that decides its
shape is stated now so it is not decided later by accident:

* **Stripping may remove content, never a binding.** Removing a status block is
  allowed only if what remains still binds what was removed (a digest committed
  by the root, or a signed response supplied out of band). Otherwise the receiver
  ends in `stripped-unsupported` and `NOT_EVALUABLE`.
* **A stripped receipt is never re-evaluated as if it were whole.** The verifier
  reports over what it was given; it does not synthesise the removed part.
* **Parity with what was signed is preserved by refusing to guess.** A receiver
  that needs the removed content supplies it and gets `stripped-recoverable`; a
  receiver that does not has a weaker answer and the report says which.

Two consequences worth writing down before anyone implements it:

1. A digest-only stub is a *pointer*, and a pointer can be replayed with content
   from another decision unless the digest is bound by the root. The binding rule
   above is what makes `stripped-recoverable` different from `referenced`.
2. Any stripping format that lets a producer choose what to remove changes what a
   receiver can conclude, so the format needs a rule for what a stripped receipt
   *claims* — this is a specification decision, not an implementation detail.

## 6. What the verifier may state, and what only a receiver may decide

| Question | Answered by | Never answered by the verifier |
| :--- | :--- | :--- |
| are these bytes the ones that were signed? | verifier | — |
| does the claim stand at instant T? | verifier, with the provenance named | — |
| is this the party I expected? | verifier, if a key id was pinned | "this party is trustworthy" |
| may this party speak for this actor and capability? | receiver trust store | — |
| is the action permitted, in this jurisdiction, under this contract? | receiver policy and counsel | — |
| should I act? | receiver | — |

The implementation keeps these apart on purpose: `--signer-key-id` pins an
identity, `nti.trust.issuers/1` scopes authority, and the decision record copies
the evidence answer instead of re-deriving it. A report is evidence; a decision
is the receiver's.

## 7. Fail-closed assumptions

Every one of these is an assumption a deployment has to keep true. None is
enforced by cryptography:

1. Public keys arrive out of band, and the receiver's copy is the one it meant to
   pin. A pinned key is an identity claim by the receiver, not by the producer.
2. Clocks are roughly right. A wrong clock produces `INCONCLUSIVE` (freshness is
   compared, not trusted), never a silent pass.
3. A `HOLD` is real only if the owner it names exists and the condition it names
   can be checked; an unbounded or unowned hold is refused, not parked.
4. A decision record is complete only when the instant its policy selected is
   recorded; without it the record is `NOT_EVALUABLE` and never an acceptance.
5. Private keys live somewhere the receiver can defend. The demonstrations use
   `0600` files; that is a seam for an HSM or KMS, not an HSM.
6. The status source is a party the receiver chose. A correctly signed response
   from a source the receiver does not accept is still the wrong witness, and is
   a `FAIL`, not a pass with a complaint.

## 8. Implementation checklist for revision 2

Implemented and tested:

- [x] five layer words, with an unasked layer never reporting `PASS`
- [x] `authority_evidence` provenance in the report, both implementations
- [x] receiver policy `status_evidence.require_source_signature`
- [x] reason codes `NOT_EVALUABLE` and `STALE`, distinguishable in a report
- [x] supersede-without-editing records and a reproducible evaluation instant
- [x] published expected matrices for the sealed and review vectors, with manifests

Proposed, not implemented:

- [ ] a receipt profile in which the status source signature is mandatory
- [ ] selective disclosure / stripping, with the binding rule in §5
- [ ] a status-information state field in the report (the six states of §4 are
      currently inferable from the flags and the findings, not named)
- [ ] a machine-readable `status_evidence` requirement echoed in the decision
      record's policy digest (it is covered by `policy_digest` today, but not
      readable as a field)

## 9. Questions for the specification maintainers

1. Does revision 2 keep status-source verification receiver-opt-in (as the
   implementation does), or define a profile where it is mandatory? If the
   latter, what is the profile name and what does a base receipt do under it?
2. Is `NOT APPLICABLE` accepted as the layer word for "this receipt asks nothing
   here", alongside `NOT EVALUATED`? Both are layer state only; the overall
   verdict stays three-valued.
3. Should the six status states of §4 become a report field, or stay inferable
   from `authority_applicable`, `authority_evaluated`, `authority_evidence` and
   the findings list?
4. What does a stripped receipt claim? Until that is answered, selective
   disclosure should stay unimplemented rather than guessed at.
5. Is `authority_evidence` the right name and granularity for provenance, or
   should the specification name the four values itself?
