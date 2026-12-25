# Response to REHT on #161 — draft, not sent

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-24. Not posted anywhere
yet. Nothing below claims an agreement, an endorsement, or a remediation that has not
happened.*

Njål,

Thank you for the document and for the artefacts. I reproduced the finding against your bytes
and against two verifier builds. The results, including the parts that are inconvenient on this
side, are in `reports/participant-evaluations/reht/` in the NTI repository, with the receipts
vendored byte for byte at your commit `2b8df37`.

**Your finding reproduces.** `njal-c2-signed-over-mutation.json` returns PASS on the released
verifier and on `main`, because the verifier holds no authoriser-bound reference and nothing in
its input can object to the mutated effect. Reproduced here rather than accepted in principle:

```
PASS: nti.wimse.interop/2 decision=Allow
```

and with the reference supplied, the same bytes return:

```
FAIL action.payload_hash is 74e3709a…, but the authorised effect is 595fed11…: the receipt commits to an effect nobody approved
```

**One correction to the document's status section, in my favour, and it is recent.** The flag
does now exist on `main`: `--expected-payload-hash`, added in commit `4d0fdcc` at
2026-12-23T14:35:49Z. Your check of `main` preceded that commit, so your statement was accurate
when written and is now stale for `main` only. It remains accurate for the released package: the
`0.5.1` wheel has no such input and refuses the flag with exit 64, which I have recorded as a
row in the comparison table rather than as a footnote.

**Your Invariant 2 still stands, and I am not claiming otherwise.** The reference is opt-in. A
caller who omits it gets PASS on a gate-signed effect, which means a PASS issued without the
reference is indistinguishable from a PASS issued with it. That is the defect, and adding an
optional input did not remove it.

**A release-provenance defect you could not see from outside.** `pip install nti-conformance==0.5.1`
does not install the code under tag `v0.5.1`. The tag is `7acf7d0` (2026-12-13); the wheel,
uploaded 2026-12-23T04:26Z, contains `cli.py` from `7ae91d8` (2026-12-23T04:25Z), the whole
layered-verdict rewrite. So "0.5.1" names two different programs, and your `main`-versus-release
comparison was, unknowingly, a comparison against a build ten days ahead of its own tag. Hashes
and dates are in the reproduction document. This will be fixed by giving the release its own
tag or its own version, not by editing history.

**What I think PASS should say, and where I think the fix belongs.** Three separable parts:

1. *Documentation, now, no compatibility cost.* A bare PASS establishes representational
   integrity and attribution, and does not establish that the effect was authorised. Saying so in
   the README, in `--help`, and in the JSON report (an `authorisation: ESTABLISHED |
   NOT ESTABLISHED` label) closes the misreading without moving any verdict.
2. *`/5` comparison, worth arguing about.* The `nti.receipt.pq/5` schema already carries a
   document signed by the *authoriser*, `authority.approved_effect_digest`, bound into the
   Merkle root as the fifth leaf. Comparing it with `action.payload_hash` needs no caller input
   at all. Doing that automatically would make your c2 case FAIL under `/5` with no flag — and
   it moves released verdicts from PASS to FAIL, so it needs a profile revision and your
   agreement, not a quiet default change.
3. *A new profile where the reference is required.* Invariant 2 as a normative rule belongs in
   a `/6`-style revision, where the absence of the reference is INCONCLUSIVE by construction. I
   would rather add that once than patch `/4` in place.

**What I do not think belongs in the verifier.** Invariant 3, the check before the consequence.
A receipt exists after the effect; a verifier handed a receipt cannot prevent anything. That is
the gate's obligation, your chain demonstrates it correctly, and I agree with it as a statement
about deployments rather than about receipt verification.

**One thing I could not reproduce, and would like your help with.** The two effect digests in
`2026-12-22-observer-cases/` do not follow the rule stated in your fixture. Applying "keys
sorted, separators `(',',':')`, UTF-8, `ensure_ascii=false`" to
`{"action":"credit","amount":1000,"unit":"TEST-ONLY"}` gives
`c517dc8bb5c95b4e5865c1e2b5da238b1091b0c7415c9051a5764f7f25542a26`, not the published
`47264b3c…`; the same for the 100 case. No wrapper I tried reproduces them. This does not affect
the substance, which I reproduced on your signed receipts — but a conformance artefact should
let a stranger recompute its digests, so could you publish the preimage with the case files?

Finally, your scope statement is noted and matched on this side: the finding is established for
the surface you tested, the observer run stands as archived rather than accepted, and nothing in
this reply should be read as a claim about NTI beyond it.

Abisheak P

## Re-run against 0.6.0 (2026-12-24)

`run_matrix.py` was run again on the source at 0.6.0: **11 agree, 0 disagree**, the same verdicts
and exit codes as the published run. Four of the changes in this revision touch questions this
matrix asks, and none moved a row:

- the `observed_execution_effect` / `expected_effect_match` dimensions are now printed, so the
  `c2 gate signed the mutated effect` row carries a claim label rather than a bare PASS;
- a classical signature under a `.pq` schema is FAIL rather than INCONCLUSIVE. None of these
  fixtures is classical, so no row changes;
- a receipt whose schema predates the decision/status shape keeps the answers it has. The two
  `e no observation` fixtures are `nti.receipt.pq/4`, and their `receipt_integrity` and
  `signature_validity` lines used to read `not_applicable` — "we did not look" — when the verifier
  had looked and answered INCONCLUSIVE;
- **correction to the paragraph above, found while reviewing this re-run.** Those two rows were
  the only rows I re-read, and the fix that made them print `not_established` for integrity had
  made all six *other* dimensions print `not_applicable` — the reverse mistake. The six read
  `not_applicable` because the receipt carries no `observed_status`, but `nti.receipt.pq/4` asks
  for that block: the schema asks and the receipt does not answer, which is `not_established`.
  `not_applicable` is now decided by the schema revision alone, so it appears only on revisions 2
  and 3. In these two rows all six lines changed again, from `not_applicable` to `not_established`,
  each with the field it could not find named;
- **and one line that was wrong in every row.** Nine of the eleven rows are receipts with no
  `observed_status`, and for those the verifier answered `evaluation_time_validity: established`,
  basis "no revocation is recorded in the receipt's own status field" — a claim about a field the
  receipt does not have. It now answers `not_established`, because whether the authority was live
  at the instant is not something these receipts record. This adds one line to nine rows and
  changes no verdict.

Both of the last two were found by reading the printed report rather than by a failing test, which
is why the test that compares this matrix against the verifier now also asserts that the report
still explains itself: a replayed transcript proves the words did not change, not that they were
right.

Results are in `results-source-0.6.0.json` beside the 0.5.1 run.

## Re-run against the current tree (2026-12-24)

The result file's label previously said `2026-12-15`. The available evidence in this repository
puts the run on 2026-12-24: `results-a5513c1.json` was included in commit `28041ba` at
2026-12-24T15:10:47Z, and `EXPECTED_RESULTS.md` records the same date. The old date conflicts with
both records, so it is treated as a transcription typo and corrected here and in the JSON label.
No other date is inferred.

The matrix still holds: **11 agree, 0 disagree**, `nti-conformance 0.6.0`, results in
`results-a5513c1.json`. It is beside `results-source-0.6.0.json` because
`results-source-main.json` — the file this letter referred to as the `main` run — reports
`nti_conformance_version: 0.5.1` under the label `source-main`: it was written before the 0.6.0
work and no longer describes `main`. The stale file is left in place rather than rewritten.

One thing has changed in substance, and it is your case. `nti.receipt.pq/7` adds an authority
question and a signed authority-state input, and `--require-authorized-execution` makes the
verifier answer it. Measured on `inputs/njal-c2-signed-over-mutation.json`, the gate-signed mutated
effect:

| Invocation | Verdict | Exit |
| :--- | :--- | :--- |
| default (the `/5` claim) | `PASS` | 0 |
| `--require-authorized-execution` | `INCONCLUSIVE` | 2 |

with the first line of the reason being

```
not_established authority_validity: the receipt carries no authority object: nothing states who authorised the effect
```

So your sentence — a gate can sign a receipt over a manipulated effect and the verifier returns
PASS — is now true only of the invocation that does not ask the question. When it is asked, the
verifier will not say PASS about a receipt that never names an authoriser. That is your Invariant 2
conceded in the only way a verifier can concede it: the reference is still opt-in, but the opt-in
now exists, is one flag, and prints the dimensions standing between the receipt and the claim.

## Postscript 2026-12-25 — the JSON surface

Your 2026-12-25 letter is right that the earlier package demonstrated the skipped comparison
only in the text output. The current source now records it in JSON as well. The exact current-tree
run is `deliveries/reht/transcripts/c2-json.txt`; its top-level fields are:

```
final_verdict: PASS
exit_code: 0
authorization_status: not_established
authorization_comparison: skipped
authorization_comparison_basis: no authoriser-bound effect digest was supplied and the receipt
  carries no authority object
requires_authorized_execution: false
```

That answers the specific surface you identified without changing the top-line verdict: the default
invocation remains PASS/0, the comparison remains opt-in, and issue #161 remains open. The
`--require-authorized-execution` invocation is still INCONCLUSIVE/2. The released `0.5.1` wheel does
not have these fields or the flag; this is current source only.

The `2026-12-15` label you flagged was a transcription error. The recorded evidence places the run
on 2026-12-24 (`results-a5513c1.json` was included in `28041ba` at 2026-12-24T15:10:47Z), and the
label is corrected in `results-a5513c1.json`. The history was not rewritten.

On the digest point, the summary is now the precise one: the two values have different preimages,
not merely different names. The observer value includes `receiver_id` and `note`; the six-vector
value is the canonical effect object. The observer's so-called authorizer-bound value is a file
hash, not a canonical digest of the authorised effect.
