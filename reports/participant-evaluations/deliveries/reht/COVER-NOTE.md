# Draft note to Njal — not sent

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-25. Nothing has been posted,
sent or agreed. No adoption or endorsement is claimed.*

Njal,

Thanks for the pass. I am taking your 79/79 and 42/42 as REHT's results, not as ours; the package
records its own 11-case matrix and its own test count separately.

You are right on the two qualifications, and I want to separate them from the question of whether
the underlying behaviour is adequate.

**1. The comparison is opt-in.** `--expected-payload-hash` is not mandatory. Without it, the same
receipt still returns `PASS`/0. That is the behaviour in `EXPECTED_RESULTS.md` §1, row 2. The fix
for a deployment is to supply the authoriser-bound digest; the package shows the same receipt
returning `FAIL`/1 when it is supplied (row 3), with both digests named.

**2. The output now records that the comparison did not happen — in text and JSON on the current
tree.** Your observation matches `562bbe99`. The current implementation commit is `14fd657`; the bare PASS prints:

```
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  authorized execution: not_established
    not_established expected_effect_match: the receipt carries no authority object, so nothing
    authoriser-bound names the effect that was approved
  NOT-AN-AUTHORIZATION-CLAIM: the verdict above answers whether these bytes are intact and
  attributable. It does not answer whether the effect was authorised; the dimensions listed are
  what stands between this receipt and that claim.
```

and with `--require-authorized-execution` the verdict becomes `INCONCLUSIVE`/2, not PASS. The JSON
surface now carries `authorization_status: not_established`, `authorization_comparison: skipped`, and
the basis string; the exact current-tree `--json` run is in
`transcripts/c2-json.txt`. That is a change from the build you measured and answers the JSON gap you
identified. It does not make the top-line `PASS` disappear, so a reader or tool that keeps only the
first line can still overread it. I am not claiming that reader problem is solved.

**3. On your position.** I agree with the principle: a PASS that claims *authorised execution* must
not be issued without a reference, and a PASS issued without the comparison should say so. In the
current tree the first part is handled by not emitting an authorised-execution claim at all when the
reference is absent — `authorized execution` is `not_established`, and the nonclaim line is printed.
The second part is now present in the text. What we have not done is change the top-line verdict to
INCONCLUSIVE by default; that would make byte verification depend on a deployment input and break
callers that only want integrity. If you think that trade-off is wrong, the exact surface to argue
against is `EXPECTED_RESULTS.md` §2, not a hidden implementation detail.

**4. The 0.5.1 wheel.** Confirmed. The flag exists on source main and is absent from the published
0.5.1 wheel; the wheel refuses five matrix rows with exit 64. `FIXTURES.md` and
`REPRODUCTION.md` record 6 agree / 5 disagree and name the cause. A published artefact cannot be
rewritten, so the fix is a new release. Until then, pin the source commit, not 0.5.1.

**5. Duplicate redemption.** I have not re-tested the v3 duplicate-redemption case in this package.
Your result on it stands as yours; the package's matrix is the eleven cases in `EXPECTED_RESULTS.md`
§1. I would rather say that than borrow your result.

The effect-digest question is answered separately in `EFFECT-DIGEST.md`: the published observer
values are file-byte digests, while the six-vector value is a canonical-effect digest. These are
two different preimage rules — not merely a naming difference for one arithmetic. The observer
preimages include `receiver_id` and `note` as well as the effect; the six-vector preimage is the
canonical effect object. Both recompute, but only under the rule beside each value. In particular,
the value called "authorizer-bound" in the observer run is a hash of the baseline file, not a
canonical digest of the authorised effect.

The `2026-12-15` label you flagged in the current-tree result and response is a transcription
error. The recorded evidence places the run on 2026-12-24: `results-a5513c1.json` was committed in
`28041ba` at 2026-12-24T15:10:47Z, and `EXPECTED_RESULTS.md` records the same date. The label in
`results-a5513c1.json` is corrected; the history is not rewritten.

Commands and hashes are in `RUN.md` and `FIXTURES.md`. If any of the above does not reproduce on
`562bbe99` or on the current tree, send the command and the output; that is more useful than
agreeing in prose.

Abisheak
