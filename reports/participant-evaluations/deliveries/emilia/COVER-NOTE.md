# Draft note to Iman — not sent

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-25. Nothing has been posted,
sent or agreed. No adoption or endorsement is claimed.*

Hi Iman,

Thanks for joining the first round. The receiving-side sample is ready, and the same order is run
twice with only the company's rule changed.

The signed bundle and both policy files are in this package. Case A evaluates authority at signing
and returns PASS/0. Case B evaluates authority at acceptance and returns FAIL/1. The bytes are
identical in both runs; `RUN.md` step 4 hashes the bundle before and after to show the signature is
not being regenerated.

The short answer to your question: the supplier cannot tell, from the signed bytes alone, which
company rule applies. The evaluation instant is a receiver-side policy choice. The package therefore
reports the rule, the instant, and the verdict together, and a rule that needs authority at
acceptance is answered against the withdrawal time.

There is also Case C: acceptance rule, but the withdrawal's effective time is missing. It returns
INCONCLUSIVE/2. That is the "can't tell" case. A timestamp by itself proves when something was
signed; it does not prove which rule the company intended, and it does not supply the withdrawal
time. We do not turn absent evidence into either a pass or a denial.

Thank you for running `6ef2155` and for checking the 14 hashes before and after. That run is yours,
not something we observed, and it applies to the fixture bytes at `6ef2155`; this revision rebuilds
the control bundles with `received_at`, so the current 35-entry manifest has different hashes. Your
follow-up is now a separate control, D1/D2/D3. The signing receipt and withdrawal record stay fixed; the
supplier's own signed acceptance record changes from 10:00 to 10:30. D1 returns PASS/0, D2 FAIL/1,
and D3 INCONCLUSIVE/2 when the withdrawal time is absent. The acceptance record is verified as a
supplier-signed statement about this order; that proves the key holder recorded the time, not that
delivery happened or that the clock is right.

The D2 record now also carries `received_at: 10:10` and `accepted_at: 10:30`. The order was received
before the 10:15 withdrawal and accepted after it, which is the queue case you described. The policy
uses `accepted_at`; `received_at` is recorded and checked for ordering, but it is not substituted
for the acceptance time. The new control is labelled as a new NTI test, separate from the Case
A/B/C results in the existing Case A/B/C package.

What the receiver brings: the gate's key, the company authorizer's key, one policy file, and an
out-of-band decision that those keys belong to those organisations. `RECEIVING-GUIDE.md` lists the
four inputs and what each missing one does.

This is a synthetic receiving exercise, not an evaluation of EMILIA's product. If you run it and
send back what you could verify, what you had to ask the sender, and a matching EMILIA example, I
will record the comparison rather than assume it.

Best,
Abisheak
