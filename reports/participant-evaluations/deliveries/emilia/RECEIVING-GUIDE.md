# Receiving-side guide

Short by design. Four inputs, one decision, and one habit.

## 1. What the receiver must bring

| # | Input | Where it comes from | If you skip it |
| :--- | :--- | :--- | :--- |
| 1 | Gate's public key | `bundles/keys/gate.pub` | nothing verifies |
| 2 | Company authorizer's public key | `bundles/keys/company.pub` | the authority and withdrawal statements verify against nothing |
| 3 | The company's rule | one of `policy/*.json` | there is no default; `evaluate.py` refuses |
| 4 | Whether those keys belong to those organisations | **out of band** | a PASS says "signed by this key", not "signed by EMILIA" |

Item 4 is the one organisations skip and then regret. Nothing in a receipt binds a key to a name.
The binding is a key manifest (`nti.key-manifest/1`) in the WIMSE profiles, and a receiver decision
in the base schema.

## 2. The evaluation instant

A rule that says "authority is required" is incomplete. It has to say *at which instant*:

| Rule field | Meaning | Case |
| :--- | :--- | :--- |
| `evaluate_authority_at: gates.signing.issued_at` | was authority live when the order was signed? | A → PASS |
| `evaluate_authority_at: gates.acceptance.issued_at` | was authority live when the order arrived? | B → FAIL |
| `evaluate_authority_at: supplier.acceptance.accepted_at` | what time did the supplier record acceptance? | D1/D2 → PASS/FAIL |

The instant is chosen by the receiver, not by the producer, and it is not in the signed bytes — which
is why the same evidence gives two answers. That is not ambiguity in the evidence; it is two
different questions asked of the same evidence, and both answers are correct.

For the acceptance-instant control, the instant is not taken from `receipt-signing.json`. It comes
from a separate `nti.emilia.supplier-acceptance/1` record selected with `--acceptance`. The record is
signed by `bundles-control/keys/supplier.pub`, names the order id and digest, and carries both
`received_at` and `accepted_at`. `evaluate.py` verifies that signature, the order binding, and that
`received_at <= accepted_at` before using the acceptance time. If the record is absent, unsigned,
names a different order, or records acceptance before receipt, the answer is `INCONCLUSIVE`, not a
guess from the signing timestamp.

The D2 record is the queue case: `received_at: 10:10`, `accepted_at: 10:30`, withdrawal at 10:15.
The receiver can see that the order arrived before the withdrawal and was accepted after it. The
policy deliberately uses the supplier-recorded acceptance time, not the arrival time; a company that
wants to evaluate authority at arrival must say so in its own rule and supply evidence for that
instant.

## 3. When the authority evidence is missing

| What is missing | Verdict | What to do |
| :--- | :--- | :--- |
| The withdrawal's effective time | `INCONCLUSIVE` | ask the company for the effective time, or apply a rule that does not need it |
| The authority statement entirely | `INCONCLUSIVE` | ask for the grant |
| The authority signature | `FAIL` | the grant is not attributable; do not accept |
| The order's coverage by the grant | `FAIL` (the `authorised_effect` layer) | the grant does not cover this effect |
| The supplier acceptance record | `INCONCLUSIVE` | ask the supplier for the signed acceptance record |
| The supplier acceptance signature or order binding | `INCONCLUSIVE` | the record is not attributable to this order; do not substitute the signing time |

The distinction between the first two rows and the last two is the whole point: **missing evidence
is not false evidence**. Reporting absence as failure is an accusation; reporting absence as success
is a lie.

## 4. The habit

Record which rule you applied, and at which instant, next to the verdict. A verdict without the rule
is not reproducible, and two receivers applying honest rules will disagree about the same bytes —
which is correct behaviour, and indistinguishable from a bug if nobody wrote the rule down.
