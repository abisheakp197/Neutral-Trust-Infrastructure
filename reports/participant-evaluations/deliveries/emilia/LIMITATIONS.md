# Limitations and non-claims

## The defect this exercise found in our verifier

Case B exposed a receipt that says `decision: Allow` while its own `observed_status` records
`revoked at 2027-02-10T10:15:00Z`, earlier than its own `issued_at` of 10:30. The verifier returned
PASS on those bytes. It now returns FAIL with:

```
the status records the authority revoked at 2027-02-10T10:15:00Z, at or before the receipt's own
issued_at 2027-02-10T10:30:00Z (reason_code='revoked'): a decision that allowed the action cannot
rest on a live authority, whatever the label says
```

The transcript in `../../emilia/transcripts/conformance-acceptance.txt` is the current FAIL and is
replayed by `test_emilia.py`, so it cannot drift from the verifier's words. The earlier PASS output
from 0.5.1 is described here rather than kept as a transcript, because that binary is not what this
checkout runs.

## What is not modelled

- **EMILIA's product.** No EMILIA software was used. The order, the parties and the keys are
  synthetic and labelled so.
- **The employee's identity.** The order names an actor; nothing binds that actor to a real person
  or to a key. `/7` has `signer_identity` for the *gate*, not for the employee.
- **A second receiver.** The exercise keeps one receiver applying two rules. Two receivers applying
  two rules is the same arithmetic and would be a better demonstration.
- **Timing skew.** All instants are exact strings. No clock, no tolerance window, no
  `not_before`/`not_after` handling beyond string comparison of UTC timestamps.
- **Supplier acceptance as evidence.** The control's acceptance record is signed by a synthetic
  supplier key. Verification proves that the key holder signed that statement, not that the
  supplier is honest, that the order was delivered, or that the clock is right. Binding the key to
  the supplier organisation is a receiver decision outside this bundle.
- **The control is new NTI work.** D1/D2/D3 are not part of the Case A/B/C result in the
  existing package; they answer her follow-up and are labelled separately for that reason.
- **California-style retention or audit requirements.** Out of scope; this is an evidence exercise.

## Non-claims

- No claim that EMILIA adopted, endorsed or evaluated anything.
- No claim that the 10:00/10:15/10:30 result generalises to any other rule shape. It generalises to
  "the answer depends on the instant you choose", which is the transferable part.
- `PASS` in Case A is not a statement that the purchase was a good idea, or that the supplier should
  ship. It is a statement about authority at one instant on these bytes.
