# Limitations and non-claims

## The defect this exercise found in our verifier

Case B exposed a receipt that says `decision: Allow` while its own `observed_status` records
`revoked at 2027-02-10T10:15:00Z`, earlier than its own `issued_at` of 10:30. The verifier returned
PASS on those bytes. It now returns FAIL with:

```
decision Allow contradicts the receipt's own status: revoked at 2027-02-10T10:15:00Z, no later
than the receipt's own issued_at 2027-02-10T10:30:00Z. The gate allowed an action its own evidence
shows was no longer authorised
```

The transcript in `../../emilia/transcripts/conformance-acceptance.txt` predates that change and is
left as recorded, because rewriting a transcript to match today's output is how a demonstration
stops being evidence. Re-running it today reproduces the same FAIL, with the message above.

## What is not modelled

- **EMILIA's product.** No EMILIA software was used. The order, the parties and the keys are
  synthetic and labelled so.
- **The employee's identity.** The order names an actor; nothing binds that actor to a real person
  or to a key. `/7` has `signer_identity` for the *gate*, not for the employee.
- **A second receiver.** The exercise keeps one receiver applying two rules. Two receivers applying
  two rules is the same arithmetic and would be a better demonstration.
- **Timing skew.** All instants are exact strings. No clock, no tolerance window, no
  `not_before`/`not_after` handling beyond string comparison of UTC timestamps.
- **California-style retention or audit requirements.** Out of scope; this is an evidence exercise.

## Non-claims

- No claim that EMILIA adopted, endorsed or evaluated anything.
- No claim that the 10:00/10:15/10:30 result generalises to any other rule shape. It generalises to
  "the answer depends on the instant you choose", which is the transferable part.
- `PASS` in Case A is not a statement that the purchase was a good idea, or that the supplier should
  ship. It is a statement about authority at one instant on these bytes.
