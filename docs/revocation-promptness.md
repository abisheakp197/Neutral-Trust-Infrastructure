# Revocation promptness and committed order

How long did a verifier hold a revocation it had already accepted before it acted on it, and which
event did the log commit first?

Those are two questions, and this document keeps them apart. The first is a **duration**; the second
is an **order**. A position in a log answers the order and says nothing about seconds. A wall clock
answers neither unless both readings name the same clock. Neither answer is a verdict, and neither
changes the authorization answer: they are measured beside the evidence and reported as their own
dimensions.

| Question | What answers it | What it cannot answer |
| --- | --- | --- |
| Was the withdrawal applied before the decision? | two committed positions in one verifier log | how many seconds lay between them |
| How long did the verifier hold it? | two signed readings from one named clock domain | which event came first |
| Was the withdrawal true? | nothing here | a signature proves who said it, not that it is so |

## The three records

Three signed documents, each written by the party that knows the fact it carries. None of them
substitutes for another.

**The receipt** (`nti.revocation.receipt/1`) is the verifier's record that it accepted a withdrawal
for processing. It is signed with the verifier's key and names the clock domain it was read on.

```json
{
  "schema": "nti.revocation.receipt/1",
  "verifier": {"id": "org:example:receiver", "logical_id": "verifier:example:authz", "replica": "replica-1"},
  "received_at": "2027-05-01T09:30:00.000Z",
  "revocation": {
    "status_source": "registry:example:authority",
    "status_record_digest": "sha256:…",
    "authorization_id": "authz-1"
  },
  "event": {"id": "urn:nti:event:received-…", "logical_id": "verifier:example:authz", "epoch": 1, "sequence": 1},
  "clock": {"domain_id": "replica-1/boot-7f3a", "source": "monotonic", "resolution_ms": 1, "uncertainty_ms": 0},
  "provenance": {"clock_source": "verifier-clock"},
  "signature": {"alg": "ML-DSA-87", "key_id": "sha256:…", "value": "…"}
}
```

**The application** (`nti.revocation.application/3`) is the verifier's record that it applied the
withdrawal to its own state. `/3` is `/2` plus the two facts a duration needs:

```json
{
  "schema": "nti.revocation.application/3",
  "verifier": {"id": "org:example:receiver", "logical_id": "verifier:example:authz"},
  "applied_at": "2027-05-01T09:30:05.000Z",
  "revocation": {"status_source": "registry:example:authority", "status_record_digest": "sha256:…", "authorization_id": "authz-1"},
  "event": {"id": "urn:nti:event:applied-…", "logical_id": "verifier:example:authz", "epoch": 1, "sequence": 2},
  "received": {"digest": "sha256:…", "event_id": "urn:nti:event:received-…"},
  "clock": {"domain_id": "replica-1/boot-7f3a", "source": "monotonic", "resolution_ms": 1, "uncertainty_ms": 0},
  "provenance": {"clock_source": "verifier-clock", "uncertainty_seconds": 0},
  "signature": {"alg": "ML-DSA-87", "key_id": "sha256:…", "value": "…"}
}
```

`received.digest` is the SHA-256 of the **whole signed receipt**, the same convention
`nti.verifier.log-entry/1` uses for `record_digest`. A citation therefore pins the signed artefact:
re-signing the same fields produces a different citation, not the same one.

**The commit** (`nti.verifier.commit/1`) is the replica set's proof of position, unchanged from
revision 1. It is what turns "the record claims sequence 2" into "the log put it at sequence 2".

`/1` and `/2` application records are still read. They carry no receipt binding and no clock domain,
so they cannot supply a duration, and the evaluator says exactly that rather than guessing.

## The profile

The bound is the **receiver's**, not the verifier's. A verifier that meets a 60-second bound and a
receiver that requires 5 seconds disagree about the same evidence, and both are right about their own
policy.

```json
{
  "schema": "nti.promptness.profile/1",
  "profile": "nti.revocation.promptness/1",
  "maximum_application_delay_seconds": 30,
  "requires": {"committed_order": true, "shared_clock_domain": true}
}
```

`maximum_application_delay_seconds: null` is a profile with no bound. It is not a bound of zero, and
a report produced under it says `bound_unset`: nothing was met and nothing was missed.

## The six dimensions

Each dimension is `established`, `contradicted` or `not_established`, with a sentence saying which
and why. The overall answer is computed from them, in this order:

1. **`receipt_authenticity`** — the receipt verifies under a key the receiver holds, names the
   receiver's verifier, and names the withdrawal the receiver is holding.
2. **`application_authenticity`** — the same for the application record, and exactly one applied time.
3. **`event_binding`** — the application cites *this* receipt, by digest and event id, under one
   logical verifier, about one withdrawal.
4. **`event_order`** — the log committed the receipt before the application (see below).
5. **`clock_comparability`** — both readings name one clock domain with one source.
6. **`application_delay`** — the interval, including its uncertainty, against the profile's bound.

The overall answer is:

| Answer | When | Exit code |
| --- | --- | --- |
| `within` | every dimension established and the whole interval is inside the bound | 0 |
| `exceeded` | `application_delay` contradicted: the whole interval is outside the bound | 1 |
| `not_evaluable` | anything else: an unmet dimension, a straddling interval, a contradicted binding | 2 |
| `bound_unset` | the profile defines no maximum | 3 |

`not_evaluable` and `bound_unset` are answers, not tool failures. They are what a receiver must see
when the evidence cannot support a claim, and neither may be read as a pass.

## Uncertainty is part of the interval

A reading is an interval, not a point. Each side contributes its `uncertainty_ms` plus its
`resolution_ms`, and the reported interval is `[delta - u, delta + u]`.

- `upper <= bound` → the bound was met.
- `lower > bound` → the bound was missed.
- the bound falls inside the interval → `not_established`. The evidence does not decide, and the
  evaluator does not round in either direction.

This is why a pair that lands exactly on the bound is `within` only on a clock with zero resolution
and zero uncertainty, and `not_evaluable` one millisecond later.

## Committed order is delegated, not re-implemented

`event_order` is decided by `ordering.order`, the same function the revocation-ordering dimension
uses. It refuses:

- two different entries at one position (a forked log);
- a later entry that does not chain to the earlier one (two histories, one membership);
- positions from two different logical verifiers;
- positions from two different epochs, without a checkpoint spanning them.

A duration is only computed once that answer is `ordered_before`. An application committed *before*
its receipt is `contradicted`, not "a negative duration": a log that says the verifier applied a
withdrawal before it received it is describing a relabelled record, and that is a finding.

## Two clocks are not one duration

Clock domains are named, not assumed. `replica-1/boot-7f3a` and `replica-2/boot-7f3a` are two clocks.
A reboot ends a domain: `replica-1/boot-9c11` is a new one, and a pair that spans the reboot has no
duration even though the wall clock looks continuous.

This build does not subtract across domains. It does not assume two machines' seconds agree, and it
does not use an NTP-synchronised wall clock as if it were a monotonic counter. A pair from two
domains is `not_established` with the two domain ids in the evidence, so a reader can see why.

## What the authority's timestamps do here

Nothing. The interval is `applied_at - received_at`, both the verifier's own readings. The
authority's `revoked_at` is a claim about the grant and is never subtracted.

Two consequences, both tested:

- Moving `revoked_at` does not move the measured interval.
- Substituting a statement with a different `revoked_at` does not re-measure anything: the receipt
  names the statement it was issued against, so the receipt is refused instead.

## Receiver alignment: a promptness answer is a condition, not a disposition

A receiver's policy (`nti.receiver.policy/1`, see `reliance.py`) can hold on a promptness dimension
in the same way it holds on an evidence dimension:

```json
{
  "owner": "risk@example.org",
  "condition": "promptness application_delay must be established under the receiver's profile",
  "deadline_seconds": 3600,
  "condition_check": {"kind": "promptness-dimension", "dimension": "application_delay", "state": "established"}
}
```

`reliance.evaluate_condition(check, report, promptness=report)` reads the promptness report, not the
evidence report. Three rules keep the two apart:

- **A promptness condition never accepts anything.** It says whether the condition that justified the
  HOLD is now met, which is a reason to decide again, not a decision.
- **A missing promptness report is not a satisfied condition.** It is `satisfied: null`, so a policy
  that cannot read the dimension cannot quietly pass it.
- **A contradicted dimension is a finding.** `conditions()` states the condition as "stays
  contradicted", because waiting does not un-contradict evidence; a receiver holding one is holding a
  finding for an owner, not a gap for a queue.

`promptness.conditions(answer)` and `promptness.hold_suggestion(answer, owner, deadline_seconds)`
produce these documents. Neither decides anything: a receiver that adopts the suggestion is making a
receiver decision, and that decision is recorded as one.

## Run it

```bash
.venv/bin/python interop/promptness/verify_cases.py                    # 25 cases, Python
.venv/bin/python interop/promptness/verify_cases.py --verifier both    # and TypeScript
```

`--verifier both` fails if either implementation disagrees with the pinned answer **or if the two
disagree with each other**. Expected: `50 cases as expected (both)`.

One case, by hand:

```bash
.venv/bin/python -m nti_conformance.promptness_cli \
  --receipt          interop/promptness/received-within.json \
  --application      interop/promptness/applied-within.json \
  --received-commit  interop/promptness/commit-received-within.json \
  --applied-commit   interop/promptness/commit-applied-within.json \
  --profile          interop/promptness/profile-30s.json \
  --authority-state  interop/promptness/base/authority-state.json \
  --verifier-key     interop/promptness/keys/VERIFIER.pub \
  --keyring          interop/promptness/keyring.json \
  --membership       interop/promptness/membership.json
```

```text
promptness: within
  interval: 4.998s .. 5.002s (measured 5.0s)
  maximum:  30.0s
  receipt_authenticity: established
  …
```

`--json` emits `nti.promptness.report/1`. The TypeScript CLI is
`packages/nti-verify-ts/dist/promptness-cli.js` with the same flags and exit codes.

## What this does not establish

- **That the withdrawal was lawful.** A signed record says who said it, not that it was true.
- **That the clock is right.** A domain is named so a reader can judge it; a named clock is not a
  trusted clock.
- **That two domains agree.** They are never subtracted here, even when a deployment believes they
  are synchronised.
- **That a late application changed an answer.** Promptness is reported beside the decision. A
  receiver that wants to act on a missed bound writes that into its own policy.
- **That a single replica's word is a position.** `event_order` needs a quorum proof, checked against
  the receiver's own membership document.

## Where the code is

| Path | What |
| --- | --- |
| `packages/nti-conformance/src/nti_conformance/revocation_promptness.py` | the evaluator, receipt loader, profile |
| `packages/nti-conformance/src/nti_conformance/promptness_cli.py` | `nti-promptness` |
| `packages/nti-verify-ts/src/promptness.ts` | the TypeScript evaluator |
| `packages/nti-verify-ts/src/promptness-cli.ts` | `nti-promptness` for Node |
| `interop/promptness/` | 25 pinned cases, fixtures, `generate.py`, `verify_cases.py` |
| `packages/nti-conformance/tests/test_revocation_promptness.py` | the adversarial suite |

Related: [revocation ordering](../interop/revocation-application/README.md),
[integration and evaluation](integration-and-evaluation.md), [invariants](invariants.md).
