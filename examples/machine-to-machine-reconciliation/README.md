# Machine-to-machine service delivery and reconciliation

A provider runs a job and signs a receipt. An independent meter measures what was
consumed. The consumer reconciles both against the contract it wrote before
either happened.

Three operators, three keys:

| Party | Role | Signs |
|---|---|---|
| `provider:compute@org:gamma` | runs the job | the NTI receipt |
| `meter:grid@org:epsilon` | measures consumption | the observation record |
| `consumer:buyer@org:delta` | placed the order, reconciles | nothing; it verifies |

## At a glance

| | |
|---|---|
| **Participants** | compute provider `provider:compute@org:gamma`, independent meter `meter:grid@org:epsilon`, consumer `consumer:buyer@org:delta` |
| **Trust boundary** | provider→consumer (receipt), meter→consumer (observation), consumer's own contract record. The consumer trusts the meter for measurement and the provider for its own account, under separate keys |
| **Evidence producer** | the provider (receipt) and the meter (observation record); two producers, two keys, two documents |
| **Evidence receiver** | the consumer's reconciliation process (`reconcile.py`) |
| **Verification process** | receipt integrity and authority → effect recomputed from what the consumer received → observation signature and subject → contract terms → replay |
| **Expected outcomes** | `MATCHED` (`clean`), `MISMATCH` (`quantity-short`, `output-mismatch`, second run of `clean`), `UNVERIFIED` (`no-observation`), `DISPUTED` (`dispute`) |
| **Real-workflow analogue** | metered compute or utility billing where the consumer will not accept the provider's counter without a second, separately signed measurement |

## Run it

```console
../../.venv/bin/python demo.py
```

Individual steps:

```console
../../.venv/bin/python provider.py  --scenario all
../../.venv/bin/python meter.py     --scenario all
../../.venv/bin/python reconcile.py --scenario clean --json
```

## Expected output

```
  clean             MATCHED     expected MATCHED     ok
  quantity-short    MISMATCH    expected MISMATCH    ok
  output-mismatch   MISMATCH    expected MISMATCH    ok
  no-observation    UNVERIFIED  expected UNVERIFIED  ok
  dispute           DISPUTED    expected DISPUTED    ok
```

Exit codes: `MATCHED` 0, `MISMATCH` 1, `UNVERIFIED` 2, `DISPUTED` 1.

## The four kinds of fact

Every reconciliation report keeps these apart, and never promotes one to another:

| Field | Basis | What it is |
|---|---|---|
| `provider_claim` | `provider_claim` | the provider says it delivered 2400 units |
| `independent_observation` | `independent_observation` | the meter measured 2400 units, signature verified |
| `cryptographically_verified` | `cryptographic_verification` | the receipt and the observation verify under accepted keys |
| `unverified_external_effect` | `provider_claim` | whether the results were useful to the customer: nobody checked |

`MATCHED` means the verified claim and the verified observation agree with the
contract. It does not mean the work was useful, and it settles nothing.

## Cases

* **quantity-short** — 1000 units delivered against a 2400 unit contract. Provider
  and meter agree, so this is a plain shortfall, not a dispute.
* **output-mismatch** — the receipt commits to the full output and a truncated
  artifact arrives. The consumer recomputes the effect digest from what it
  actually received, so the substitution is caught.
* **no-observation** — the provider's own account with nothing behind it. The
  state is `UNVERIFIED`, not `MATCHED`.
* **dispute** — the provider claims 2400, the meter measured 1000.
* **idempotency** — the same service request submitted twice runs the job once.
  The provider's ledger answers the repeat with the original receipt.

## No settlement

There is no payment, custody, escrow or transfer anywhere in this directory, and
the reports say `settlement.performed: false`. The contract carries a price
because real contracts do; nothing acts on it.

## What this establishes, and what it does not

Establishes: a claim and an independent measurement can be reconciled against a contract the
consumer wrote before either happened; a substituted artifact fails even though the receipt is
genuine; the absence of an observation is `UNVERIFIED` rather than a pass; the four kinds of fact
(`cryptographically_verified`, `independent_observation`, `provider_claim`, `unverified_external_effect`)
stay apart in one report.

Does not establish: that the measurement was correct (the meter is attested, not infallible), that the
consumer's contract reflects a real agreement, that any money moves (`settlement performed: False`), or
that the provider and meter are operated by different organisations in reality — in this demonstration
they are three local scripts.

## Files

```
provider.py    the service, with an idempotency ledger
meter.py       the independent observer
reconcile.py   the consumer's reconciliation
demo.py        all of it, with expected states
common.py      keys, contract, request, receipts
run/           generated state (gitignored)
```
