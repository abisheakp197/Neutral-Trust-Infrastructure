# What was requested

Restated 2026-12-24 from Iman's emails of that date. Where they differ from the earlier notes,
the emails govern.

## The scenario

- 10:00 an employee signs an order.
- 10:15 the employee loses purchasing authority.
- 10:30 the supplier receives the order.

## Case A and Case B

| Case | Company policy evaluates authority | Expected |
| :--- | :--- | :--- |
| A | at signing (10:00) | PASS |
| B | at acceptance (10:30) | FAIL |

Both cases must use **identical signed bytes**. The signature must not change between them.

## Iman's emails, 2026-12-24

She asked to join the first round from the receiving side, using one case: a company authorises
order 42; before the supplier accepts it, the employee loses purchasing authority; the signature
still checks out. Her question is whether the supplier can tell whether the company already
committed at signing, or whether it must check the employee's authority again.

She asked for a sample bundle and the steps for setting up trust on the receiving side, and offered
to run it locally and send back what she could verify, what she had to ask the sender, and a
matching EMILIA example.

Her follow-up fixed the comparison: run the same order twice, changing only the company's rule.
Both runs have the employee signing at 10:00, losing authority at 10:15, and the supplier receiving
at 10:30. The first commits at signing; the second requires authority at acceptance. She expects
the first to pass and the second to fail. If all the receiver gets is a timestamp, she would record
"can't tell": it gives timing but leaves the company's rule open.

## Also asked

- What the receiver can independently establish, and what needs separate company configuration.
- A receiving-side evaluation guide.

## Status

| Ask | Status | Where |
| :--- | :--- | :--- |
| Sample signed bundle | **Yes** | `../../emilia/bundles/` |
| Both policy configurations | **Yes** | `../../emilia/policy/` |
| Same signed bytes in both cases | **Yes**, demonstrated in `RUN.md` step 4 | `FIXTURES.md` |
| Receiver-side trust setup | **Yes** | `RECEIVING-GUIDE.md` §1 |
| Commands for both cases | **Yes** | `RUN.md` |
| Expected machine-readable reports | **Yes** | `EXPECTED_RESULTS.md` §2 |
| Explanation of the evaluation instant | **Yes** | `RECEIVING-GUIDE.md` §2 |
| Explanation of missing authority evidence | **Yes**, as Case C | `RECEIVING-GUIDE.md` §3 |
| Control with fixed signing receipt and withdrawal, changing acceptance time | **Yes**, new NTI test D1/D2/D3 | `EXPECTED_RESULTS.md` §4 |
| Supplier acceptance time source and trust boundary | **Yes** | `RECEIVING-GUIDE.md` §2, `EXPECTED_RESULTS.md` §4 |
| Receiving-side guide | **Yes** | `RECEIVING-GUIDE.md` |

## What is not modelled

The D1/D2/D3 control is a new NTI test built from the same timeline, not part of the
Case A/B/C result in the existing package. The supplier acceptance record is synthetic and signed
with a throwaway key. It is
evidence of what the key holder recorded, not proof of delivery or of the supplier's clock.

Nothing about EMILIA's product. The order, the parties and the keys are synthetic; the directory
says so in each file. This is a demonstration of a receiving rule over a receipt shape, not an
evaluation of EMILIA's implementation.
