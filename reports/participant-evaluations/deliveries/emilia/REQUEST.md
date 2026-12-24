# What was requested

Restated 2026-12-15 from the request recorded on 2026-12-24. If Iman's words differ, hers govern.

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
| Receiving-side guide | **Yes** | `RECEIVING-GUIDE.md` |

## What is not modelled

Nothing about EMILIA's product. The order, the parties and the keys are synthetic; the directory
says so in each file. This is a demonstration of a receiving rule over a receipt shape, not an
evaluation of EMILIA's implementation.
