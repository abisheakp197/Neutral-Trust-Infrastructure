# EMILIA — one order, two receiving rules, identical signed bytes

Prepared 2026-12-24 for Iman. Nothing here has been sent.

The scenario: an employee signs an order at 10:00, loses purchasing authority at 10:15, and the
supplier receives the order at 10:30. The question is what a receiver can establish, and how the
answer changes when the company's rule says authority is evaluated at signing rather than at
acceptance.

**The signed evidence is the same in both cases.** Only the policy file differs. That is the whole
point, and it is demonstrated rather than asserted: `RUN.md` step 4 hashes the bundle before and
after both runs.

## Read in this order

1. `COVER-NOTE.md` — a draft note to Iman, if this package leaves the machine.
2. `REQUEST.md` — her emails, the two cases, the expected results, and what needs separate company
   configuration.
3. `RUN.md` — five commands, all runnable here.
4. `EXPECTED_RESULTS.md` — PASS / FAIL / INCONCLUSIVE with machine-readable reports and exit codes.
5. `RECEIVING-GUIDE.md` — the short guide a receiving organisation needs: keys, rule, instant,
   and what to do when the authority evidence is missing.
6. `LIMITATIONS.md` — the defect this exercise found in our own verifier, and what is not modelled.

## The results, briefly

| Case | Rule evaluates authority at | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| A | signing, 10:00 | **PASS** | 0 |
| B | acceptance, 10:30 | **FAIL** | 1 |
| C | acceptance, 10:30, authority-withdrawal time missing | **INCONCLUSIVE** | 2 |

Case C is the one that matters for a receiving organisation: when the evidence does not say *when*
authority was lost, the honest answer is "cannot establish", not "denied" and not "allowed".
