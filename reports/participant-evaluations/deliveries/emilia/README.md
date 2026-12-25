# EMILIA — one order, two receiving rules, identical signed bytes

Prepared 2026-12-25 for Iman. Nothing here has been sent.

The scenario: an employee signs an order at 10:00, loses purchasing authority at 10:15, and the
supplier receives the order at 10:30. The question is what a receiver can establish, and how the
answer changes when the company's rule says authority is evaluated at signing rather than at
acceptance.

**The signed evidence is the same in both cases.** Only the policy file differs. That is the whole
point, and it is demonstrated rather than asserted: `RUN.md` step 4 hashes the bundle before and
after both runs.

## Read in this order

1. `COVER-NOTE.md` — a draft note to Iman, if this package leaves the machine.
2. `HANDOFF.md` — pinned to the pushed commit, with the control commands and trust limits.
3. `REQUEST.md` — her emails, the two cases, the expected results, and what needs separate company
   configuration.
4. `RUN.md` — six commands, all runnable here.
5. `EXPECTED_RESULTS.md` — PASS / FAIL / INCONCLUSIVE with machine-readable reports and exit codes.
6. `RECEIVING-GUIDE.md` — the short guide a receiving organisation needs: keys, rule, instant,
   supplier acceptance evidence, and what to do when evidence is missing.
7. `LIMITATIONS.md` — the defect this exercise found in our own verifier, and what is not modelled.

## The results, briefly

| Case | Rule evaluates authority at | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| A | signing, 10:00 | **PASS** | 0 |
| B | acceptance, 10:30 | **FAIL** | 1 |
| C | acceptance, 10:30, authority-withdrawal time missing | **INCONCLUSIVE** | 2 |

Case C is the one that matters for a receiving organisation: when the evidence does not say *when*
authority was lost, the honest answer is "cannot establish", not "denied" and not "allowed".

## The control added after your feedback

Iman's follow-up asked for the same signing receipt and withdrawal record, with the supplier
acceptance time supplied separately. The new `bundles-control/` fixture does that: the signing
receipt and withdrawal are fixed, and two supplier-signed acceptance records carry 10:00 and 10:30.
The later record also says the order was received at 10:10, so it sat in the supplier queue while
the 10:15 withdrawal happened.
Both use `policy/authority-at-supplier-acceptance.json`; only `--acceptance` changes.

| Control | Supplier acceptance | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| D1 | 10:00, before withdrawal | **PASS** | 0 |
| D2 | 10:30, after withdrawal | **FAIL** | 1 |
| D3 | 10:30, withdrawal time missing | **INCONCLUSIVE** | 2 |

D1/D2 are a **new NTI test**, not part of the Case A/B/C results in the existing Case A/B/C package. The
acceptance time is evidence from the supplier-signed record; it is not trusted merely because it is
a timestamp. `RECEIVING-GUIDE.md` §2 explains the source and the boundary.
