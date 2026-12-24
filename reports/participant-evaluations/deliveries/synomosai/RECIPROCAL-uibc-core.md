# Reciprocal test: `uibc-core`

Offered by Xinghua, accepted in principle. It has **not been run**: the package is not in this
repository and was not installed here. Nothing below is a claim about its behaviour.

## What we would send

| Item | Where it already is |
| :--- | :--- |
| One clean receipt with an inclusion proof | `interop/wimse-v3/receipts/receipt-v3-clean.json` |
| One negative vector, no code needed | `reports/participant-evaluations/synomosai/negative-vector.json` |
| The ten-variant matrix as data | `reports/participant-evaluations/synomosai/proof-matrix.json` |
| The rule we want tested | `LIMITATIONS.md` §"The proposed sentence" |

## What we would run in return

1. `uibc-core`'s verifier over the anchor receipt and over each of the ten variants.
2. The same ten through `proof_matrix.py`, so the two tables can be diffed row by row.
3. Any receipt `uibc-core` produces, through this repository's verifier.

## What would make it a useful result

A disagreement on `leaf_index 2, same path` or `leaf_index 0, same path` is the interesting
outcome: it means one side guesses and the other derives. Agreement on all ten means the format's
silence has not cost either side anything yet — which is a weaker result, and should be reported as
one.

## What it would not be

Not certification, not adoption, and not a statement that either implementation is correct. Two
verifiers agreeing on ten cases says nothing about the eleventh.
