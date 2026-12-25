# Expected and actual results

## Direct answer

Yes, the published proof can be replaced by other byte forms for the same root
and index, and the shipped VATE verifier still accepts them:

- published `[promoted, left]`;
- `[left]`;
- `[promoted, promoted, left]`.

The verifier rejects `[left, promoted]`. A verifier that skips a `promoted`
entry wherever it appears accepts that reversal. That is the proof-order
disagreement.

The proof bytes are therefore not a fingerprint of the proof. A negative test
that only says "the reversed proof must fail" does not catch the repeated
promoted entry, because that variant is not reversed.

## Variant table

| Variant | Proof shape | Folds to declared root | Exit | NTI verdict | Expected |
| :--- | :--- | :--- | :--- | :--- | :--- |
| honest | `[promoted=self, left]` | yes | 0 | PASS | PASS |
| standard proof | `[left]` | yes | 0 | PASS | PASS |
| promoted repeated | `[promoted, promoted, left]` | yes | 0 | PASS | PASS |
| siblings reversed | `[left, promoted]` | no | 1 | FAIL | FAIL |
| promoted as ordinary left | `[left=promoted-value, left]` | no | 1 | FAIL | FAIL |
| left dropped | `[promoted]` | no | 1 | FAIL | FAIL |
| promoted value forged | `[promoted=00…00, left]` | no | 1 | FAIL | FAIL |

The three PASS rows are byte-distinct proof encodings for one root and index.
The four FAIL rows do not fold to the declared root under the receipt's own rule.

## Proof-order comparison

| Question | NTI `fold_proof` | Skip-anywhere reader |
| :--- | :--- | :--- |
| `[promoted, left]` | accepted; promoted value must equal the accumulator | accepted |
| `[left]` | accepted | accepted |
| `[promoted, promoted, left]` | accepted | accepted |
| `[left, promoted]` | rejected; promoted value is not the accumulator at that point | accepted |
| forged promoted value | rejected | depends on whether the reader checks the value it skips |

The NTI verifier checks the promoted value and then advances the accumulator
unchanged. That is why a forged promoted value is rejected while a correct
repeated one is accepted. A reader that skips a promoted entry without checking
its value loses that check.

This package does not run Xinghua's verifier. The skip-anywhere description is
the one recorded in the prior SynomosAI evaluation; it is not a result produced
by this package. The disagreement is between the two rules, and the table states
it rather than resolving it.

## Why the signature does not settle it

The ML-DSA-87 signature covers the signing payload, including
`delegation_chain_root`, not `merkle_proof.siblings`. A proof variant therefore
does not invalidate the signature. The proof check is the only layer that sees
the difference. That is why the accepted variants are a proof-layer finding, not
a signature finding.

## First investigation target

`fold_proof(leaf, siblings)` in `fixtures/verify_receipt.py`.

The invariant to test is whether a `promoted` entry is a no-op that must still
equal the accumulator, or an entry a reader may skip anywhere. The current NTI
implementation enforces the former. A canonical proof encoding would make the
question disappear, but that is a format change and is not made here.

## What is not claimed

- This does not prove that `uibc-core` accepts any variant. It was not run.
- This does not prove that Xinghua's verifier is wrong. It states the rule
  difference.
- This does not change the VATE schema or the verifier.
- This does not claim that the three accepted forms are all possible forms. It
  claims these three forms are accepted by the pinned verifier.
