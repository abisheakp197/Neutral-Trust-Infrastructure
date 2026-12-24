# Fixtures

| File | What it is |
| :--- | :--- |
| `../../emilia/bundles/order.json` | the 10:00 order: the employee, the supplier, the effect |
| `../../emilia/bundles/authority.json` | the company's grant, signed, in force 09:00–11:00 |
| `../../emilia/bundles/revocation.json` | the withdrawal at 10:15, signed by the company key |
| `../../emilia/bundles/receipt-signing.json` | the gate's receipt for the signing at 10:00 |
| `../../emilia/bundles/receipt-acceptance.json` | the gate's receipt for the acceptance at 10:30 |
| `../../emilia/bundles/keys/gate.pub` | the gate's ML-DSA-87 public key |
| `../../emilia/bundles/keys/company.pub` | the company authorizer's ML-DSA-87 public key |
| `../../emilia/policy/authority-at-signing.json` | the rule for Case A |
| `../../emilia/policy/authority-at-acceptance.json` | the rule for Case B and Case C |
| `../../emilia/bundles-missing-when/` | the same timeline with the withdrawal's effective time removed — Case C |
| `../../emilia/build.py` | regenerates `bundles/` and `bundles-missing-when/` |

## The two things to check first

1. **Identical signed bytes.** `RUN.md` step 4. The policy is an input to the *receiver*, not a
   field in a receipt, which is why changing it does not change a signature. If a future revision
   put the policy inside the signed body, this exercise would have to be rebuilt.
2. **The keys are synthetic.** `build.py` generates a fresh ML-DSA-87 key pair on every run and
   does not write private keys, so `bundles/` is verifiable but `build.py` does not reproduce the
   same bytes. Re-running `build.py` overwrites the bundle with new keys and new signatures; the
   verdicts are the same, the hashes are not. Do not cite a hash from `build.py` output as a
   fixture hash.

```console
$ cd reports/participant-evaluations/deliveries/emilia
$ sha256sum -c MANIFEST.sha256
```

The manifest covers `bundles/` and `bundles-missing-when/` as they stand. If you regenerate with
`build.py`, those hashes are expected to differ.
