# Run it

Prerequisites: Python 3.9+ and the repository virtual environment. Nothing else: no network, no
EMILIA tooling, no credentials.

```console
$ cd /path/to/Neutral-Trust-Infrastructure
$ EM=reports/participant-evaluations/emilia

# 1. Case A — the rule evaluates authority at signing (10:00). Expected PASS, exit 0.
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-signing.json

# 2. Case B — the rule evaluates authority at acceptance (10:30). Expected FAIL, exit 1.
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-acceptance.json

# 3. Case C — acceptance rule, but the withdrawal time is missing from the evidence.
#    Expected INCONCLUSIVE, exit 2.
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-acceptance.json \
    --bundle $EM/bundles-missing-when

# 4. Proof that the signed bytes are identical in A and B: hash before, hash after.
$ sha256sum $EM/bundles/*.json $EM/bundles/keys/* | tee /tmp/before.sha256
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-signing.json    >/dev/null
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-acceptance.json >/dev/null
# Case B exits 1 by design; run the hash check next, on its own line.
$ sha256sum -c /tmp/before.sha256
# expected: every line "OK". Neither run writes to the bundle.

# 5. Control D1/D2 — fixed signing receipt and withdrawal, supplier acceptance time changes.
#    D1 expects PASS/0; D2 expects FAIL/1.
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-supplier-acceptance.json \
    --bundle $EM/bundles-control --acceptance acceptance-1000.json
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-supplier-acceptance.json \
    --bundle $EM/bundles-control --acceptance acceptance-1030.json
#    The 10:30 record models receipt at 10:10 and acceptance at 10:30; the 10:15
#    withdrawal sits between the two events.
#    D3 — the withdrawal time is missing in the control bundle. Expected INCONCLUSIVE/2.
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-supplier-acceptance.json \
    --bundle $EM/bundles-control-missing-when --acceptance acceptance-1030.json

# 6. The machine-readable report
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-acceptance.json --json
```

## Exit codes

`evaluate.py` exits with the verdict of the policy layer: `0` PASS, `1` FAIL, `2` INCONCLUSIVE,
`64` if it refuses to run. It refuses when `--policy` is absent or names no instant — a rule that
does not say *when* authority is evaluated cannot be applied, and defaulting to either instant
would silently answer the question the exercise exists to ask.

## What a receiver has to bring

`RECEIVING-GUIDE.md` §1 lists the four inputs. In short: `bundles/keys/gate.pub` and
`bundles/keys/company.pub` for signature checks, one `policy/*.json` for the decision, and an
out-of-band decision about whether those keys belong to the organisations they claim. The control
also needs `bundles-control/keys/supplier.pub`, and the acceptance record is selected explicitly
with `--acceptance`; there is no default acceptance time.
