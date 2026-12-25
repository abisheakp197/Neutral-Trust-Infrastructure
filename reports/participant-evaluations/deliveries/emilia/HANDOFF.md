# Iman — EMILIA handoff

Draft for delivery. Nothing here has been sent. This handoff describes the corrected
EMILIA package, not a statement that Iman has rerun this revision or agreed with it.

## Verified source

- Repository: `https://github.com/abisheakp197/Neutral-Trust-Infrastructure`
- Branch: `main`
- Implementation and package commit: `14fd65715f9d097875766d639a0e24f44ee68277`
- Commit date: 2026-12-25
- The commit is on `origin/main`. A clean checkout is enough; no private NTI infrastructure is
  needed for the commands below.

## What was already in the package, and what is new

**Existing Case A/B/C result.** The package already contained one order, one signing receipt, one
withdrawal and two policy files. Case A evaluates authority at signing (10:00) and returns PASS.
Case B evaluates it at acceptance (10:30) and returns FAIL. Case C removes the withdrawal time and
returns INCONCLUSIVE. Those bytes are unchanged by this correction.

**New after Iman's follow-up.** The earlier A/B/C bundle did not carry a supplier acceptance record.
The new control keeps the 10:00 signing receipt and 10:15 withdrawal fixed, and adds two
supplier-signed acceptance records. Only the record selected by `--acceptance` changes:

- `bundles-control/acceptance-1000.json` records receipt at 09:55 and acceptance at 10:00.
- `bundles-control/acceptance-1030.json` records receipt at 10:10 and acceptance at 10:30. The
  order therefore arrived before the 10:15 withdrawal and was accepted after it, the queue case
  Iman described.
- `bundles-control-missing-when/` is the same control with the withdrawal's effective time absent.

This is a **new NTI test**, not a result Iman previously confirmed and not a replacement for the
A/B/C bytes. The supplier key in the fixture is synthetic and supplier-controlled only inside the
exercise.

## Fixtures and hashes

All paths are relative to the repository root.

| Path | Purpose |
| :--- | :--- |
| `reports/participant-evaluations/emilia/bundles/` | original A/B/C bundle: order, authority, signing receipt, acceptance receipt, withdrawal, keys |
| `reports/participant-evaluations/emilia/bundles-missing-when/` | original bundle with the withdrawal time removed |
| `reports/participant-evaluations/emilia/bundles-control/` | control with fixed signing receipt and withdrawal, two supplier acceptance records |
| `reports/participant-evaluations/emilia/bundles-control-missing-when/` | control with the withdrawal time removed |
| `reports/participant-evaluations/emilia/policy/authority-at-signing.json` | rule evaluates authority at `gates.signing.issued_at` |
| `reports/participant-evaluations/emilia/policy/authority-at-acceptance.json` | rule evaluates authority at `gates.acceptance.issued_at` |
| `reports/participant-evaluations/emilia/policy/authority-at-supplier-acceptance.json` | rule evaluates authority at `supplier.acceptance.accepted_at` |
| `reports/participant-evaluations/deliveries/emilia/MANIFEST.sha256` | 35 fixture entries, relative to the delivery directory |
| `reports/participant-evaluations/emilia/bundles-control/MANIFEST.sha256` | 9 entries for the control bundle, relative to that bundle |
| `reports/participant-evaluations/emilia/bundles-control-missing-when/MANIFEST.sha256` | 9 entries for the missing-time control, relative to that bundle |

The acceptance record is verified with `bundles-control/keys/supplier.pub`. The signing and
withdrawal evidence is verified with the gate and company keys in the same bundle. The record names
the order id and order digest; those are checked against the bundle's order before its timestamp is
used.

## Commands from the pushed checkout

```console
$ git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
$ cd Neutral-Trust-Infrastructure
$ git checkout --detach 14fd65715f9d097875766d639a0e24f44ee68277
$ python3 -m venv .venv
$ .venv/bin/pip install -e packages/nti-conformance pytest
```

Run from the repository root:

```console
$ EM=reports/participant-evaluations/emilia

# Original A/B/C
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-signing.json
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-acceptance.json
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-acceptance.json \
    --bundle $EM/bundles-missing-when

# New control: only --acceptance changes
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-supplier-acceptance.json \
    --bundle $EM/bundles-control --acceptance acceptance-1000.json
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-supplier-acceptance.json \
    --bundle $EM/bundles-control --acceptance acceptance-1030.json
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-supplier-acceptance.json \
    --bundle $EM/bundles-control-missing-when --acceptance acceptance-1030.json

# Missing acceptance record: must be INCONCLUSIVE, never a signing-time fallback
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-supplier-acceptance.json \
    --bundle $EM/bundles-control --acceptance no-such-acceptance.json

# Machine-readable form
$ .venv/bin/python $EM/evaluate.py --policy $EM/policy/authority-at-supplier-acceptance.json \
    --bundle $EM/bundles-control --acceptance acceptance-1030.json --json
```

Hashes:

```console
$ cd reports/participant-evaluations/deliveries/emilia
$ sha256sum -c MANIFEST.sha256
$ cd ../../emilia/bundles-control
$ sha256sum -c MANIFEST.sha256
$ cd ../bundles-control-missing-when
$ sha256sum -c MANIFEST.sha256
```

## Expected results

| Case | Policy instant | Acceptance | Verdict | Exit |
| :--- | :--- | :--- | :--- | :--- |
| A | signing, 10:00 | original bundle | **PASS** | 0 |
| B | acceptance, 10:30 | original bundle | **FAIL** | 1 |
| C | acceptance, 10:30, withdrawal time missing | original bundle | **INCONCLUSIVE** | 2 |
| D1 | supplier acceptance | `acceptance-1000.json`, received 09:55, accepted 10:00 | **PASS** | 0 |
| D2 | supplier acceptance | `acceptance-1030.json`, received 10:10, accepted 10:30 | **FAIL** | 1 |
| D3 | supplier acceptance, withdrawal time missing | `acceptance-1030.json`, received 10:10, accepted 10:30 | **INCONCLUSIVE** | 2 |
| Missing record | supplier acceptance | no file | **INCONCLUSIVE** | 2 |

D1/D2 must leave `order.json`, `authority.json`, `receipt-signing.json`, `revocation.json` and the
three public keys byte-identical. The acceptance-layer signature and timing checks must print `PASS`
for both D1 and D2. The D2 record puts receipt at 10:10 and acceptance at 10:30, with the 10:15
withdrawal between them. The JSON report exposes `instant`, `layers`, `acceptance` and
`final_verdict`; a missing record reports `acceptance.signature: not_established` and no acceptance
instant.

## What the receiver establishes, and what it does not

The verifier establishes that the signing receipt, authority and withdrawal are intact and signed
by their stated keys; that the supplier record is signed by the supplier key in the fixture; that
the record names this order; and that the selected policy's instant is before or after the recorded
withdrawal. It does not establish that the supplier is the named organisation, that acceptance
really happened at that wall-clock time, that the order was delivered, or that the employee's
identity is bound to the order action.

The acceptance instant is read only from `supplier.acceptance.accepted_at` in a verified record.
There is no fallback to the signing timestamp and no clock read. A missing record is an unknown,
not an implied signing-time value.

## Verification performed here

The maintainer ran the commands on the working tree that was pushed as `14fd657`: A/B/C returned
PASS/0, FAIL/1, INCONCLUSIVE/2; D1/D2/D3 returned PASS/0, FAIL/1, INCONCLUSIVE/2; the missing record
returned INCONCLUSIVE/2; the fixed-byte hash set was unchanged across D1/D2; both acceptance
signatures verified; the EMILIA suite passed 17 tests. These are maintainer-run checks. Iman
reports an independent rerun of `6ef2155` with 14 matching hashes and the three results; that run
predates this `received_at` rebuild, was not observed by the maintainer, and is not confirmation of
the current 35-entry fixture set.
