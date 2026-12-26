# Organization-to-organization evidence exchange

Two organizations, two scripts, no shared database.

* **Organization A** (`produce.py`) performs an operation, signs an NTI receipt
  with ML-DSA-87, and exports a portable bundle.
* **Organization B** (`consume.py`) verifies the bundle with its own trust store,
  its own record of the order it placed, and its own replay memory.

B never asks A a question, and A never learns B's policy.

## At a glance

| | |
|---|---|
| **Participants** | buyer `org:beta` and supplier `org:alpha`, each with its own directory, key material, policy and replay memory |
| **Trust boundary** | the bundle file. A's public key reaches B out of band; B's policy, expected effect and replay memory never leave B |
| **Evidence producer** | A's fulfilment host (`produce.py`), signing with `org:alpha`'s ML-DSA-87 key |
| **Evidence receiver** | B's acceptance process (`consume.py`) |
| **Verification process** | bundle content id → receipt → `nti-conformance` (integrity, authority) → B's own layers (`issuer_trust`, `effect_binding`, `required_evidence`, `observation`, `replay`) |
| **Expected outcomes** | `PASS`: `clean`, `replay` (first), `replay-warn`, `rotation-before`, `rotation-new-key`. `FAIL`: `modified`, `untrusted`, `replay` (second), `rotation-after`. `INCONCLUSIVE`: `missing-evidence` |
| **Real-workflow analogue** | replacing "send me your log export" between a supplier's automated fulfilment and a buyer's acceptance or accounts-payable check |

## Run it

From this directory, using the repository's virtual environment (no activation needed):

```console
../../.venv/bin/python demo.py
```

`demo.py` produces every case, verifies it, compares each verdict with the one
the case is supposed to demonstrate, and exits non-zero if any case disagrees.
It clears `run/` first, so a run always starts from nothing.

Individual steps:

```console
../../.venv/bin/python produce.py --scenario all      # A writes run/bundles/*.json
../../.venv/bin/python consume.py --init-policy       # B writes its policy from published keys
../../.venv/bin/python consume.py --bundle run/bundles/clean.json
../../.venv/bin/python consume.py --bundle run/bundles/clean.json --json
```

Exit codes follow the verifier: `0` PASS, `1` FAIL, `2` INCONCLUSIVE.

## Expected output

```
3. organization B verifies each bundle
  clean              PASS          expected PASS          ok
  modified           FAIL          expected FAIL          ok
  missing-evidence   INCONCLUSIVE  expected INCONCLUSIVE  ok
  untrusted          FAIL          expected FAIL          ok
  replay             PASS          expected PASS          ok
  replay             FAIL          expected FAIL          ok
  replay-warn        PASS          expected PASS          ok
  rotation-before    PASS          expected PASS          ok
  rotation-after     FAIL          expected FAIL          ok
  rotation-new-key   PASS          expected PASS          ok
```

## What each case demonstrates

| Case | Verdict | What it shows |
|---|---|---|
| `clean` | PASS | intact bytes, accepted issuer, key valid at signing, effect equals the order B placed, not seen before |
| `modified` | FAIL | the effect digest was changed after signing; the root and the signature both fail |
| `missing-evidence` | INCONCLUSIVE | the observation B requires is absent, and the receipt's status names no source |
| `untrusted` | FAIL | the signature is genuine — `demo.py` shows the same bytes passing under the signing key — and B still refuses them, because a key B never accepted cannot make a party trusted |
| `replay` | PASS then FAIL | the same receipt twice; the second delivery is refused under the default `reject` policy, and passes under `warn` |
| `rotation-*` | PASS / FAIL / PASS | a retired key still validates receipts dated before retirement and is refused afterwards; the replacement key validates new receipts |

## What a PASS does not mean

A PASS says the evidence is intact, came from an issuer B accepts under a key
that was valid, commits to the effect B agreed to, and had not been acted on
before. It does **not** say the delivery happened. The only account of delivery
in the bundle is A's own, and the report labels it `provider_claim_only`. To
move it to `confirmed_by_observation`, B needs a record from someone other than
A — a meter, a carrier, a customs system — and `verify_receipt(observer=...)`
takes exactly that.

## Files

```
produce.py                 organization A
consume.py                 organization B
demo.py                    both, with expected verdicts
common.py                  paths, key persistence, receipt construction
run/keys/                  key pairs and published public keys (gitignored)
run/bundles/               the portable evidence bundles
run/trust/                 B's accepted-issuer policy
run/state/                 B's replay memory
run/reports/               machine-readable verdicts
```

`run/` is generated and gitignored. The private keys in it are demonstration
keys; a real deployment holds them in an HSM and never in a working directory.

## What this establishes, and what it does not

Establishes: two parties with no shared state, no shared code path for verification and no shared trust
store reach the same kind of verdict from one portable file; each expected `FAIL` and `INCONCLUSIVE`
has a distinct cause; the receiver's own record of the order is what makes the effect comparison
meaningful.

Does not establish: that the delivery happened (A's account is `provider_claim_only`), that A was
entitled to act for its principal, that either organisation exists, or that this is a deployment —
both parties run on one machine and the out-of-band channel is a directory.

## Simulated versus real

Real: the signatures, the Merkle roots, the canonical JSON, the verification
path, the trust and replay logic.

Simulated: both organizations, the operation itself, and the "out of band"
channel by which B received A's public key (a directory in this repository).
