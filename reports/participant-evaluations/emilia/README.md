# EMILIA — the same order under two authorization rules

Participant request (Iman): the same order evaluated twice, once under a rule that commits
authority at signing and once under a rule that requires authority at supplier acceptance.

*Attribution corrected 2026-12-15: earlier revisions of this file named Laura. Laura is the
Firecrawl contact; Iman asked for this exercise.*

This directory is that exercise, run. One order, one timeline, one set of signed artefacts.
Two policy files. The two runs differ in nothing but which policy file is passed.

Everything here is synthetic. `org:emilia-example` and `org:supplier-a` are example
identifiers, the keys are throwaway, and no product, vendor or evaluation of EMILIA's
software is described. Nothing in this directory is an endorsement, a certification, or a
statement that anybody adopted anything.

## The timeline

| Time (2027-02-10, UTC) | Event | Artefact |
| --- | --- | --- |
| 09:58 | gate reads the employee's authority: active | `receipt-signing.json` → `observed_status` |
| 10:00 | employee signs; gate issues the receipt | `receipt-signing.json` (`issued_at`) |
| 10:00 | company authorizes this exact order, until 11:00 | `authority.json` (`authorized_at`, `expires_at`) |
| 10:15 | company withdraws the employee's purchasing rights | `revocation.json` (`revoked_at`) |
| 10:29 | gate reads the authority again: revoked | `receipt-acceptance.json` → `observed_status` |
| 10:30 | supplier accepts the order; gate issues a second receipt | `receipt-acceptance.json` (`issued_at`) |

Both receipts carry the **same** signed authority object (`authorization_id`
`sha256:001fc262…`), so they are two decisions about one permission, not two permissions.

## The two rules, as explicit input

`policy/authority-at-signing.json` and `policy/authority-at-acceptance.json` are the input the
request asks for. Each names the instant it governs:

```json
"evaluate_authority_at": "gates.signing.issued_at"      // 2027-02-10T10:00:00Z
"evaluate_authority_at": "gates.acceptance.issued_at"   // 2027-02-10T10:30:00Z
```

No code here reads a timestamp to decide which rule applies. `evaluate.py` refuses to run
without a policy (`exit 64`) and refuses a policy that names no instant, or names an instant
it cannot locate. The tests assert both refusals.

## Verification

Run from the repository root, with the project virtual environment:

```console
$ .venv/bin/python reports/participant-evaluations/emilia/evaluate.py --policy reports/participant-evaluations/emilia/policy/authority-at-signing.json
```

```text
policy   policy:emilia:authority-at-signing/1
instant  2027-02-10T10:00:00Z  (from gates.signing.issued_at)
order    sha256:8503fc5caaf379713c6b21c7ea7f11d1445d2fc2e03cbb97a47e51eb76176502

  conformance            PASS
  authority_signature    PASS
  authorization_id       PASS
  authorised_effect      PASS
  revocation_signature   PASS
  policy                 PASS
  receipt-signing.json   conformance PASS (exit 0)
  receipt-acceptance.json conformance PASS (exit 0)

  - authority was withdrawn at 2027-02-10T10:15:00Z, after the instant this rule governs (2027-02-10T10:00:00Z): the order did not arrive without authority

FINAL: PASS
EXIT=0
```

```console
$ .venv/bin/python reports/participant-evaluations/emilia/evaluate.py --policy reports/participant-evaluations/emilia/policy/authority-at-acceptance.json
```

```text
policy   policy:emilia:authority-at-acceptance/1
instant  2027-02-10T10:30:00Z  (from gates.acceptance.issued_at)
order    sha256:8503fc5caaf379713c6b21c7ea7f11d1445d2fc2e03cbb97a47e51eb76176502

  conformance            PASS
  authority_signature    PASS
  authorization_id       PASS
  authorised_effect      PASS
  revocation_signature   PASS
  policy                 FAIL
  receipt-signing.json   conformance PASS (exit 0)
  receipt-acceptance.json conformance PASS (exit 0)

  - authority was withdrawn at 2027-02-10T10:15:00Z, before the instant this rule governs (2027-02-10T10:30:00Z)

FINAL: FAIL
EXIT=1
```

Identical bytes, opposite verdicts, and the reason printed with each. The transcripts are
also stored verbatim in `transcripts/case-a.txt` and `transcripts/case-b.txt`.

### Missing authority information is not a proven failure

`bundles-missing-when/` is the same case with the withdrawal time dropped from the signed
statement and from the 10:29 status read: the source said "revoked" and did not say when.

```console
$ .venv/bin/python reports/participant-evaluations/emilia/evaluate.py --policy reports/participant-evaluations/emilia/policy/authority-at-acceptance.json --bundle reports/participant-evaluations/emilia/bundles-missing-when
```

```text
  conformance            INCONCLUSIVE
  ...
  policy                 INCONCLUSIVE
  receipt-acceptance.json conformance INCONCLUSIVE (exit 2)

  - receipt-acceptance.json: conformance INCONCLUSIVE — ['reason_code is revoked but revoked_at is null: when the revocation took effect is not recorded, so a decision taken before it cannot be told from one after']
  - the authority was withdrawn but the statement does not say when, so before and after cannot be told apart

FINAL: INCONCLUSIVE
EXIT=2
```

INCONCLUSIVE fails closed. A supplier that proceeds on INCONCLUSIVE has decided to accept the
risk knowingly; it has not received an answer.

## Control for Iman's follow-up

`bundles-control/` keeps the 10:00 signing receipt and the 10:15 withdrawal fixed and adds two
supplier-signed acceptance records: 10:00 and 10:30. `policy/authority-at-supplier-acceptance.json`
reads `supplier.acceptance.accepted_at`; `evaluate.py --acceptance <record>` selects which signed
record supplies it. D1 returns PASS/0, D2 FAIL/1, and the same control with the withdrawal time
removed returns INCONCLUSIVE/2. This is a new NTI test, separate from the Case A/B/C bytes Iman
already confirmed.

```console
$ .venv/bin/python reports/participant-evaluations/emilia/evaluate.py \
    --policy reports/participant-evaluations/emilia/policy/authority-at-supplier-acceptance.json \
    --bundle reports/participant-evaluations/emilia/bundles-control \
    --acceptance acceptance-1000.json
$ .venv/bin/python reports/participant-evaluations/emilia/evaluate.py \
    --policy reports/participant-evaluations/emilia/policy/authority-at-supplier-acceptance.json \
    --bundle reports/participant-evaluations/emilia/bundles-control \
    --acceptance acceptance-1030.json
```

The signature on the acceptance record proves only that the supplier key holder signed that
statement. It does not prove delivery, the supplier's clock, or that the key belongs to the named
supplier; those are receiver decisions outside the bundle.

## Receiver configuration

A receiver of these artefacts needs four inputs, and only the first is a file it can be handed:

1. **The gate's public key** — `bundles/keys/gate.pub`, ML-DSA-87, used with
   `nti-conformance --receipt … --public-key …`. For `nti.receipt.pq/5` (the schema used here)
   this key is the whole trust input to the verifier.
2. **The company authorizer's public key** — `bundles/keys/company.pub`, used by the policy
   layer to check the authority statement and the withdrawal statement.
3. **The company's rule** — one of `policy/*.json`. This is the receiver's own decision, not a
   property of the evidence, which is why it is a separate file and not a field in a receipt.
4. **Out of band: the binding between a key and an organisation.** Nothing in this bundle says
   `keys/gate.pub` belongs to EMILIA. For the WIMSE profiles that binding is a
   `nti.key-manifest/1`; for the base schema it is a decision the receiver makes and records
   itself. Stated here so nobody reads a PASS as "signed by EMILIA".

## What the receiver can establish, and what it cannot

Established by `nti-conformance` over these bytes:

- both receipts are intact as signed — the Merkle root recomputes and the ML-DSA-87 signature
  verifies under the supplied key;
- the authority object is the one both receipts commit to, and its `authorization_id` is the
  digest of its own contents (`nti.receipt.pq/5` binds it as the fifth Merkle leaf);
- the status read each receipt carries is no older than 300 s before that receipt's
  `issued_at`, names a source, and is committed by the signature.

**Not** established by `nti-conformance`, and this is the exact limitation, measured:

```console
$ .venv/bin/python -m nti_conformance.cli --receipt reports/participant-evaluations/emilia/bundles/receipt-acceptance.json --public-key reports/participant-evaluations/emilia/bundles/keys/gate.pub
FAIL: nti.receipt.pq/5 decision=Allow
  integrity: PASS
  authority: FAIL
    FAIL the status records the authority revoked at 2027-02-10T10:15:00Z, at or before the receipt's own issued_at 2027-02-10T10:30:00Z (reason_code='revoked'): a decision that allowed the action cannot rest on a live authority, whatever the label says
EXIT=1
```

That is the receipt whose own `observed_status` says `reason_code: "revoked"`,
`revoked_at: "2027-02-10T10:15:00Z"`, while its `decision` is `Allow`. The released verifier
(0.5.1) returned PASS on it; the current tree returns FAIL because it now compares the decision
with the status the same signed body carries. The verifier still has **no input for an evaluation
instant** and no notion of a company rule, so the timestamp choice remains a policy-layer question.
The current verifier's answer is a contradiction inside one receipt, not the Case B answer.

So the FAIL in Case B comes from the policy layer applied to verified evidence, not from the
verifier. That layer is `evaluate.py` in this directory: a harness, written for this exercise,
whose rules are in `policy/`. It is not part of `nti-conformance` and it changes no NTI
semantics. Anyone re-deriving the Case B verdict would have to apply the same rule. `test_emilia.py`
asserts both the current verifier answer and the policy answer so they stay visible if either
changes.

The gap this leaves, stated plainly: NTI as released gives a receiver no way to say "evaluate
this authority at instant T" inside the verifier. That is a design question for the protocol
(an evaluation-instant input, or a policy document the verifier is given), not something this
exercise should fix by editing the verifier and calling it done.

## Reproducing the bundle

```console
$ .venv/bin/python reports/participant-evaluations/emilia/build.py --force
$ .venv/bin/python reports/participant-evaluations/emilia/build.py --variant missing-when --force
$ .venv/bin/python reports/participant-evaluations/emilia/build.py --variant control --force
$ .venv/bin/python reports/participant-evaluations/emilia/build.py --variant control-missing-when --force
```

Keys are generated per build and never written, so a rebuild produces different signatures and
the same verdicts. The committed artefacts are the ones the transcripts above were produced
from; `bundles/MANIFEST.sha256` pins them.

## Files

| Path | What it is |
| --- | --- |
| `build.py` | builds all four bundles; refuses to overwrite without `--force` |
| `evaluate.py` | conformance layer + policy layer; exit 0/1/2, usage 64 |
| `test_emilia.py` | 17 tests, including the control, the limitation above and the refusals |
| `policy/*.json` | the company rule, as explicit input |
| `bundles/` | complete evidence: applied `--force` on 2026-12-24, ML-DSA-87 keys `keys/*.pub` |
| `bundles-missing-when/` | same case, withdrawal time dropped |
| `bundles-control/` | fixed signing/withdrawal, supplier acceptance records at 10:00 and 10:30 |
| `bundles-control-missing-when/` | the control with the withdrawal time dropped |
| `transcripts/*.txt` | the runs above, verbatim and replayed by `test_emilia.py` |
