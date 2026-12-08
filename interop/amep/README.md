# AMEP interoperability case set

Four NTI receipts, the public keys that verify them, and the exact commands to
check them. Produced for the exchange proposed in the AMEP repository: two
independent formats, the same four questions, a dated public record of where
they agree.

Schema `nti.receipt.pq/4`. Signatures are ML-DSA-87 (FIPS 204), public key 2592
bytes, signature 4627 bytes.

## The four cases

| File | `decision` | `observed_status.reported_mode` | `observed_status.reason_code` |
|---|---|---|---|
| `receipts/receipt-revoked.json` | `Deny` | `policy_constant` | `revoked` |
| `receipts/receipt-unknown.json` | `Deny` | `none` | `unknown` |
| `receipts/receipt-never-attempted.json` | `Deny` | `not_attempted` | `not_attempted` |
| `receipts/receipt-same-operator.json` | `Allow` | `policy_constant` | `active` |

The first three exist because a verdict alone cannot show whether a check took
place. *Revoked*, *unknown* and *never checked* are three different facts that
can produce the same refusal. The distinction lives in `observed_status`, which
is inside the signature, so it cannot be added or removed after signing.

`reported_mode` says how the status was obtained; `reason_code` says what came
back. `source_id` names where it came from, `response_digest` is the SHA-256 of
the canonical status response, and `revoked_at` is present only when something
was revoked.

| Case | `source_id` | `response_digest` | `revoked_at` |
|---|---|---|---|
| revoked | `policy:nti-interop` | set | `2026-12-07T08:55:00Z` |
| unknown | `null` | `null` | `null` |
| never attempted | `null` | `null` | `null` |
| same operator | `policy:nti-interop` | set | `null` |

## `decision` and `evidence_verdict` are different questions

`decision` is the enforcement outcome and is signed by the issuer: `Allow` or
`Deny`. `evidence_verdict` is what a verifier concludes after checking the
signature: `PASS`, `FAIL` or `INCONCLUSIVE`. It is never inside the receipt. An
executor reads `decision`; an auditor reads `evidence_verdict`.

`INCONCLUSIVE` is not a soft `FAIL`. It means the verifier could not reach a
finding — unknown schema, unimplemented algorithm, missing field.

## The same-operator case: a gap in the schema, stated plainly

`receipts/receipt-same-operator.json` is the case AMEP asked for: a sound step,
allowed, signed by a sidecar running under the same operator as the agent.

`nti.receipt.pq/4` **has no field for who operated the signer.** The relation
therefore is not inside the signature, and a third party holding only the
receipt cannot check it. It is recorded in `manifest.json` as
`signing_operator` next to `actor_operator`, and the two are equal only for this
case. That is a manifest-level fact, not a receipt-level one.

The fix is a field — `action.signer_id`, or an operator on the key record — and
that is a decision for the schema, not something this case set should invent.
Until then, treat the same-operator claim as unverified by this artifact.

## Verify

Independent implementation, installed from PyPI:

```bash
pip install "nti-conformance>=0.2.0"
nti-conformance --receipt receipts/receipt-revoked.json --public-key keys/receipt-revoked.pub
```

```
PASS: nti.receipt.pq/4 decision=Deny
```

Exit `0` means an implementation the issuer did not supply verified the
signature and recomputed the Merkle root. `1` means the evidence is false or
absent. `2` means the arguments were wrong.

Machine-readable:

```bash
nti-conformance --receipt receipts/receipt-revoked.json --public-key keys/receipt-revoked.pub --json
```

```json
{"schema": "nti.receipt.pq/4", "decision": "Deny", "evidence_verdict": "PASS", "failures": [], "undecidable": []}
```

Against this repository's own verifier:

```bash
python - <<'PY'
import json, pathlib, sys
sys.path.insert(0, "integrations/agentic-datacenter")
import nti_receipt, ube_foundation
root = pathlib.Path("interop/amep")
for r in sorted((root / "receipts").glob("*.json")):
    key = (root / "keys" / (r.stem + ".pub")).read_text().strip()
    verifier = ube_foundation.PqcVerifier.from_public_key_hex(key)
    receipt = json.loads(r.read_text())
    print(r.name, nti_receipt.verify(receipt, verifier) or "valid",
          nti_receipt.evidence_verdict(receipt, verifier))
PY
```

## Results observed when this set was produced

- repository verifier: 4 of 4 valid, `evidence_verdict` `PASS`
- `nti-conformance` 0.2.0 from PyPI: 4 of 4 `PASS`
- one receipt edited after signing (`Allow` flipped to `Deny`, `reason_code`
  flipped to `revoked`): `FAIL`, exit 1
- an unknown schema: `INCONCLUSIVE`, not `FAIL`

## A version of the core matters here

These receipts were signed with `ube-foundation` **0.5.0**. Version 0.4.x of the
core signs the pre-standardisation Dilithium variant: correct sizes, valid under
its own verifier, rejected by any FIPS 204 implementation. During this work a
venv resolved 0.4.2 by accident, produced four internally-valid receipts, and
every one was rejected by `dilithium-py`. If you reproduce this set, check the
version first:

```bash
python -c "import ube_foundation, importlib.metadata as m; print(m.version('ube-foundation'))"
```

## Honesty about origin

These receipts were built with the same builder the gate uses
(`integrations/agentic-datacenter/nti_receipt.py`, function `build_v4`), but they
are **synthetic**: not captured from a live deployment, and their keys are test
keys generated for this exchange. They are sufficient to test whether two
implementations read the same fields the same way. They are not evidence that
any real system made these decisions.

Regenerate with `python interop/amep/generate.py` from the repository root.
`receipt_id` is deterministic per case, but keys and signatures are not:
rerunning produces new keys, so the files here are the record.

## Files

```
interop/amep/
├── generate.py          builds the four receipts and their keys
├── manifest.json        case summary, including the operator fields /4 lacks
├── MANIFEST.sha256      digests of every file in this directory
├── receipts/*.json      the four receipts
└── keys/*.pub           public keys as hex text
```
