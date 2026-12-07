# AMEP interoperability case set

Four NTI receipts, the public keys that verify them, and the exact commands to
check them. Produced for the exchange proposed in the AMEP repository: two
independent formats, the same four questions, a dated public record of where
they agree.

Schema `nti.receipt.pq/3`. Signatures are ML-DSA-87 (FIPS 204), public key 2592
bytes, signature 4627 bytes.

## What each receipt demonstrates

| File | Verdict | Grant status | Check attempted | `status_source` |
|---|---|---|---|---|
| `receipts/receipt-revoked.json` | Deny | `revoked` | yes | `policy_constant` |
| `receipts/receipt-unknown.json` | Deny | `null` | yes | `none` |
| `receipts/receipt-never-attempted.json` | Deny | `null` | no | `not_attempted` |
| `receipts/receipt-same-operator.json` | Allow | `active` | yes | `policy_constant` |

The first three exist because a verdict alone cannot show whether a check took
place: *revoked*, *unknown* and *never checked* are three different facts that
can produce the same refusal. NTI records the difference in
`diagnostics.chain.links[]`, which is inside the signed body, so the
distinction cannot be added or removed after signing.

`status_source` says where the answer came from, not merely that something was
evaluated:

- `policy_constant` — the site registered the status it knows;
- `none` — a check ran and had nothing to consult, so the answer was unknown;
- `not_attempted` — no check was made;
- `assumption` — reserved for the deployment's explicit
  `ADC_NTI_ASSUME_PARENT_ACTIVE` shortcut;
- `revocation_service` — reserved for a wired status source, and not emitted by
  the current engine.

## The same-operator case

`receipt-same-operator.json` is the one AMEP asked for: a sound step, allowed,
signed by a sidecar running under the *same operator* as the agent. The
relationship is inside the signed leaves, not in a comment:

```json
"operator": "org:example-lab",
"signer": {"operator": "org:example-lab", "role": "sidecar"}
```

In the other three, `signer.operator` is `org:external-assessor`, so a mapping
can compare the two. NTI does not itself judge whether same-operator signing is
sufficient; it records the fact so a verifier can apply its own rule.

## Verify

Independent implementation, installed from PyPI:

```bash
pip install nti-conformance
nti-conformance --receipt receipts/receipt-revoked.json --public-key keys/receipt-revoked.pub
```

Exit `0` means an implementation the issuer did not supply verified the
signature. `1` means it did not. `2` means the arguments were wrong.

Against this repository's own verifier:

```bash
python - <<'PY'
import json, pathlib, sys
sys.path.insert(0, "integrations/agentic-datacenter")
import nti_receipt, ube_foundation
root = pathlib.Path("interop/amep")
for r in sorted((root / "receipts").glob("*.json")):
    key = (root / "keys" / (r.stem + ".pub")).read_text().strip()
    print(r.name, nti_receipt.verify(json.loads(r.read_text()),
          ube_foundation.PqcVerifier.from_public_key_hex(key)) or "valid")
PY
```

## Results observed when this set was produced

- repository verifier: 4 of 4 valid
- `nti-conformance` 0.1.1 from PyPI: 4 of 4 verified, exit 0
- one receipt edited after signing (`Allow` flipped to `Deny`, status flipped to
  `revoked`): rejected, exit 1

## Honesty about origin

These receipts were built with the same builder the gate uses
(`integrations/agentic-datacenter/nti_receipt.py`, function `build`), but they
are **synthetic**: not captured from a live deployment, and their keys are test
keys generated for this exchange. They are sufficient to test whether two
implementations read the same fields the same way. They are not evidence that
any real system made these decisions.

Regenerate with `python interop/amep/generate.py` from the repository root.
`generate.py` is deterministic in structure but not in key material: rerunning
it produces new keys and new signatures, so the files here are the record.

## Files

```
interop/amep/
├── generate.py          builds the four receipts and their keys
├── manifest.json        machine-readable summary of the cases
├── MANIFEST.sha256      digests of every file in this directory
├── receipts/*.json      the four receipts
└── keys/*.pub           public keys as hex text
```
