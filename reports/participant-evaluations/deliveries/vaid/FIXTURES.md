# Fixtures

| File | What it is | Produced by |
| :--- | :--- | :--- |
| `../../vaid/vectors/ed25519-attestation.json` | A VAID-shaped attestation: subject, scope, parent scope, Ed25519 signature. **Not produced by VAID tooling**, and says so in its own `note` field | `../../vaid/ed25519_receipt.py` |
| `../../vaid/vectors/ed25519-attestation.canonical` | The exact bytes that were signed | same |
| `../../vaid/vectors/ed25519.pub` | The 32-byte Ed25519 public key, hex | same |
| `../../vaid/vectors/ed25519-receipt.json` | An NTI receipt carrying an Ed25519 signature under a schema that names `nti.receipt.pq/4` — the mixed case | same |
| `../../vaid/vectors/ed25519-receipt-classical-profile.json` | The same evidence under `nti.receipt.ed25519/1` | same |
| `../../vaid/ed25519_receipt.py` | The generator and the three measurements in one script | — |

The key pair is deterministic (seed `0x11` repeated), so re-running the script reproduces the same
key and the same vectors. That is deliberate: a participant can regenerate them.

```console
$ cd reports/participant-evaluations/deliveries/vaid
$ sha256sum -c MANIFEST.sha256
```

`MANIFEST.sha256` covers the four vectors and the canonical bytes. It does not cover the script,
because the script is the thing that produces them.

## What is *not* in here

No VAID badge, no VAID key, no `vaid-mint` output. Nothing signed by VAID. If you replace
`ed25519-attestation.json` with a real badge, the three measurements will run against it unchanged
provided the JSON shape matches — and if it does not, that mismatch is the finding.
