# External interop bundles

Vectors received from, or exchanged with, an implementation outside this
repository. One directory per bundle, named `<author>-<yyyy-mm>/` after the person
who maintains the other implementation and the month the bundle was exchanged.

Each bundle carries:

| File | Purpose |
| --- | --- |
| `cases.json` | The expected-verdict table, per case: the verdict for each layer and the exit code. A verifier change has to be argued with this table, not around it. |
| `MANIFEST.sha256` | Digests of the bundle as exchanged, so a later edit to a receipt is visible. |
| `run_all.py` | Runs every case in the bundle against one verifier build and exits 1 if any verdict differs from `cases.json`. |

A bundle is copied, not regenerated, so its expected verdicts are fixed by the
receipts and not by the verifier that reads them. Where a bundle includes its own
generator, the receipts are checked against the manifest before the generator is
trusted.

## Bundles

| Bundle | Contents |
| --- | --- |
| [`njal-2026-12/`](njal-2026-12/) | Three revisions of the WIMSE projection, the runtime halt/resume and canonicalization sets, and eight receipts for the six scenarios in the JustTP composed-chain exchange. |

```console
pip install nti-conformance==0.5.0
./njal-2026-12/run_all.py "$(command -v nti-conformance)"
```
