# Provenance of the REHT inputs

Fetched from `https://github.com/rrglab/heimel` at commit `2b8df37` (2026-12-23T12:11:39+01:00),
path prefix `conformance/nti-161/artifacts/`, on 2026-12-24T07:18:20Z. Byte for byte, no edits.

| File here | Source path in heimel | SHA-256 |
| --- | --- | --- |
| `njal-c1-mutated-after-signing.json` | `2026-12-18-reciprocal/` | `c415b4410c53896f3493573ff4f5c17675e1eba759356b3cb1f50c073a628e6c` |
| `njal-c2-signed-over-mutation.json` | `2026-12-18-reciprocal/` | `1285502d297e9ab7d6e99a03f116415aa97d12054c7458bf9bd7bac4907e704a` |
| `njal-c3-authorized-retry.json` | `2026-12-18-reciprocal/` | `3d6d35b7be8c3ff651e7f44c59a1d60fa6e5d5352789ba4022f90064743fb97b` |
| `reht-six-vectors.fixture.json` | `2026-12-18-reciprocal/` | `ac9e875603b03dc8eb675840b7ac16b3ceb88b9862a9d6dac274f742660e9116` |
| `results.json` | `2026-12-18-reciprocal/` | `2fa75c40f7a6983524b8cdcf43ffda81672630a0b313af53799bf40234da5935` |
| `observer/*.json` (four files) | `2026-12-22-observer-cases/` | see `sha256sum inputs/observer/*.json` |
| `njal-d-sealed-zero-arrivals.json`, `njal-e-no-observation.json` | this repository, `interop/external/njal-2026-12/vectors/receipts/` | `c8e705f2…` , `6c36523d…` |

Licensing: their documents are CC BY 4.0 and fixtures and transcripts CC0 (see
`LICENSING.md` in their repository). The receipts in `2026-12-18-reciprocal/` were written on
the NTI side for their scenarios — `interop/external/njal-2026-12/vectors/build_receipts.py`
regenerates them — so they are NTI artefacts under the Community Specification License 1.0,
vendored here to keep the comparison against one set of bytes.

The verification key is this repository's own:
`interop/external/njal-2026-12/vectors/keys/NJAL-EX-01.pub`, key id
`sha256:e71534d48cbeca4d2ae1eb6ea685d43d6633cf96ba80dfe48025359aab652124`, which matches the
`signing_key_id` of every receipt used here.

`generated/` is produced by `run_matrix.py`: `no-payload-hash.json` (valid signature, no
`action.payload_hash`) and `no-payload-hash.pub`. Its private key is not kept. Regenerate by
deleting the two files and re-running the script.
