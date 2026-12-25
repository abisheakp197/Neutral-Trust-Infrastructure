# Fixtures and exact input bytes

All inputs are copied from the NTI repository at commit
`b186f60f1e77e57d39c926bc16c52e151f4d9cff`, which contains the A2/A7 freshness
fix and the regenerated v7 vectors. The copies are byte-identical to the source
files at that commit. The source path is listed so a reader can compare them with
`diff` or `git show`.

`MANIFEST.sha256` covers every file in this package except itself.

## WIMSE v3 baseline

Source: `interop/wimse-v3/`.

| Case | Receipt | Receipt SHA-256 | Other inputs |
| :--- | :--- | :--- | :--- |
| W1 | `receipts/receipt-v3-clean.json` | `bb27936633fdaecaee86b7183c5717b0146909e421b2b8db0d024616e7033235` | `keys/WIMSE-V3-EX-01.pub`, `policy/trust-store.json`, `state/state-empty.json` |
| W2 | `receipts/receipt-v3-clean.json` | `bb27936633fdaecaee86b7183c5717b0146909e421b2b8db0d024616e7033235` | same key and policy, `state/state-duplicate.json` |
| W3 | `receipts/receipt-v3-clean.json` | `bb27936633fdaecaee86b7183c5717b0146909e421b2b8db0d024616e7033235` | same key and policy, `state/state-conflict.json` |
| W4 | `receipts/receipt-v3-bad-inclusion.json` | `e088d5e5e4d2d59ecbf4d9f259826eea45b3d392b7c4f5d84b2a92231b05e326` | `keys/WIMSE-V3-EX-01.pub`, `policy/trust-store.json`, `state/state-empty.json` |
| W5 | `receipts/receipt-v3-no-anchor.json` | `4e99c87f0a8faa5e803642580ff77e86452442cb26a46f7405f84a9fae2c1f7d` | `keys/WIMSE-V3-EX-01.pub`, `policy/trust-store.json`; no anchor state |

Other pinned WIMSE files:

| File | SHA-256 |
| :--- | :--- |
| `WIMSE-V3-EX-01.pub` | `6785a4e9dd5a97b1e61a7e8486b75661398b7515a364bf4419d4050fbd924776` |
| `trust-store.json` | `80e7fc2ec201ec1000695c30be11359fa52adcf29a741b3f77a8f9441c5b5108` |
| `state-empty.json` | `94245cf9951d23fa2c260c6ab267deb47ff11d138e3dfe3c5d7f43e8c38c4f55` |
| `state-duplicate.json` | `9ca366f22b7c9a9d00fb3dca12ed1aef3148a65e926ee82ef6857291b8816e9b` |
| `state-conflict.json` | `a65671467b9cca26b45081a0d6dabf5248ff9fc7b6319fd34be401ccc970ec7b` |

## Authorization v7 cases

Source: `interop/authorization-v7-vectors/`. Each copied case directory carries
the same files as the source case: `receipt.json`, `receipt.pub`, `gate.pub`,
`keyring.json`, `policy.json`, `admission.json`, the `authority-state` files,
`expected.json` and `why.txt`.

| Case | Source directory | Receipt SHA-256 | Receiver state supplied |
| :--- | :--- | :--- | :--- |
| A0 | `01-established` | `358cb3de5a96bd319e5c0c26daebf685d80dbdb9b759abbbf5b1e8cfb284b2b8` | `authority-state.json` (no revocation, `next_update` 19:00) |
| A1 | `29-revocation-after-issuance` | `a709511b7a8bc952d6b73f0b6ba662707deb101020308b461e0d3cd899f9ff9d` | `authority-state.json` (records revocation) |
| A2 | `29-revocation-after-issuance` | `a709511b7a8bc952d6b73f0b6ba662707deb101020308b461e0d3cd899f9ff9d` | `authority-state-referenced.json` (copy of `31-two-statements-latest-wins/authority-state-0.json`, the historical statement the grant names, no `next_update`) |
| A3 | `06-delegation-outlives-parent` | `33a186211f6cfbb5731dcc9502ddf5f9cdc4b4722f0c52bb2791b3a9daae365f` | `authority-state.json` |
| A4 | `08-revoked-before-instant` | `acad64b08140e50bb233b04da752bdfb83b42c713ca26b3758df5079be6ca12b` | `authority-state.json` |
| A5 | `02-capability-outside-scope` | `0d0660d2c80efe8d057b51fb634e3d03a402f69530179203d5601fff511ad82e` | `authority-state.json` |
| A6 | `10-revocation-evidence-missing` | `4755b5307dbcf1f18739c7cc2c03040483986b8e0e3f1ebc549f6fdf8ef9429a` | none |
| A7 | `31-two-statements-latest-wins` | `04e031c5b60e7f414f7d3630986c20d7d445aad61fda4a3e6bad9b5f59838e08` | `authority-state-0.json` only (no `next_update`) |
| A8 | `31-two-statements-latest-wins` | `04e031c5b60e7f414f7d3630986c20d7d445aad61fda4a3e6bad9b5f59838e08` | `authority-state-0.json` and `authority-state-1.json` |
| A9 | `01-established` | `358cb3de5a96bd319e5c0c26daebf685d80dbdb9b759abbbf5b1e8cfb284b2b8` | none; no keyring, policy or admission either |

Authority-state hashes:

| File | SHA-256 |
| :--- | :--- |
| `01-established/authority-state.json` | `4f2cbc21564cc5425efff6dd151e40c36919972a212a87b804cd875cac6ab06f` |
| `08-revoked-before-instant/authority-state.json` | `d5b0fcca3d74f4df7ff3bec8c6961a3ce4686f515ab76082d5ff2a8d6f1e5a01` |
| `29-revocation-after-issuance/authority-state.json` | `3fc99f1b959089006bee8bf36d289c98199873aec114d115bcfa3f0ebc726935` |
| `29-revocation-after-issuance/authority-state-referenced.json` | `110418820963bc57499171c9f189ec9f304a6dcd61ee121c423af390ffa40924` |
| `31-two-statements-latest-wins/authority-state-0.json` | `110418820963bc57499171c9f189ec9f304a6dcd61ee121c423af390ffa40924` |
| `31-two-statements-latest-wins/authority-state-1.json` | `754f8f439d5e62de4c3bdec5455681a327e41c047c503d911766329f0673087b` |

## Why the referenced statement matters

The receipt's `revocation_ref` is the canonical content hash of an
`nti.authority-state/1` document, not the SHA-256 of the JSON file on disk. For
the cases in the replay pair:

| Document | File SHA-256 | Canonical content hash (without `signature`) | Records |
| :--- | :--- | :--- | :--- |
| `01-established/authority-state.json` (A0) | `4f2cbc21564cc5425efff6dd151e40c36919972a212a87b804cd875cac6ab06f` | `sha256:fd27628eaa149f91d394021061e62b5daa55a7a77d3c75f8f4eb4a557c6d75b1` | no revocation; `next_update` 19:00 |
| `29-revocation-after-issuance/authority-state-referenced.json` (A2) | `110418820963bc57499171c9f189ec9f304a6dcd61ee121c423af390ffa40924` | `sha256:da0b28a2e8b826a2e513d1f49f15c53258758804db00fe5d46929c7d5bc85f25` | no revocation; no `next_update` |
| `29-revocation-after-issuance/authority-state.json` (A1) | `3fc99f1b959089006bee8bf36d289c98199873aec114d115bcfa3f0ebc726935` | `sha256:58d2d00eee721b0138281ff4ff4fd9e3647c6c01e299c4e95f0fc981bcf65c78` | revocation at 09:59:00 |
| `31-two-statements-latest-wins/authority-state-0.json` (A7) | `110418820963bc57499171c9f189ec9f304a6dcd61ee121c423af390ffa40924` | `sha256:da0b28a2e8b826a2e513d1f49f15c53258758804db00fe5d46929c7d5bc85f25` | no revocation; no `next_update` |
| `31-two-statements-latest-wins/authority-state-1.json` (A8) | `754f8f439d5e62de4c3bdec5455681a327e41c047c503d911766329f0673087b` | `sha256:efa489ea0d78ad8cee62cfbe45d7a63c6a17b1008315ddd89143c43f68f0f1a6` | revocation at 09:59:00 |

Both replay receipts name `sha256:da0b…` as `revocation_ref`. The A2/A7 input is
exactly that named statement. It records no revocation but carries no
`next_update`, so it is historical evidence: it can say a revocation had not
happened when it was written, not that none had happened by the evaluation
instant. The revocation statement is a different document; in A7 it is issued at
19:00, and it is not supplied. A2/A7 are therefore INCONCLUSIVE, not PASS.

## Why A2 and A7 share a receipt with another case


A1 and A2 use the same `29-revocation-after-issuance/receipt.json`. A7 and A8
use the same `31-two-statements-latest-wins/receipt.json`. Only the receiver's
authority-state input changes. That is deliberate: it shows that the verdict is
a statement about the bytes *plus* the receiver's current evidence, not a
property of the signed bytes alone.

## Append-only publication vectors

Source: `interop/authority-publication-vectors/`. These are not copied into this
package and not covered by this package's `MANIFEST.sha256`; the hashes below are
for the source tree. `endpoint-only` reuses `01-established` bytes;
`later-revocation` reuses `31-two-statements-latest-wins` receipt and statements.

| File | SHA-256 |
| :--- | :--- |
| `endpoint-only/receipt.json` | `358cb3de5a96bd319e5c0c26daebf685d80dbdb9b759abbbf5b1e8cfb284b2b8` |
| `endpoint-only/authority-state.json` | `4f2cbc21564cc5425efff6dd151e40c36919972a212a87b804cd875cac6ab06f` |
| `later-revocation/receipt.json` | `04e031c5b60e7f414f7d3630986c20d7d445aad61fda4a3e6bad9b5f59838e08` |
| `later-revocation/authority-state-0.json` | `110418820963bc57499171c9f189ec9f304a6dcd61ee121c423af390ffa40924` |
| `later-revocation/authority-state-1.json` | `754f8f439d5e62de4c3bdec5455681a327e41c047c503d911766329f0673087b` |
| `later-revocation/publication.pub` | `f02c85cb064f1cfef5d147e78b15bc59c3d6e0de3522196aeb5a35172d4aa705` |
| `later-revocation/publication.json` | `892cb02cc4c2a8c26467a2809bd52eb12d7bb6888ebf4ae8b0d29bbb0ae79c21` |
| `later-revocation/publication-no-previous.json` | `90dc8a8a1cea6cf765983b2b7cfcee34316d87d1a0cea774854f899fa198b6d6` |
| `later-revocation/publication-invalid.json` | `3db1d4c05699aede2202043935202db3f3b5a28359e64bce1accf3d767ebe2eb` |

The publication files are generated by
`tools/vectors/make_authority_publication_vectors.py`; the key is throwaway, as
with the rest of the v7 vectors, so a regenerated set has different publication
bytes and the same verdicts.

## Timeline cases 33–38

`33`–`37` copy `01-established` and add `--evaluate-at`; `38` copies `06-delegation-outlives-parent`. Their earlier companions are unchanged. The expected verdicts are in each `expected.json`; the important boundary is 33/34/35/36: 16:00:00 PASS, 16:00:01 FAIL.
