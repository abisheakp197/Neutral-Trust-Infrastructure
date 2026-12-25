# Fixtures

Source: `conformance/vate-recovery/` at commit
`6ef2155d59ed1d96e917b869b897fb171b67c89e`.

| Item | Value |
| :--- | :--- |
| Receipt path | `fixtures/nti_receipt.json` |
| Receipt size | 22,164 bytes |
| Receipt SHA-256 | `e0e385b84e5cace66ec63c55377e18b989e79cddc850ab168cc017072a2b5aef` |
| Receipt id | `rcpt-20261108-0064-a2b1` |
| Attempt id | `act-20261108-0064-0001` |
| Delegation root | `b8eaad91f6911a30629379018eae9dc7a0ab9121de0247f39cc8583be4d58efd` |
| Leaf index | `2` |
| Published proof positions | `promoted`, `left` |
| Signature | `ml-dsa-87`, 4,627 bytes |
| Verifier | `fixtures/verify_receipt.py` |
| Verifier SHA-256 | `602c83710d45cb6f90d2f9121e9363f288027aa72f455340cd0965183be1e4b8` |
| Optional signature helper | `fixtures/verify_signature_cryptography.py` |
| Signature helper SHA-256 | `29540e1ca797444f9ccf4f71393a97fb1afb5ee566751d32e9989ef7bb5de6d2` |

The signature helper is a copy of the existing SynomosAI delivery helper. It is
not a replacement for `verify_receipt.py`; it checks the same signature through
Python `cryptography` and prints the same self-asserted-key warning.

## Variants

`run_variants.py` writes each variant to `variants/` and records the hash in
`results/variants.json`.

| Variant | File | SHA-256 | Folds to root | Exit | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| honest | `variants/honest.json` | `670e91fe260196dcdbeec2d11de6d290ade35e904b9f08cd478ece9d737d53e4` | yes | 0 | PASS |
| standard proof | `variants/standard-proof.json` | `1a2b8c74efbf7fd68173a2bac3094b24cf1cc5d2ca2135c919051340aea793e6` | yes | 0 | PASS |
| promoted repeated | `variants/promoted-repeated.json` | `def4fc2db790353c58eaa40b3b97990789a96bf29dbd645aed08e7735c2b78b5` | yes | 0 | PASS |
| siblings reversed | `variants/siblings-reversed.json` | `e19e2ad81d0e0def81301a5c8cd9fbf779e2a7c742d71c439d3bd46dd53db663` | no | 1 | FAIL |
| promoted as ordinary left | `variants/promoted-as-ordinary-left.json` | `6cca4035ad72c4e5360302785117a7b5b522314d83cf6dc5223916381fbc17d3` | no | 1 | FAIL |
| left dropped | `variants/left-dropped.json` | `3bb986df38b664f9adb1057656045b0e69a62f00cdac66937e8c2bcc7918663d` | no | 1 | FAIL |
| promoted value forged | `variants/promoted-value-forged.json` | `0ff5df6ccc3dcaa9ea475385d8c87b31705e80b7801097bc5eab6268722570a5` | no | 1 | FAIL |

`honest.json` is the same proof as the pinned receipt, reserialized by
`run_variants.py` with `indent=1` and a trailing newline. It is not byte-identical
to `fixtures/nti_receipt.json`; the proof member and root are identical.

## What is not a fixture

`uibc-core` is not in this package. No file here was produced by it, and no
command in this package invokes it.
