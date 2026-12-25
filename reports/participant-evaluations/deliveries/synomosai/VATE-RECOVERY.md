# VATE recovery receipt — what reproduces, and what does not

This is the exact fixture Xinghua Zhao evaluated on 2026-12-24, not a summary of it.

## Pinned bytes

| Item | Value |
| :--- | :--- |
| Path | `conformance/vate-recovery/nti_receipt.json` |
| Size | 22,164 bytes |
| SHA-256 | `e0e385b84e5cace66ec63c55377e18b989e79cddc850ab168cc017072a2b5aef` |
| Commit named in his report | `1ebd19874431f5e5ceb9f5b3a0306659645aa6e1` |
| Verifier | `conformance/vate-recovery/verify_receipt.py` |
| Signature | `ml-dsa-87`, 4,627 bytes |

The file in this working tree hashes to the same value he published. The local clone is shallow,
so `git show 1ebd198` is unavailable here; the byte hash is the pin used below.

## What reproduces

Run:

```console
$ .venv/bin/python conformance/vate-recovery/verify_receipt.py \
    conformance/vate-recovery/nti_receipt.json
```

Observed:

```
OK : action_payload_sha256 matches action_payload  ed93f6175b8d0430
OK : delegation_chain_root recomputed              b8eaad91f6911a30
OK : leaf_sha256 matches the record at leaf_index  index 2
OK : proof folds to merkle_proof.root_sha256       b8eaad91f6911a30
OK : proof root equals delegation_chain_root       b8eaad91f6911a30
OK : signature is tagged ML-DSA-87                 4627 bytes
OK : ML-DSA-87 signature verifies over the signing payload
RESULT: receipt is internally consistent and signed, but NOT bound to any operation.
```

The last line is deliberate: without `--expect-*` or `--strict`, the verifier does not bind the
receipt to an operation. It exits 0 for a validly signed receipt for any attempted operation.

The same signature verifies through `cryptography` 51.0.1:

```console
$ .venv/bin/python \
    reports/participant-evaluations/deliveries/synomosai/verify_vate_signature_cryptography.py \
    conformance/vate-recovery/nti_receipt.json
PASS: ML-DSA-87 signature verifies with MLDSA87PublicKey over 421 bytes
NOTE: the embedded public key is self-asserted; pin it out of band for a decision.
```

## D1 — one root, more than one accepted proof byte form

Run the variant matrix:

```console
$ .venv/bin/python \
    reports/participant-evaluations/deliveries/synomosai/vate_proof_variants.py
```

Observed on this tree:

| Variant | Folds to declared root | Verifier exit | Verdict |
| :--- | :--- | :--- | :--- |
| honest (`promoted=self`, `left`) | yes | 0 | accepted |
| standard RFC 6962 proof (`left` only) | yes | 0 | accepted |
| promoted entry repeated (`promoted`, `promoted`, `left`) | yes | 0 | accepted |
| siblings reversed (`left`, `promoted`) | no | 1 | rejected: promoted != accumulator |
| promoted treated as an ordinary left sibling | no | 1 | rejected |
| left dropped (only `promoted`) | no | 1 | rejected |
| promoted value forged | no | 1 | rejected: promoted != accumulator |

The first three rows are the finding. The shipped verifier accepts three byte-distinct proofs for
the same root. The published proof includes a no-op `promoted` entry whose hash is the leaf itself;
removing it leaves a standard one-sibling proof that also passes; duplicating it leaves another
proof that passes. The proof bytes are therefore not a fingerprint of the proof.

Two corrections to the letter, both measured:

- **Our verifier rejects the reversed order.** `fold_proof` requires a `promoted` sibling's hash to
  equal the accumulator at that point. Moving it after `left` makes that check fail. Xinghua's
  independent verifier skips a promoted entry wherever it appears, so it accepts the reversal.
  The disagreement between the two verifiers is real; the reversal is not accepted by this one.
- **The `promoted` entry is not merely "ignored".** Our verifier checks its value, then advances
  unchanged. That is why a forged promoted value is rejected, while a repeated correct one is
  accepted.

The remaining defect is still exact: the format and the verifier do not require one canonical proof
byte form. `[promoted, left]`, `[left]`, and `[promoted, promoted, left]` are all accepted. A
negative test that says "the reversed proof must fail" passes here, but it does not catch the
duplicate-promoted case, because the duplicate is not reversed.

The investigated function is `fold_proof` in
`conformance/vate-recovery/verify_receipt.py`. The WIMSE analogue is `verify_inclusion` in
`packages/nti-conformance/src/nti_conformance/canonical.py` and `verifyInclusion` in
`packages/nti-verify-ts/src/merkle.ts`.

Not fixed in this package. No specification text was changed. A fix would need either a canonical
proof encoding (one byte form per root and index) or a rule that rejects a `promoted` entry whose
only effect is to advance the accumulator unchanged, plus a negative vector that exercises it.

## D2 — the VATE verifier has one signature path, and it is the OpenSSL CLI

`conformance/vate-recovery/verify_receipt.py` calls:

```python
subprocess.run(["openssl", "pkeyutl", "-verify", ...])
```

With an empty `PATH`:

```console
$ PATH=/tmp/no-tools .venv/bin/python conformance/vate-recovery/verify_receipt.py \
    conformance/vate-recovery/nti_receipt.json
FileNotFoundError: [Errno 2] No such file or directory: 'openssl'
```

This is not a failed signature and not a clean "verifier absent" result. It is an unhandled
exception before the verifier returns a verdict. The same 4,627 signature bytes verify through
`cryptography` 51.0.1 with the helper above.

This finding is about the VATE recovery wrapper. It is **not** a claim about the
`nti-conformance` package: that package uses `dilithium-py` for ML-DSA and only imports
`cryptography` inside its Ed25519 branch. Both statements are true at once:
`nti-conformance` does not need OpenSSL 3.5; `conformance/vate-recovery/verify_receipt.py` does.

The VATE wrapper still has no library fallback. The helper is a delivery artefact, not a change to
the verifier, and it does not turn the wrapper into a two-path verifier.

## What this package does not answer

- Whether the DID in the receipt authorises the embedded public key. The receipt says that is
  unchecked, and this package did not check it.
- Whether the action took effect.
- Whether `uibc-core` accepts or rejects any of these variants. The reciprocal gate attempt is in
  `RECIPROCAL-uibc-core.md`; it is a gate finding, not a verifier run.
- Whether the specification will adopt a canonical proof rule. No specification change has been
  made or filed.
