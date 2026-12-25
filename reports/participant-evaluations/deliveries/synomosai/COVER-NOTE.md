# Draft note to Xinghua — not sent

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-24. Nothing has been posted,
sent or agreed. No adoption, certification or resolution is claimed.*

Xinghua,

Thank you for evaluating the receipt rather than the description of it. The pinned file in this tree
hashes to `e0e385b84e5cace66ec63c55377e18b989e79cddc850ab168cc017072a2b5aef`, 22,164 bytes, and
your five positive measurements reproduce here: payload `ed93f617…`, leaf `6de6bd8b…`, root
`b8eaad91…`, proof folds, and the 4,627-byte signature verifies.

On your three asks:

**1. Which layer accepts a correct and an incorrect artefact identically?**

For this fixture, the proof layer — `fold_proof` in
`conformance/vate-recovery/verify_receipt.py`. The shipped verifier accepts three byte-distinct
proofs for the same root:

- the published `[promoted=self, left]`;
- `[left]`, the standard RFC 6962 proof with the no-op promoted entry removed;
- `[promoted, promoted, left]`, with the no-op entry repeated.

All three fold to `b8eaad91…` and exit 0. The proof bytes are not a fingerprint of the proof.
One correction to your letter, measured here: this verifier **rejects** the reversed order
(`[left, promoted]`) because it requires a promoted sibling to equal the accumulator. Your
skip-anywhere verifier accepts the reverse. The disagreement between the two verifiers is real;
it is not that this verifier accepts the reverse.

**2. First target**

`fold_proof` for the VATE receipt. For the WIMSE inclusion-path shape, `verify_inclusion` in
`packages/nti-conformance/src/nti_conformance/canonical.py` and `verifyInclusion` in
`packages/nti-verify-ts/src/merkle.ts`. The proposed rule is in `LIMITATIONS.md`: one proof byte
form per root and index, or reject a promoted entry whose only effect is to advance unchanged.

**3. The OpenSSL finding**

Correct for this VATE wrapper. `verify_receipt.py` shells out to `openssl pkeyutl`; with no openssl
it raises `FileNotFoundError` before a verdict. The same 4,627 signature bytes verify through
`cryptography` 51.0.1 in `verify_vate_signature_cryptography.py`. That helper is a demonstration,
not a fallback wired into the verifier.

This is not a claim about the `nti-conformance` package: that uses `dilithium-py` for ML-DSA and
only imports `cryptography` for Ed25519. Both statements are true at once.

**The full exchange**

Yes. I will send one NTI receipt plus the VATE proof variants; you run `uibc-core` over them and
return its verdict vocabulary; I run this repository's verifier over one `uibc-core` bundle; we diff
the two tables on the same bytes. The fixture's shape is small enough to argue about precisely.

**On `uibc-core` 0.5.12**

I downloaded the sdist and ran the shipped-command gate:

```
python3 tools/shipped_commands_check.py --artifact .
artifact . (dir), 18 entries, 0 problems
verdict: PASS
```

The gate is green while its own manifest lists:

```
python -m check_lab_bundle.py <dir> <zip>
```

That command does not resolve: `-m` wants a module name, not a filename, and the CLI actually takes
a positional `bundle` plus `--dir` / `--archive`. The gate checks that `tools/check_lab_bundle.py`
exists and contains `ACCEPTABLE`; it does not check that the command runs. That is the same class
as the proof finding: a green instrument over an artefact that is not what it claims.

I did not run the `uibc-core` verifier or audit the rest of it.

The package is here:

https://github.com/abisheakp197/Neutral-Trust-Infrastructure/tree/main/reports/participant-evaluations/deliveries/synomosai

Nothing has been fixed in the specification or in `verify_receipt.py`; the VATE walkthrough records
the exact result and the nonclaims.

Best,
Abisheak
