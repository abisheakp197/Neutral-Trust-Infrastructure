# Limitations and nonclaims

## The `uibc-core` side was not run

No `uibc-core` bundle is in this package, and no command here invokes it. The
package is the NTI half of the reciprocal exchange. It cannot say whether
`uibc-core` accepts, rejects, or distinguishes any of these variants.

## The proof-order disagreement is not resolved

The NTI verifier rejects `[left, promoted]` because it requires the promoted
entry's value to equal the accumulator when it is read. A skip-anywhere reader
accepts the reversal because it does not impose that position check.

Both readings are defensible from different assumptions about the proof format.
The format does not require one canonical proof encoding. This package records
the difference; it does not change the schema or the verifier to settle it.

## OpenSSL dependency

`fixtures/verify_receipt.py` invokes the `openssl` CLI for ML-DSA-87 signature
verification. It requires OpenSSL 3.5 or newer. If the CLI is absent, the script
raises `FileNotFoundError` rather than returning a signature verdict. That is an
unhandled missing-tool condition, not a failed signature.

`fixtures/verify_signature_cryptography.py` checks the same 4,627-byte signature
through Python `cryptography` and passes. That helper is not a replacement for
the full verifier: it does not check the schema, payload binding, Merkle root or
proof. It shows that the signature bytes are not inherently OpenSSL-only; it
does not show that the VATE wrapper is portable.

## The receipt is validly signed but unbound by default

Without `--expect-payload-sha256`, `--expect-attempt-id` or
`--expect-operation`, the verifier reports:

```text
RESULT: receipt is internally consistent and signed, but NOT bound to any operation.
```

A validly signed receipt for a different attempt or operation passes the same
way. The variant table is about proof encodings, not about binding. Use an
`--expect-*` option for a binding decision.

## The embedded public key is self-asserted

The verifier uses the public key embedded in the receipt unless `--public-key`
is supplied. The receipt says "a key signed", not "the DID authorised this key".
Pin the key out of band for a real decision. The fixture is a test vector, not a
production trust record.

## VATE schema status

The VATE recovery fixture is a proposed joint test with VATE (Issue #64). The
schema and the NTI-to-VATE mapping are proposed, not agreed. This package does
not claim VATE adoption or endorsement.

## No TypeScript comparison

`nti-verify-ts` does not implement the VATE recovery schema. There is no
TypeScript command for this fixture. The Python and TypeScript verifiers can
both check the WIMSE shape, which is a different package.

## No independent validation

All runs in this package were performed by the NTI maintainer on the NTI working
tree. Xinghua has not run these commands as part of this package, and this
package does not claim that he agrees with the result.

No W3C, IETF, WIMSE, ISO, CEN or company approval is claimed.

## Generated variant bytes

`run_variants.py` reserializes JSON with `indent=1` and a trailing newline. The
`honest` variant therefore has different file bytes from the pinned receipt even
though its proof and root are identical. The pinned receipt hash refers to
`fixtures/nti_receipt.json`, not to `variants/honest.json`.
