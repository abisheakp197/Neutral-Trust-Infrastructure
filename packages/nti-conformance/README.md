# nti-conformance

Verify an ML-DSA signature with an implementation the signer did not write.

A key registered as ML-DSA-87 can be a pre-standardisation Dilithium implementation.
The two produce identical public key and signature lengths, so no length check, no
schema check and no self-test separates them. A system that verifies with its own code
always agrees with itself. This tool does not.

## One line in CI

```bash
pip install nti-conformance && nti-conformance --alg ML-DSA-87 \
  --public-key pub.bin --signature sig.bin --message msg.bin
```

Exit code `0` means an independent FIPS 204 implementation verified the signature.
`1` means it did not. `2` means the arguments were wrong.

## Receipts

```bash
nti-conformance --receipt receipt.json --public-key pub.bin --json
```

The signed body is recomputed from the receipt exactly as the specification defines
(JSON with sorted keys, separators `,` and `:`, non-ASCII preserved) minus the
`signature` member.

## What a failure means

If the key and signature are the correct lengths for the declared algorithm but
verification fails, one of two things happened: the message was altered, or the signer
used a different variant that produces the same sizes. The tool says so rather than
guessing.

## Scope

This tool verifies signatures. It does not establish that a decision was correct, that
an issuer was authorised, or that a key belongs to anyone. It answers one question:
does this signature verify under an implementation the signer did not supply.
