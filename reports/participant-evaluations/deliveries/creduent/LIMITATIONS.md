# Limitations and known incompatibilities

## Not fixed, and not ours to fix

1. **One verifier for the RFC 8785 profile.** The matrix says so itself. Agreement between our
   Python and TypeScript implementations is not available for this profile, because the profile is
   implemented once, in `nti_conformance.jcs`. The `jcs` package is used as an oracle in tests,
   which catches a coding error, not a shared misreading of the number rule.
2. **NTI's receipts still use sorted-keys JSON** under `nti.receipt.pq/*`, and will continue to.
   Changing the canonicalisation of existing receipt schemas would invalidate every signature
   already made. The RFC 8785 rule exists as a separate, declared profile
   (`demo-rfc8785-ed25519`) for exactly this reason.

## Not tested

3. **A real Creduent document.** No SDK, no signed `creduent.json`, no registry interaction.
4. **DNS binding.** NTI does not resolve `_creduent.{domain}` and will not: verification is a pure
   function of bytes. The resolution belongs in the caller.
5. **RFC 9421.** Not implemented anywhere in this repository. `MAPPING.md` §3.2 says where it
   composes and where it does not.
6. **Replay.** NTI receipts carry no nonce and no freshness field, so a replayed receipt verifies.
   Detecting replay is a receiver-side store keyed on `receipt_id`, and is unspecified.
7. **Three-way test with VAID.** Neither SDK is present here.

## Non-claims

- Not an endorsement, not adoption, not certification.
- No claim that Creduent's implementation is correct or incorrect. We never ran it.
- No claim that the RFC 8785 rule is now correct in every corner. It is checked against one oracle
  over the vectors in `interop/jcs-vectors/`, which is more than a reading and less than a proof.
