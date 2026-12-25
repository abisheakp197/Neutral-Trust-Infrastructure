# Draft note to Kashish — not sent

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-24. Nothing has been posted,
sent or agreed. No adoption or endorsement is claimed.*

Hi Kashish,

Thanks for joining from the Creduent side. The NTI half of the first vector exchange is ready, and
it is deliberately explicit about what it does not prove.

The package contains:

- two Creduent-shaped vectors, one integral and one with `"protocol_version": 2.0`;
- the canonical bytes from NTI's sorted-keys form and from RFC 8785, with the cases where they
  differ named rather than smoothed over;
- the `demo-rfc8785-ed25519` profile and the neutral-matrix result: both vectors accept, with
  `gap: 1` because only one receipt verifier implements that profile;
- `MAPPING.md`, including the DNS-binding and RFC 9421 boundaries, and `LIMITATIONS.md`, including
  replay.

The important correction is already in the package: sorted-key JSON is not RFC 8785, and NTI does
not describe it as such. The RFC 8785 profile is separate. For `2.0`, JCS writes `2` and sorted
keys write `2.0`; a signature over one does not verify over the other. Our two vectors now use the
declared RFC 8785 profile.

What is not claimed: no Creduent SDK, signed `creduent.json`, DNS record or registry response was
available here, and no VAID tooling was run. DNS resolution stays in the caller. RFC 9421 remains a
separate transport signature, not an NTI receipt signature. Replay is not detected by the receipt.

For the return half, the useful minimum is: the spec/implementation commit, one real integral and
one real float `creduent.json` signed by Creduent, the exact signed bytes and JCS implementation
and version, the `creduent://` identity plus the TXT record and resolver output, one
attestation/revocation artifact with its effective time, and your expected result for each. If
there is a delegation chain or an RFC 9421 sample, include one narrow and one widened/modified case.

`FIRST-BUNDLE.md` lists the exact fields and the commands already run. If a field or command does
not match what Creduent emits, that mismatch is the first finding, not something to paper over.

Best,
Abisheak
