# Draft note to Allan — not sent

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-24. Nothing has been posted,
sent or agreed. No adoption or endorsement is claimed.*

Hi Allan,

Thanks for the reply and for offering to take part. A first bundle is ready on our side; it is
deliberately small, and it says what it does not prove.

What is in it:

- a VAID-shaped Ed25519 attestation and the exact bytes it signs;
- the same evidence under two NTI profiles — `nti.receipt.pq/4`, where Ed25519 is refused as
  `FAIL`, and `nti.receipt.ed25519/1`, where it verifies `PASS`;
- four of NTI's own `pq/7` delegation vectors, covering a narrowing chain and three broken ones,
  run through both the Python and TypeScript verifiers;
- `MAPPING.md`, which keeps identity, authorization and receipt verification separate, and
  `LIMITATIONS.md`, which names replay, VAID's chain and the hybrid as untested.

What would make the next exchange useful:

- a root badge and a two-hop chain that narrows, plus one widened child and one modified signature;
- one cross-organization revocation artifact and the instant it takes effect;
- the exact canonical bytes and canonicalisation rule for each signed object;
- your verifier command, version and expected result for each artifact;
- if the documented Ed25519 + ML-DSA path is implemented today, one sample of it. If it is still a
  design, that is useful to know and we will not treat it as testable code.

Two boundaries are worth stating before you run anything. NTI does not claim that a VAID badge has
been verified here: no VAID tooling was available to us, and the attestation is written to your
documented shape rather than produced by it. And NTI has no hybrid profile: your documented hybrid
is your artifact, not an NTI one, and this package neither runs nor evaluates it.

`FIRST-BUNDLE.md` has the artifact list, the commands already run, and the results in both
implementations. If a field or a command does not match what VAID expects, that mismatch is the
first finding rather than something to paper over.

Best,
Abisheak
