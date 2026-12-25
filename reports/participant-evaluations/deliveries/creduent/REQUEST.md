# What was requested

Restated 2026-12-24 from Kashish's email of that date and the earlier participant-evaluations
notes. Where the two differ, the email governs.

| # | Asked for | Status | Where |
| :--- | :--- | :--- | :--- |
| 1 | Reproducible fixtures | **Yes** — two vectors, deterministic key | `FIXTURES.md`, `RUN.md` |
| 2 | Canonicalisation comparison | **Yes** — measured against the `jcs` package, cross-checked against `rfc8785` | `EXPECTED_RESULTS.md` §1, §4 |
| 3 | Signature and delegation mapping | **Partly** — signature mapping is complete; delegation is Creduent's model against NTI `/7`'s chain, not tested against a Creduent chain | `MAPPING.md` §1–§2 |
| 4 | RFC 9421 boundary documentation | **Yes**, as a boundary, not an implementation: NTI does not process HTTP message signatures | `MAPPING.md` §3 |
| 5 | Cross-implementation tests with NTI and VAID | **Partly** — NTI yes; VAID is described but not run, since neither VAID nor Creduent tooling is installed here | `MAPPING.md` §4 |
| 6 | Replay and tamper testing | **Tamper yes** (one float, integral variants and the neutral matrix); **replay not built** | `LIMITATIONS.md` |
| 7 | Known incompatibilities | **Yes** | `LIMITATIONS.md` |
| 8 | Align test vectors and run verification on Creduent's side | **Interface prepared; nothing received yet** | `FIRST-BUNDLE.md` §2 |

## Kashish's email, 2026-12-24

He is joining from the Creduent side of the exercise
(`draft-kanojia-creduent-agent-uri-02`, `github.com/idevsec/creduent`). He describes the current
implementation as:

- DNS-bound `creduent://` agent identities;
- Ed25519 attestations;
- RFC 9421 HTTP message signatures.

He asks to test verification and delegation boundaries against **both** NTI (ML-DSA-87) and VAID
(Ed25519), for cross-implementation behaviour and replay/tamper detection, and offers to align test
vectors and run verification on Creduent's side.

## The earlier short form

> Your specification signs with Ed25519 over RFC 8785 bytes. A mapping and reciprocal tests,
> please — and a careful look at the canonicalisation question.

The adversarial framing in the packing list we were given — "do not describe sorted-key JSON as
RFC 8785 compliance unless verified against an actual RFC 8785 implementation" — is what
`EXPECTED_RESULTS.md` §1 and §4 are for. The oracles are the `jcs` package and Trail of Bits'
`rfc8785`, not our reading of the RFC.
