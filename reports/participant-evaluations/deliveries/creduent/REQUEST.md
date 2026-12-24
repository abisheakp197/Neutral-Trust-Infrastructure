# What was requested

Restated 2026-12-15. If Kashish's words differ from this, his words govern.

| # | Asked for | Status | Where |
| :--- | :--- | :--- | :--- |
| 1 | Reproducible fixtures | **Yes** — two vectors, deterministic key | `FIXTURES.md`, `RUN.md` |
| 2 | Canonicalisation comparison | **Yes** — measured against the `jcs` package as oracle | `EXPECTED_RESULTS.md` §1 |
| 3 | Signature and delegation mapping | **Partly** — signature mapping is complete; delegation is Creduent's model against NTI `/7`'s chain, not tested against a Creduent chain | `MAPPING.md` §1–§2 |
| 4 | RFC 9421 boundary documentation | **Yes**, as a boundary, not an implementation: NTI does not process HTTP message signatures | `MAPPING.md` §3 |
| 5 | Cross-implementation tests with NTI and VAID | **Partly** — NTI yes; VAID is described but not run, since neither VAID nor Creduent tooling is installed here | `MAPPING.md` §4 |
| 6 | Replay and tamper testing | **Tamper yes** (one float, integral variants and the neutral matrix); **replay not built** | `LIMITATIONS.md` |
| 7 | Known incompatibilities | **Yes** | `LIMITATIONS.md` |

## The original short form

> Your specification signs with Ed25519 over RFC 8785 bytes. A mapping and reciprocal tests,
> please — and a careful look at the canonicalisation question.

The adversarial framing in the packing list we were given — "do not describe sorted-key JSON as
RFC 8785 compliance unless verified against an actual RFC 8785 implementation" — is what
`EXPECTED_RESULTS.md` §1 is for. The oracle is the `jcs` package, not our reading of the RFC.
