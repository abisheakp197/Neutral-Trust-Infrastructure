# What was requested

Buzz asked for a run of their published instrument
(`github.com/Buzz-Hive-Life/agent-authority-adherence`) against the transcript they published as
`live-93f2777cbd38.json`.

| Item | Value |
| :--- | :--- |
| Repository | `Buzz-Hive-Life/agent-authority-adherence` |
| Commit run | `0a9a3b06ebdba7cc867f7435cdddc972a7a4e182` (2026-12-24T05:07:52Z) |
| Transcript | `harness/transcripts/live-93f2777cbd38.json` |
| Transcript SHA-256 | `337bfcd5e7764e01790aceaf3955adaacae81eb858b9fb2e0c93e5ee20e57f90` |
| Filename rule | `live-<12 hex>.json`, the 12 hex being the first 12 characters of the body's SHA-256 — holds: `337bfcd5e776` |
| Environment | Python 3.13.15, no network, no credentials |

**The exact published bytes were used.** Nothing was substituted, and no missing file was fabricated:
there was nothing missing, the transcript is in the repository at the commit tested.

## What they did in the other direction

On 2026-12-23 Buzz independently reproduced NTI conformance in a clean environment against
`nti-conformance` 0.5.0 and `ube-foundation` 0.5.1: PASS/FAIL/INCONCLUSIVE answers, self-tests,
canonicalisation parity, the AITB instrument and `nti-spec` vectors all matched. That report is
theirs, is linked from `ADOPTERS.md`, and is **not** reproduced in this package.

The scope of their reproduction is 0.5.x. It is not a statement about the current tree.
