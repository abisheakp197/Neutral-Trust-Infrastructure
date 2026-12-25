# What was requested

There is no written request from Firecrawl in this repository. `../../firecrawl/README.md` records
this explicitly: "there is no open thread with Firecrawl in this repository".

| Source | What it says |
| :--- | :--- |
| Laura (relayed, 2026-12-24) | forwarded NTI to the Firecrawl engineering team for review |
| `examples/firecrawl-evaluation/FIRECRAWL_ENGINEERING_REQUEST.md` | **our** request to them, written 2026-12-24 — not their request to us |
| This repository | no Firecrawl request, no Firecrawl signature, no Firecrawl reply |

The direction matters. A document titled "Request to the Firecrawl engineering team" is an ask we
made; nothing in this repository is an ask they made. If they have since written one, it is not
here and this package has not been built against it.

## What this package therefore does

It does not answer a request. It prepares what an engineer evaluating NTI independently would need,
and it says plainly which claims are ours:

| Item asked of us in the packing list | Where | Status |
| :--- | :--- | :--- |
| The existing evaluation package | `examples/firecrawl-evaluation/` | exists, unmodified except `LIMITATIONS.md` wording |
| Reproducible install and execution instructions | `RUN.md` | written and run here |
| Synthetic example bundle | `examples/firecrawl-evaluation/sample-bundle/` | exists, and is labelled `data origin : synthetic` by the verifier |
| Verification commands and expected results | `RUN.md`, `EXPECTED_RESULTS.md` | written and run here |
| Recorder workflow explanation | `EVIDENCE-KINDS.md` §1 | written |
| Provider-signing explanation | `EVIDENCE-KINDS.md` §2 | written; **not implemented** |
| Known limitations | `LIMITATIONS.md` | written |
| Recorder-signed vs provider-signed vs response bytes vs recorder claims | `EVIDENCE-KINDS.md` | written |

## What must not be inferred

Firecrawl has not integrated NTI, has not signed evidence with its own key, and has not been asked
for an endorsement. A synthetic example does not prove a live production integration, and this
package contains no synthetic example claiming to.
