# Adoption plan: ship into the places people already search

The goal is not to convince anyone. It is to be installable from the surfaces
a platform team already uses, so the first contact is `docker pull` or
`uses:`, not a cold email.

This file is the surface-by-surface plan. The stage model — discovery, independent
evaluation, first installation, independent verification, repeated use, organisational
adoption, ecosystem expansion, with the evidence required at each stage — is in
[docs/adoption-playbook.md](docs/adoption-playbook.md). Where the two disagree, the
playbook wins: a surface with installs and no evaluation is not adoption.

## The one thing NTI has that others do not

Signed, verifiable receipts for agent actions. Not "guardrails", not "prompts" —
a capability token, a policy decision, and a post-quantum signature over both,
that a third party can check without trusting the agent or the vendor. That is
audit evidence. Every surface below exists to put that artifact one command
away from someone who needs it.

## Surfaces, ranked by return on effort

All five are self-serve. None requires a founder, a partnership, or an approval
queue.

| Surface | How discovery happens | Effort | Status (2026-12-26) |
|---|---|---|---|
| **Container image (GHCR)** | `docker pull`, Kubernetes manifests, Compose files, devcontainers | done | **Live.** `ghcr.io/abisheakp197/nti-verify:latest` runs `verify.py demo`; the same image is an MCP server (`mcp_server.py`) |
| **OPA policy bundle (GHCR)** | stacks that already run OPA | done | **Live.** `ghcr.io/abisheakp197/nti-policy:latest`; decisions match `TrustEngine.evaluate()` |
| **PyPI** | `pip install` — the default discovery path | done, one gap | **Live, behind source.** `ube-foundation` 0.5.1; `nti-conformance` 0.5.1, while the source is 0.6.1 (issue 161) |
| **GitHub Marketplace action** | Teams search Marketplace and Actions autocomplete | release tag + listing checkbox | **Action in the repository; listing not verified.** Do not claim a listing until it is visible in Marketplace search |
| **Framework integration docs** | users of LangChain/CrewAI/AutoGen/OpenHands read their pages, not ours | listing PRs upstream | **Wrappers exist, by the same author.** No upstream listing, no independent user |
| **Artifact Hub (Helm chart)** | first place a platform engineer looks for anything in Kubernetes | chart + registration | **Not built** |
| **npm (`nti-verify`)** | TypeScript users | publish the tarball | **Not published.** `npm pack` produces one from source |

The MCP server is now inside the published image rather than a separate package, which makes it a
`docker run` away instead of an install away. An **OpenTelemetry processor** exists as
`integrations/otel-python`; it emits a tamper-evident JSONL chain, not a receipt.

## What is already shipped, and what is next

Shipped and verified on a clean machine:

1. **`ghcr.io/abisheakp197/nti-verify`** — prints an allow, a deny, an ML-DSA-87 verification, and
   serves the same policy over MCP. The 60-second proof.
2. **`ghcr.io/abisheakp197/nti-policy`** — an OPA bundle whose decisions match the engine.
3. **A source install that works from a clean clone** — `requirements/receipt-conformance.txt`, and
   the [first integration kit](docs/first-integration-kit.md) covering install, produce, verify and
   four failure modes.

Next, in the order that unblocks an external evaluator:

1. **Publish `nti-conformance` 0.6.1 to PyPI.** Until then every external evaluation installs from
   source, and issue 161 stays open.
2. **Marketplace listing** for the action, once the release tag exists and the listing is
   demonstrably visible.
3. **Helm chart on Artifact Hub** — the deployment path that needs no sales call.
4. **A packaging route for the "wrap a decision" integration**, which is currently copy-from-example.

## Who this reaches, and what they type

| Persona | What they search | What they install |
|---|---|---|
| AI platform engineer running agent fleets | "agent authorization", "policy engine for AI agents", "guardrails kubernetes" | Helm chart, container image |
| Security architect / compliance | "AI agent audit log", "EU AI Act evidence", "agent action attestation" | Receipt format, verify CLI |
| Framework user (LangChain, CrewAI, AutoGen, OpenHands) | "<framework> tool permission", "<framework> guardrail" | Wrapper package |
| Supply-chain engineer | "SBOM", "SLSA provenance", "sigstore" | Signed releases (already done) |
| MCP builder | "MCP server security" | MCP verifier server |

## 30-day sequence

| Week | Ship | Check |
|---|---|---|
| 1 | `nti-conformance` 0.6.1 on PyPI | `pip install nti-conformance` accepts `--expected-payload-hash` |
| 2 | Marketplace listing for the action | the action appears in Marketplace search, not only in the repository |
| 3 | Helm chart + Artifact Hub registration | chart installs into a kind cluster in under 5 minutes |
| 4 | integration listing PRs (frameworks), npm tarball for `nti-verify` | one install or one reproduction by someone other than the maintainer |

## What to stop doing

- **Repository sprawl dilutes the signal.** The organisation has 31 public
  repositories. A reviewer opening them reads "unfinished", whatever the code is
  worth. Four surfaces carry the product: this repository, the spec site, the
  published images, and one demonstration path. Archive or make private the rest,
  or at minimum stop linking them from the README.
- **No more cold outreach documents.** A list of places to ask permission is
  the same effort as shipping the artifacts above, and it depends on someone
  replying.
- **Do not chase scorecard points that need a second human.** Branch protection
  and a second reviewer matter, but they do not move adoption. Ship the
  installable thing first.

## Measure

Count installs that are not yours: PyPI download stats, GHCR pull counts, action
runs from repositories you do not own, chart downloads on Artifact Hub. Those
four numbers are install counts, not adoption: they say someone pulled the image,
not that anyone verified evidence in a workflow.

The adoption metrics that matter, with definitions and current values, are in
[docs/adoption-playbook.md §2](docs/adoption-playbook.md#2-metrics): time to first successful
installation, time to first integration, independently reproduced demonstrations, independent
implementations, actual organisational integrations, repeated workflow execution, and unresolved
interoperability issues. Stars and press are not on that list, and neither is a count of people who
said the project is interesting.
