# Adoption plan: ship into the places people already search

The goal is not to convince anyone. It is to be installable from the surfaces
a platform team already uses, so the first contact is `docker pull` or
`uses:`, not a cold email.

## The one thing NTI has that others do not

Signed, verifiable receipts for agent actions. Not "guardrails", not "prompts" —
a capability token, a policy decision, and a post-quantum signature over both,
that a third party can check without trusting the agent or the vendor. That is
audit evidence. Every surface below exists to put that artifact one command
away from someone who needs it.

## Surfaces, ranked by return on effort

All five are self-serve. None requires a founder, a partnership, or an approval
queue.

| Surface | How discovery happens | Effort | Status |
|---|---|---|---|
| **GitHub Marketplace action** | Teams already search "agent security" in Marketplace and inside Actions autocomplete | Low: `nti-scan-action` already has `action.yml`; needs a release tag and the "Publish to Marketplace" checkbox | Ready to list |
| **Container image (GHCR)** | `docker pull`, Kubernetes manifests, Compose files, devcontainers | Medium: needs a `Dockerfile` + a publish job on release | Not built |
| **PyPI + crates.io** | `pip install` / `cargo add` — the default discovery path for both ecosystems | Low: already publishing; metadata fixed in 0.4.3 | Live |
| **Artifact Hub (Helm chart)** | The first place a platform engineer looks for anything that runs in Kubernetes | Medium: chart + `Chart.yaml` + repo registration | Not built |
| **Framework integration docs** | Users of LangChain/CrewAI/AutoGen/OpenHands read their integration pages, not ours | Low: wrappers exist; needs listing PRs upstream | Partly done |

Two more worth doing once the five above are live: an **MCP server** wrapping
the verifier (npm/PyPI, self-serve, currently the fastest-moving surface), and
an **OpenTelemetry processor** so decisions land in existing traces — the
`integrations/otel-python` package is the start of that.

## The three artifacts to build first

1. **`ghcr.io/abisheakp197/nti-verify`** — a small image with the Python
   bindings and a CLI. `docker run --rm ghcr.io/... demo` prints an allow, a
   deny, and a verified receipt. This is the 60-second proof; everything else
   is documentation.
2. **Marketplace-listed action** — fails a pull request when an agent's action
   is not covered by a token. That is the first place NTI shows up inside a
   company's existing CI, with no procurement.
3. **Helm chart on Artifact Hub** — `helm install nti oci://ghcr.io/...` for the
   sidecar deployment. This is the enterprise path that needs no sales call.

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
| 1 | 0.4.3 with corrected metadata; Marketplace listing for `nti-scan-action` | `pip install` shows the real homepage; action appears in Marketplace search |
| 2 | `nti-verify` image on GHCR, published by the release workflow | `docker run --rm ghcr.io/abisheakp197/nti-verify demo` works on a clean machine |
| 3 | Helm chart + Artifact Hub registration | chart installs into a kind cluster in under 5 minutes |
| 4 | MCP verifier server on PyPI; integration listing PRs | one external install per week from a non-maintainer |

## What to stop doing

- **Nineteen repositories dilute the signal.** A reviewer opening an org with 19
  repos, most of them templates, reads "unfinished". Four public surfaces carry
  the product: core, spec site, action, one demo. Archive or make private the
  rest, or at minimum stop listing them.
- **No more cold outreach documents.** `DISCOVERY_PLAYBOOK.md` is a list of
  places to ask permission. The artifacts above are the same effort and do not
  depend on anyone replying.
- **Do not chase scorecard points that need a second human.** Branch protection
  and a second reviewer matter, but they do not move adoption. Ship the
  installable thing first.

## Measure

Count installs that are not yours: PyPI download stats, GHCR pull counts, action
runs from repositories you do not own, chart downloads on Artifact Hub. Those
four numbers are the adoption metric. Stars and press are not.
