# Neutral Trust Infrastructure (NTI)

**NTI is an open-source federated trust and execution-evidence layer for AI agents, robots and
autonomous machines.** It produces portable, independently verifiable execution evidence, so an
organisation can hand another organisation a record of what an autonomous system did and the
receiver can check it without trusting the sender's infrastructure, code or database.

[![License](https://img.shields.io/github/license/abisheakp197/Neutral-Trust-Infrastructure)](LICENSE)
[![Spec License](https://img.shields.io/badge/Spec%20License-CSL%201.0-lightgrey)](LICENSE-SPEC)
[![Core build](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/actions/workflows/python-bindings.yml/badge.svg)](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/actions/workflows/python-bindings.yml)
[![PyPI](https://img.shields.io/pypi/v/ube-foundation)](https://pypi.org/project/ube-foundation/)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/abisheakp197/Neutral-Trust-Infrastructure/badge)](https://scorecard.dev/viewer/?uri=github.com/abisheakp197/Neutral-Trust-Infrastructure)
[![SLSA Level 1](https://img.shields.io/badge/SLSA-Level%201-blue)](RELEASE.md)
[![Signatures](https://img.shields.io/badge/signatures-ML--DSA--87%20%28FIPS%20204%29-purple)](https://abisheakp197.github.io/Neutral-Trust-Infrastructure/spec/)
[![Spec](https://img.shields.io/badge/spec-draft%20proposal-informational)](https://abisheakp197.github.io/Neutral-Trust-Infrastructure/spec/)
[![Verifier](https://img.shields.io/badge/verify-in%20your%20browser-success)](https://abisheakp197.github.io/Neutral-Trust-Infrastructure/verify/)

> **Status, read this first.** NTI is a draft protocol with a reference implementation. It is not a
> ratified standard, not certified, not approved by any regulator, and not represented as
> production-ready. No organisation is recorded as an adopter. See
> [Current limitations and adoption status](#12-current-limitations-and-adoption-status).
>
> Open Agent Audit lab onboarding is in progress at the Linux Foundation. It is not an approved
> lab. One evidence bundle is registered in a third-party SAG-CTR / SCITT ledger; registration is
> not approval, certification or validation of execution reality.

**New here?** [docs/first-integration-kit.md](docs/first-integration-kit.md) takes an engineer from
a clean machine to a verified receipt without talking to the maintainer. Ten minutes, no network
after installation.

---

## 1. The problem NTI addresses

An autonomous system acts, and another party has to accept that it acted. A supplier's agent
delivers 2400 units to a buyer's agent. A planner agent delegates a task to an executor agent run
by a different company. A compute provider bills a consumer for a job. In each case the party that
holds the record is the party that benefits from the record, and the party that needs the record
cannot see inside the other's systems.

Today this is settled with screenshots, exported logs, a shared SaaS dashboard, or a phone call.
Each of those asks the receiver to trust the producer's tooling, its retention policy, and its
willingness to keep an inconvenient row.

## 2. Why ordinary application logs may be insufficient for cross-organisational verification

Application logs are written for the operator who owns them. That is the right design for
debugging and the wrong shape for a counterparty:

- **The producer can rewrite them.** A row in someone else's database is a claim, not evidence. A
  log with no signature over the row cannot be distinguished from a log that was edited.
- **The format is local.** Two organisations rarely agree on field names, timestamps or what
  "delivered" means, so the receiver re-implements the producer's meaning and inherits its bugs.
- **The verifier is the producer's.** If the only tool that can read the record ships with the
  system that wrote it, the receiver is trusting the same code twice.
- **Integrity is confused with permission.** A log line proves something was recorded, not that
  anyone was allowed to do it. Most log formats have nowhere to put the authority.
- **Replay is unaddressed.** Delivering the same export twice is a normal thing to do by accident
  and a profitable thing to do on purpose, and a file format usually has no opinion about it.

NTI does not replace logs. It adds a small, signed, portable object that a log can emit, and a
verification path the receiver runs itself.

## 3. What NTI provides

An action produces an **`nti.receipt.pq/4` receipt**: an ML-DSA-87 (FIPS 204) signature over a
canonical JSON body whose Merkle root commits to four leaves — the action, the decision, the
observed status, and the receipt's own identity (`receipt_id`, `issued_at`). The `signing_key_id`
travels inside the signature; the interop profiles commit it into the root as a fifth slot.

| Piece | What it does | Where |
| :--- | :--- | :--- |
| Receipt `nti.receipt.pq/4` | signed, canonical, four-leaf root over one action | `integrations/agentic-datacenter/nti_receipt.py` |
| Later profiles `/5`, `/6`, `/7` | add an authority leaf, further authority detail, and a delegation-chain leaf | `packages/nti-conformance`, `docs/ADR-004-receipt-envelope-v4.md` |
| Bundle `nti.evidence.bundle/1` | receipt + named attachments + a content id over both | `packages/nti-three-domain/nti_domain/transport.py` |
| Verifier `nti-conformance` | separate implementation, offline, fail-closed, no shared signing code | `packages/nti-conformance` |
| Verdicts | `PASS` / `FAIL` / `INCONCLUSIVE` as exit codes `0` / `1` / `2` (`64` usage, `65` malformed) | `nti_conformance/cli.py` |
| Receiver layers | issuer trust, effect binding, authorization, delegation, observation, required evidence, replay | `packages/nti-three-domain` |
| Revocation-application record `nti.revocation.application/1` | the receiver's own signed statement of when it applied a revocation, so ordering is not read off the authority's clock | `packages/nti-conformance`, `packages/nti-verify-ts` |
| Interop profiles | `nti.wimse.interop/2` (five slots) and `/3` (six slots, anchored) | `interop/wimse-v2`, `interop/wimse-v3` |
| Key manifest | `nti.key-manifest/1`: identity binding, validity windows, revocation | `examples/firecrawl-evaluation/keyring.py` |
| Second verifier | TypeScript re-implementation of canonicalisation, Merkle and signature checks | `packages/nti-verify-ts` |

The verifier keeps layers apart on purpose. `integrity` and `issuer_trust` both failing are two
different operational problems — a broken producer versus an un-onboarded one — and collapsing
them into a single "invalid" loses the only information the operator needs.

## 4. What NTI does not prove

This list is the boundary of the design. If a use case needs more than this, NTI is the wrong tool
for it, and you should know that before integrating.

- **A valid signature proves the record was not altered, not that it is true.** A receipt proves
  representational integrity and observed decision/arrival binding. A producer that signs
  falsehoods produces a receipt that passes.
- **It does not prove authorisation.** `decision: Allow` means a gate allowed the call. Whether
  allowing it was correct, lawful or within someone's authority is a different question, answered —
  partially — by presenting signed authority evidence (`/5`, `/7`, or the action-authorisation
  document beside the receipt). With no authority presented, the verifier's authorization answer is
  `INCONCLUSIVE`, never `PASS`.
- **It is not legal or regulatory compliance.** No receipt, bundle, verdict or exit code here is
  legal advice, a compliance determination, a certification, or evidence of conformity with the
  EU AI Act or anything else.
- **It does not prevent prompt injection, model error or misuse.** Detecting those is a different
  layer. A receipt for a successful injection looks exactly like a receipt for a legitimate call.
- **It does not prove an effect happened in the world.** It proves who claimed what, under which
  permission, with what evidence. Only an independent observation from a second party moves a claim
  towards "observed", and even then that party can be wrong or dishonest.
- **It is not a trust anchor, a certificate authority, or a reputation service.** It gives a
  verifier something to check against keys the verifier pinned itself.
- **It does not make anything production-ready by itself.** The demonstrations are single-node
  reference implementations. See [§12](#12-current-limitations-and-adoption-status).

The long version is
[docs/blog/what-an-agent-receipt-does-not-prove.md](docs/blog/what-an-agent-receipt-does-not-prove.md).

The separations form a chain, and each link is checked on its own:

- **Integrity is not identity.** Intact bytes say which key signed; they do not say that key belongs
  to the party you meant. A receiver's `nti.trust.issuers/1` store is what turns a key into an
  accepted issuer, and an unknown key is a receiver refusal even when the signature is valid.
- **Identity is not authorisation.** A known signer may still lack the permission the receipt
  claims, which is why authority evidence is a separate layer and an absent authority answer is
  `INCONCLUSIVE`, never `PASS`.
- **Authorisation is not execution.** A permitted action can fail, be skipped, or be claimed without
  being performed; execution evidence is a separate question.
- **Execution evidence is not real-world truth.** A signed observation is still a claim by its
  observer, and a second party can be wrong or dishonest.
- **A verifier's verdict is not a receiver's reliance decision.** `PASS` answers "what do these
  bytes establish?"; `ACCEPT_EVIDENCE_ONLY`, `HOLD` or `REFUSE` answers "will this receiver rely on
  them, under its policy, now?". The two are recorded in separate blocks.

NTI supplies receipt and authority-evidence formats, receiver-pinned issuer resolution, delegation
and revocation checks, independently verifiable execution evidence, and a recorded receiver
reliance decision. It sits beside existing agent runtimes, identity providers, authorisation
engines, observability pipelines and operational controls; it does not replace them.

## 5. Three application domains

The same receipt and the same verifier carry all three. What differs is which receiver-side layers
a domain needs and what the authority document looks like. The three are kept distinct, and none of
them accepts another's evidence as satisfying its own requirement.

| Domain | Participants | Evidence producer | Evidence receiver | Added layers | Runnable demonstration |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Organisation to organisation** | buyer `org:beta`, supplier `org:alpha` | supplier's fulfilment host | buyer's acceptance process | `issuer_trust`, `effect_binding`, `observation`, `required_evidence`, `replay` | [examples/organization-evidence-exchange](examples/organization-evidence-exchange) |
| **Agent to agent** | planner agent, executor agent, human approver | executor agent | independent verifier for the delegating organisation | `delegation`, `delegation_scope`, `authorization` | [examples/agent-to-agent-delegation](examples/agent-to-agent-delegation) |
| **Machine to machine** | compute provider, independent meter, consumer | provider (receipt) and meter (observation) | consumer's reconciliation process | `effect_binding` by recomputation, `observation` with signature verification | [examples/machine-to-machine-reconciliation](examples/machine-to-machine-reconciliation) |

Each example README states its participants, trust boundary, expected `PASS` / `FAIL` /
`INCONCLUSIVE` outcomes, what the demonstration establishes, and what it does not.

## 6. Architecture overview

```
 producer                                                 receiver
 --------                                                 --------
 application calls a tool or a service
   |
   +-- optional: an authority document, signed by a person       (agent-to-agent domain)
   |
   +-- build_v4(action, decision, observed_status, signing_key)
   |     merkle root over 4 leaves, ML-DSA-87 signature
   |
   +-- bundle { receipt, attachments, provenance }
   |     bundle_id = sha256(canonical(receipt, attachments))
   |
   +--------------------- file / HTTPS / object store ---------------------> receiver
                                                                              |
                              own trust store (keys pinned out of band)  <---+
                              own expected effect (hashed by the receiver) <--+
                              own replay memory                            <--+
                                                                              |
                                                       nti-conformance (separate process,
                                                                       separate package)
                                                         integrity . authority . anchor . clearing
                                                                              |
                                                       receiver-side layers (nti-three-domain)
                                                         issuer_trust . effect_binding .
                                                         authorization . delegation .
                                                         delegation_scope . observation .
                                                         required_evidence . replay
                                                                              |
                                                          PASS / FAIL / INCONCLUSIVE
                                                                              |
                                                          the receiver's own decision
```

Two properties matter more than the diagram:

1. **The verifier is not the producer's.** `nti-conformance` is a separate package that shares no
   signing code with the producer, and `nti-three-domain` runs it as a separate process. Calling it
   in-process would make "independent verification" a claim about file layout rather than behaviour.
2. **Everything the verdict depends on belongs to the receiver.** Accepted issuers, required
   evidence, expected effect, replay policy and clock are receiver inputs. A producer that shapes
   its evidence to them is not producing evidence.

More detail: [docs/three-domain-architecture.md](docs/three-domain-architecture.md).

## 7. How verification works

`nti-conformance --receipt <file> --public-key <hex|file> [--json]` parses strictly (duplicate JSON
keys are a malformed document, not a verdict), recomputes canonical bytes and the Merkle root,
checks the signature against the key it was given, and reports layers:

| Layer | Question | Source |
| :--- | :--- | :--- |
| `integrity` | are these the bytes that were signed, and does the effect match one supplied? | `nti-conformance` |
| `authority` | does the status claim stand, with provenance and freshness? | `nti-conformance` |
| `anchor` | is this redemption in a log this deployment accepts? | `nti-conformance` (`--mode high-assurance`) |
| `clearing` | is this the only redemption of this token? | `nti-conformance` (`--mode high-assurance`) |
| `issuer_trust` | is this a party I accept, under a key valid at signing? | receiver |
| `effect_binding` | does the receipt commit to the effect that was authorised or ordered? | receiver |
| `authorization` | did an authority that predates the run permit this step? | receiver |
| `delegation`, `delegation_scope` | does the receipt execute *this* delegation, in scope and unexpired? | receiver |
| `observation` | did anyone other than the producer see the effect? | receiver |
| `required_evidence` | is the evidence the receiver's policy requires present? | receiver |
| `replay` | have I already acted on this receipt? | receiver |

The final verdict is one of three words, and a layer that did not answer is never reported as
passed:

| `final_verdict` | Meaning | Exit |
| :--- | :--- | :--- |
| `PASS` | every layer that applies answered, and none found a contradiction | 0 |
| `FAIL` | a layer established that the condition is absent | 1 |
| `INCONCLUSIVE` | a layer could not answer, including one that was never reached | 2 |

`NOT EVALUATED` is a *layer* state, never a fourth word in `final_verdict`. `reasons` says why the
answer is not a clean `PASS` and which repair it needs: `NOT_EVALUABLE` (the evidence needed to ask
is absent or could not be bound to this receipt, so supply it) or `STALE` (it was read and does not
describe the instant, so refresh it). Those are different repairs, and a gate that only sees one
word cannot tell them apart. A `FAIL` normally carries `reasons: []` because a finding speaks for
itself; it carries `NOT_EVALUABLE` too when a layer above it refused the document, so the report
shows both the contradiction and the question that was never put.

Four vocabularies are kept apart on purpose, because collapsing any two of them is how a refusal
turns into a pass:

| Vocabulary | Values | What it answers |
| :--- | :--- | :--- |
| overall verdict | `PASS`, `FAIL`, `INCONCLUSIVE` | what a gate should do with this evidence |
| layer state | `PASS`, `FAIL`, `INCONCLUSIVE`, `NOT EVALUATED` | what one layer could say, including "I was never asked" |
| dimension state | `established`, `contradicted`, `not_established`, `not_applicable` | what one named question in the `/7` rule set could say |
| reason code | `NOT_EVALUABLE`, `STALE` | which repair an answer that is not a clean `PASS` needs |

Malformed input is not a verdict: the tool exits `64`/`65` and says so, because a CI gate
that maps "I could not read this" to "the evidence is bad" will eventually turn a typo into a
finding.

Common outcomes, all reproducible in this repository:

| You see | Usually means |
| :--- | :--- |
| `FAIL` on `integrity` | the bytes changed after signing, or the effect is not the one supplied |
| `FAIL` on `issuer_trust` | a genuine signature from a party this trust store does not accept |
| `FAIL` on `replay` | this receiver already acted on this receipt |
| `INCONCLUSIVE` on `required_evidence` | nothing was contradicted; something is absent |
| `INCONCLUSIVE` on `authorization` | no authority was presented, so permission is unknown |
| `NOT EVALUATED` on `authority` | an earlier layer refused the document, so the status questions were never put |
| `INCONCLUSIVE` with `reasons: ["STALE"]` | the status read is outside the freshness window: ask the source again |
| `INCONCLUSIVE` with `reasons: ["NOT_EVALUABLE"]` | nothing to read, or nothing bound to this receipt: supply the evidence |
| `NOT APPLICABLE` on `authority` | the receipt asks no status question at all, so nothing was skipped; `PASS` would claim an answer nobody asked for |
| exit `65` | the bundle or receipt could not be parsed; not an adjudication |

## 8. Security and trust boundaries

1. **Keys arrive out of band.** Every trust store here is built from public keys in a directory. In
   a deployment this is a procurement and key-management problem, and it is the assumption
   everything else rests on.
2. **The receiver owns the policy.** A producer cannot see it and cannot satisfy it by assertion.
3. **Clocks are roughly right.** `issued_at`, `recorded_at` and freshness windows are compared; a
   wrong clock produces `INCONCLUSIVE`, not a pass.
4. **Private keys in the demonstrations are files with mode `0600`.** `FileKeyProvider` refuses
   anything wider. That is a seam for an HSM or KMS, not an HSM: a PKCS#11 path is tested against
   SoftHSM, not against hardware.
5. **Receiver state is single-node.** Replay memory is local SQLite or, if configured, PostgreSQL.
   Two receivers with two databases each accept the same receipt once; closing that needs a shared
   ordered log, and the append-only log in `nti_domain.log` detects divergence rather than healing
   it.
6. **TLS is pinned, not public.** The demonstration service uses a self-signed certificate the
   producer pins by delivery. There is no public key infrastructure here.
7. **An independent observation is still a third party's claim.** It is attributable, not true. The
   verifier can check the observer's own signed answer against the receipt rather than the issuer's
   account of it (`--status-evidence`), and it reports `NOT EVALUATED` when it never reached the
   question. What no verifier here can do is turn a correctly signed claim into a true one.

Threat model, with a named demonstration case per threat:
[docs/three-domain-threat-model.md](docs/three-domain-threat-model.md).

## 9. Reproducible quickstart

### Option A — one container, five lines of output

```bash
docker run --rm ghcr.io/abisheakp197/nti-verify:latest verify.py demo
```

```
allow  -> {'decision': 'Allow', 'reason': 'granted'}
deny   -> {'decision': 'Deny', 'reason': 'no cap'}
verify -> True
key id -> sha256:41db98…b5372
token  -> {"id":"tok-1", ... "token_version":1}
```

The same image is an MCP server (`mcp_server.py`, tools `authorize_action`, `grant_capability`,
`verify_signature`), and the policy it mirrors is published as an OPA bundle:

```bash
oras pull ghcr.io/abisheakp197/nti-policy:latest -o ./nti-policy
echo '{"actor":"agent_finance","capability":"transfer_funds","input":{"amount":500}}' > request.json
opa eval -d ./nti-policy -i request.json 'data.nti.decision'   # Allow / granted
```

Details and the deny cases: [deploy/README.md](deploy/README.md).

### Option B — Python, one package

```bash
pip install "ube-foundation>=0.5.0"
python -c "from ube_foundation import PqcKeyPair as K; k=K(); print(k.verify(b'hi', k.sign(b'hi')))"
```

A fuller 60-second script: [`ube-foundation/examples/quickstart.py`](ube-foundation/examples/quickstart.py).

### Option C — a receipt produced and verified on your machine

This is the path the [first integration kit](docs/first-integration-kit.md) uses. It needs no
container and no network after installation.

```bash
git clone https://github.com/abisheakp197/Neutral-Trust-Infrastructure
cd Neutral-Trust-Infrastructure
python -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/receipt-conformance.txt
.venv/bin/python -m pip install -e packages/nti-conformance -e packages/nti-three-domain
```

Install the verifier from this repository to pin the commit you are reading. `pip install
nti-conformance` gives `0.6.1` as well — published 2026-12-29 from the tag
`nti-conformance-v0.6.1` — but a wheel is a convenience, and the demonstrations below are the ones
in this checkout.

Run all three domains:

```bash
cd examples/organization-evidence-exchange && ../../.venv/bin/python demo.py && cd ../..
cd examples/agent-to-agent-delegation   && ../../.venv/bin/python demo.py && cd ../..
cd examples/machine-to-machine-reconciliation && ../../.venv/bin/python demo.py && cd ../..
```

Each demo ends with `all cases behaved as expected` and exits non-zero if any case disagrees with
its expected verdict. Expected outputs: [docs/three-domain-quickstart.md](docs/three-domain-quickstart.md).

Verify one receipt by hand, with the verifier alone:

```bash
cd examples/organization-evidence-exchange
../../.venv/bin/python -c "
import json
bundle = json.load(open('run/bundles/clean.json'))
json.dump(bundle['receipt'], open('/tmp/receipt.json', 'w'))"
../../.venv/bin/python -m nti_conformance.cli \
  --receipt /tmp/receipt.json --public-key "$(cat run/keys/org-alpha-2026.pub)"
```

```
PASS: nti.receipt.pq/4 decision=Allow
  integrity: PASS
  authority: PASS
  note authority PASS rests on status provenance the issuer wrote into the receipt. Those fields are root-bound, so they cannot be edited; they are still the issuer's account. Pass --status-evidence to require the status source's own signature
  authorized execution: not_established
    not_established signer_identity: no expected signer key id was supplied, and the receipt's own key id is a claim by the signer rather than an identity binding
    not_established expected_effect_match: the receipt carries no authority object, so nothing authoriser-bound names the effect that was approved
    not_established authority_validity: the receipt carries no authority object: nothing states who authorised the effect
  NOT-AN-AUTHORIZATION-CLAIM: the verdict above answers whether these bytes are intact and attributable. It does not answer whether the effect was authorised; the dimensions listed are what stands between this receipt and that claim.
  signer org:alpha (same operator as actor)
```

The `note` line is the one to read first: this receipt carries the issuer's account of
the status, not the status source's own signature. `--status-evidence` replaces the
account with a document the source signed; without it the layer reports what the
evidence actually is.

### Verify the published vectors

```bash
.venv/bin/python -m pytest packages/nti-conformance/tests -q      # 610 passed, 13 skipped
.venv/bin/python -m pytest tests/three-domain-interop -q           # 52 passed
PYTHONPATH=packages/nti-neutral .venv/bin/python -m pytest packages/nti-neutral/tests -q
.venv/bin/python interop/revocation-application/verify_cases.py --verifier both   # 11/11, both verifiers
.venv/bin/python interop/verifier-ordering/verify_cases.py --verifier both         # 17/17, both verifiers
.venv/bin/python interop/promptness/verify_cases.py --verifier both                # 25/25, both verifiers
```

Skipped tests state why they skipped (no SoftHSM, no PostgreSQL DSN, no Python verifier on `PATH`,
no `jcs` package, no Node dependencies for the second implementation — `npm ci --prefix
interop/second-implementation` turns the last five into passes).
A skip is not a satisfied requirement. Full numbers and the TypeScript suite: see the
[technical evaluation guide](docs/technical-evaluation-guide.md).

## 10. Integration options

| Route | What you add | Where it fits | Status |
| :--- | :--- | :--- | :--- |
| **Wrap a decision** | one call after your policy engine returns | any agent runtime with a tool gateway | reference code in `examples/*`, not packaged as a library |
| **MCP policy gate** | one entry in the MCP client config | Claude Desktop, Docker MCP Toolkit, any MCP client | `deploy/nti-proxy` and the published image; demonstrated in `examples/firecrawl-mcp-nti` |
| **OPA / Kyverno** | a bundle import | stacks that already run OPA | `ghcr.io/abisheakp197/nti-policy`; decisions match `TrustEngine.evaluate()` |
| **HTTPS exchange service** | a receiver process | replacing organisation-to-organisation file transfer | `nti_domain.service` / `.client`, self-signed TLS pinned by delivery |
| **OpenTelemetry** | one `install(provider)` call | teams that already emit spans for tool calls | `integrations/otel-python`, a tamper-evident JSONL chain, not a receipt |
| **in-toto / SCITT** | predicate mapping | supply-chain tooling | `docs/NTI-in-toto-Predicate.md`, mapping only; no SCITT submission |

MCP is one integration route here, not the product. The receipt format does not mention MCP, and a
deployment that never runs an MCP server can use it.

Step-by-step integration, including what the integrating application provides and what NTI returns:
[docs/integration-and-evaluation.md](docs/integration-and-evaluation.md).

## 11. External technical evaluations and interoperability evidence

Everything in this section is an artefact in this repository or a link to a public one. None of it
is an endorsement, a certification, or an adoption.

| Artefact | What it is | Where |
| :--- | :--- | :--- |
| Seven participant evaluation packages | One directory per external party that sent a technical question, with the request, fixtures, commands, expected results and a `LIMITATIONS.md`. Run by the maintainer; none was sent, and no participant has agreed with or adopted anything. | [reports/participant-evaluations/DELIVERY_READINESS.md](reports/participant-evaluations/DELIVERY_READINESS.md) |
| Findings and their fixes | Six findings from those evaluations (canonicalisation mislabelled as JCS, a self-contradicting status passing, Ed25519 receipts uncheckable, a bare `PASS` not labelling itself non-authorising, a lenient inclusion-proof reading, a wheel that did not match its tag), with what changed and what remains open. | [reports/STATUS.md](reports/STATUS.md) |
| Review vectors, 21 cases | One directory per case an intuitive verifier gets wrong: a receipt refused for the wrong reason, a revocation whose label contradicts its own timestamp and one that lands exactly on the boundary, a status read that is signed, bound and 3605s stale, a signed answer about a different receipt, an empty digest that binds nothing, a layer that never ran reported as `NOT EVALUATED`. Each case ships the receipt, the key, the expected layer verdicts and reason codes, and `verify_cases.py` reproduces the table without pytest. | [interop/review-2026-12](interop/review-2026-12) |
| Sealed-evidence matrix, 8 cases | What a valid signature does and does not let a receiver conclude: intact bytes with no key pinned, the same bytes with the key pinned, an edit after sealing, a required answer that is absent, a receipt signed by another key holder, the same receipt with the expected key pinned, no signature, and a receipt that declares its own `PASS`. `verify_cases.py` prints the verdict beside the `signer_identity` dimension; `receiver.py` turns the same reports into gate dispositions, resolves keys against an `nti.trust.issuers/1` store, bounds every `HOLD`, and can attest the decision with the receiver's key. Two cases read `PASS` and must still not be admitted. | [interop/uibc-eight](interop/uibc-eight) |
| Reciprocal vector bundle, 31 cases | An external party's cases across receipt revisions 1–3, run against one verifier build: 11 expected `PASS`, 9 `INCONCLUSIVE`, 11 `FAIL`; `run_all.py` exits non-zero on any difference. | [interop/external/njal-2026-12](interop/external/njal-2026-12) |
| Revocation-ordering vectors, 11 cases | One receipt under eleven receiver-side situations: a record applied before, at and after the instant, two records that disagree, no record, a record bound to another revocation, an edited record, an unsigned record, another verifier's record, an uncertainty window that spans the instant, and the same evidence under a receiver that requires established authorization. `verify_cases.py --verifier both` runs the Python and TypeScript verifiers and reports both, so a disagreement between them fails the run. Currently `11/11 as expected` in both. | [interop/revocation-application](interop/revocation-application) |
| Verifier-signed ordering vectors, 17 cases | The same receipt under seventeen situations where the question is *position*, not clock: a withdrawal committed before, after and at the instant of the decision, a claimed position with no commit, a commit for another record, position or verifier, a short quorum, an unknown replica, a tampered anchor, a forked history, a cross-epoch pair, no record at all, and a `/1` record that still answers from its own signed clock. `verify_cases.py --verifier both` fails the run if either implementation disagrees with the pinned answer or if the two disagree with each other. Currently `17/17 as expected` in both. | [interop/verifier-ordering](interop/verifier-ordering) |
| Promptness vectors, 25 cases | The question after *position*: how long did the verifier hold a revocation it had accepted before it applied it, against the bound the **receiver** set? A pair inside a 30 s bound, a pair exactly on it, an interval whose uncertainty straddles it, a pair that misses it, the same bytes under a 1 s bound, a missing receipt or application, an edit after signing, another verifier's receipt, a receipt for another withdrawal, a substituted authority timestamp, two withdrawals crossed, an application citing another receipt, two receipts that disagree about the time, an application committed before its receipt, a cross-epoch pair, a receipt from another log, a replica failover, a reboot between the two readings, a claimed position with no commit, a commit below quorum, a commit for the other event, a profile with no bound, and a `/2` application that cannot name a receipt or a clock. `verify_cases.py --verifier both` fails the run if either implementation disagrees with the pinned answer or if the two disagree with each other. Currently `25/25 as expected` in both. | [interop/promptness](interop/promptness) |
| Independent clean-environment reproduction | A third party re-ran `nti-conformance` 0.5.0 and `ube-foundation` 0.5.1 on their own machine and published the result, including a broken link they found. Reproduction, not endorsement. | [ADOPTERS.md](ADOPTERS.md) |
| Registered test case | One evidence bundle registered in a SAG-CTR / SCITT ledger on 2026-12-20 after a third-party risk assessment. | [interop/external/sag-ctr-2026-12](interop/external/sag-ctr-2026-12) |
| Firecrawl evaluation package | A caller-signed receipt bundle, a recorded run against the live API, a TypeScript cross-check, and an explicit statement that no provider signature exists anywhere in it. | [examples/firecrawl-evaluation](examples/firecrawl-evaluation) |
| Browser verifier | Verify a receipt with no installation. | <https://abisheakp197.github.io/Neutral-Trust-Infrastructure/verify/> |

What an external party did and did not do is recorded, including disagreements and open defects, in
[ADOPTERS.md](ADOPTERS.md) and [reports/STATUS.md](reports/STATUS.md).

## 12. Current limitations and adoption status

**Adoption.** No named organisational adopter. No production deployment is claimed. The wrappers in
sibling repositories (`langchain-nti`, `crewai-nti`, `autogen-nti`, `openhands-nti`) are by the same
author and are not independent integrations. Evaluations are not adoption; [ADOPTERS.md](ADOPTERS.md)
lists the six categories and the evidence behind each.

**Technical, in rough order of how much they matter:**

1. **One author.** The specification, both verifiers and every demonstration share an author. A
   second implementation written by the same person is weaker evidence than it looks.
2. **The base `/4` shape has no fully independent implementation.** `nti-verify-ts` agrees with the
   Python verifier on canonicalisation, Merkle roots and signatures, and it is by the same author.
3. **A `/4` receipt cannot carry its authority inside its signed body.** A verifier holding only a
   `/4` receipt can answer "intact", never "permitted". `/5` and `/7` add an authority leaf, and the
   TypeScript verifier does not handle `/5`/`/6`/`/7` yet.
4. **Authorisations in the agent domain are Ed25519.** Not post-quantum. Changing that is a profile
   decision for the rule this repository ports (ADR 0049), not something to invent here.
5. **Replay defence is single-node** unless a shared database is configured, and it depends on the
   receiver keeping its memory. There is no distributed log.
6. **Revocation is honoured but not distributed.** Nothing pushes an update to a trust store, so a
   stale store accepts what a current one would refuse.
7. **No HSM in the default path.** Private keys are files with mode `0600`; a PKCS#11 seam exists
   and is tested against SoftHSM, not against hardware.
8. **`pip install nti-conformance` gives the source's version.** `0.6.1` was published on
   2026-12-29 from tag `nti-conformance-v0.6.1`, with PyPI provenance, and carries the receiver
   layers described above. It was `0.5.1` until then, which is why the release record and the
   content digests are in [reports/releases/0.6.1.json](reports/releases/0.6.1.json).
9. **`nti-verify` is not on npm.** The TypeScript verifier is source-only; `npm pack` produces a
   working tarball.
10. **The specification is a draft** (`1.0.0-draft`) under public discussion in the W3C AI Agent
    Protocol Community Group. It is not ratified by any standards body.
11. **Selective disclosure is not implemented.** A receipt cannot be stripped down while keeping a
    verifiable binding to what was removed. The design constraint is written down in
    [the revision-2 plan](docs/nti-spec-revision-2-plan.md) §5 so it is not improvised later.
12. **The default authority answer rests on the issuer's own account.** A base receipt's status fields
    are root-bound and cannot be edited, but they are still the issuer's statement about what a status
    source said. The report names this (`authority_evidence: issuer_account`); a receiver that needs
    the source's own signature must ask for it (`--require-status-evidence`, or
    `status_evidence.require_source_signature` in its policy).

Gaps, per domain and per standard: [docs/three-domain-conformance-mapping.md](docs/three-domain-conformance-mapping.md).

## 13. Specification and documentation links

| Document | What it is |
| :--- | :--- |
| [First integration kit](docs/first-integration-kit.md) | **Start here.** Install, run, integrate, verify — one exercise, expected outputs, troubleshooting |
| [Implementation status (revision 1)](docs/implementation-status-revision-1.md) | What is implemented, what is not, and the command that checks the statement |
| [Authority model](docs/architecture-authority-model.md) | The layers, the five layer words, where each answer comes from, and where the verifier stops |
| [Invariants](docs/invariants.md) | Properties that must hold after any change, each with the test that fails when it does not |
| [Verification patterns](docs/verification-patterns.md) | Four patterns from self-verification to anchored evidence, with what each establishes |
| [Adopter readiness](docs/adopter-readiness.md) | One page: what is ready, what is not, what a day buys |
| [Organisation guide](docs/organization-adopter-guide.md) | For an architect deciding whether NTI fits a workflow they already have |
| [Adoption and privacy](docs/adoption-and-privacy.md) | What a receipt exposes, what retention means, and what NTI does not protect |
| [Evaluation package](docs/evaluation-package.md) | The pinned package an external evaluator can run without contacting the maintainer |
| [Specification revision 2 plan](docs/nti-spec-revision-2-plan.md) | Open findings, the authority evidence model, the six status states, and the questions for the spec maintainers |
| [Integration and evaluation guide](docs/integration-and-evaluation.md) | What your application provides, what NTI returns, trust configuration, replay, storage, limits |
| [Technical evaluation guide](docs/technical-evaluation-guide.md) | How an external team evaluates this repository and reports results |
| [Evaluator runner](tools/evaluator/README.md) | One command for manifests, fixtures, receiver decisions, attestation and reproduction |
| [Adoption playbook](docs/adoption-playbook.md) | The seven stages from discovery to ecosystem expansion, with the evidence required at each |
| [Quickstart](QUICKSTART.md) | The core runtime (`ube-foundation`) in Python and Rust |
| [Three-domain quickstart](docs/three-domain-quickstart.md) | All three demonstrations, with expected output |
| [Three-domain architecture](docs/three-domain-architecture.md) | The protocol as implemented, and where each boundary sits |
| [Machine-economy architecture](docs/machine-economy-architecture.md) | Capability map, the inference chain, and what NTI does not provide |
| [Threat model](docs/three-domain-threat-model.md) | Per-threat mechanism, demonstration case, residual risk |
| [Conformance mapping](docs/three-domain-conformance-mapping.md) | Relationship to the published profiles, ADR 0049 and the in-toto predicate, including gaps |
| [What a receipt does not prove](docs/blog/what-an-agent-receipt-does-not-prove.md) | The boundary, in full |
| [Receiver evaluation package](reports/evidence-packages/wimse-receiver-evaluation) | A bundle, a trust store and a report for a receiver to reproduce |
| [Implementation status](IMPLEMENTATION_STATUS.md) | Which subsystem is `REAL`, `PARTIAL`, `PLACEHOLDER` or absent |
| [Whitepaper](WHITEPAPER.md) | The core runtime's design and cryptographic choices |
| [Release process](RELEASE.md) | How releases are built, signed with Sigstore, and verified |
| [NTI-1 draft specification](https://github.com/abisheakp197/nti-spec) | The normative draft and the LFDT Lab proposal; not a ratified standard |

## 14. Contribution and evaluation instructions

The next step we are looking for is not a star, a mention or an endorsement. It is a technical
evaluation or an integration discussion with a real workflow behind it.

| I want to… | Go here |
| :--- | :--- |
| run something in ten minutes | [docs/first-integration-kit.md](docs/first-integration-kit.md) |
| evaluate this repository as an engineer | [docs/technical-evaluation-guide.md](docs/technical-evaluation-guide.md) |
| integrate it into an application | [docs/integration-and-evaluation.md](docs/integration-and-evaluation.md), then open an issue with the [proposal template](docs/technical-evaluation-guide.md#integration-proposal-template) |
| reproduce the conformance results | [docs/technical-evaluation-guide.md](docs/technical-evaluation-guide.md#3-reproduction-commands) |
| report an interoperability defect | [open an issue](https://github.com/abisheakp197/Neutral-Trust-Infrastructure/issues/new) with the receipt, the command and the verdict you expected; a receipt that verifies differently in two implementations is the most valuable report we can get |
| write an independent implementation | see the [technical evaluation guide](docs/technical-evaluation-guide.md); both verifiers are Apache-2.0 and the vectors are published |
| change the specification | the spec is a separate repository: <https://github.com/abisheakp197/nti-spec> |
| add yourself as an adopter | [ADOPTERS.md](ADOPTERS.md) — requires a publicly verifiable link and your permission |

Code contributions need a DCO sign-off (`git commit -s`); see [CONTRIBUTING.md](CONTRIBUTING.md).
Security reports: [SECURITY.md](SECURITY.md).

## Disambiguation

Not affiliated with WasmAgent's OpenAgentAudit (WasmAgent/open-agent-audit), a separate project.

## License

- **Code** — Apache License 2.0. See [LICENSE](LICENSE).
- **Specification text and conformance vectors** — Community Specification License 1.0 (CSL). See
  [LICENSE-SPEC](LICENSE-SPEC).
