# NTI repo context pack

Everything below is read from committed files in `abisheakp197/Neutral-Trust-Infrastructure`.
Where a claim in the brief that prompted this pack is not supported by the repository, it is
marked **UNVERIFIED** rather than restated.

Word budget: this document is the paste payload. Part 1 is the technical record; Part 2 is
the trust model, the revision 3 anchor sketch, the landscape and the questions.

<!-- markdownlint-disable MD025 -->

---

# PART 1 — Technical facts

## 1. Identity and status

Neutral Trust Infrastructure (NTI) — Verifiable Execution Receipts for AI Agents.

Open-source execution-receipt protocol for AI agents: an action produces a signed receipt
that a third party can verify offline against a public key they pinned themselves.

Status, exactly as stated in the README: **Open Agent Audit lab onboarding in progress at the
Linux Foundation.** Not an approved lab, not certified, not EU-compliant, not adopted by any
standards body.

**Registered test case, 2026-12-20.** One evidence bundle is registered in the SAG-CTR / SCITT
ledger: bundle `nti-wimse-v2-ex01-20261219`, SHA-256 `94f1f243…4e38`. This is registration of
a specific bundle following a third-party risk assessment. It is not Linux Foundation approval,
not EU AI Act compliance or certification, not an endorsement of all NTI claims, and not
independent validation of execution reality. Facts and raw artefacts: section 6.

Disambiguation: not affiliated with WasmAgent's OpenAgentAudit
(`WasmAgent/open-agent-audit`), a separate project.

## 2. Receipt model

Schema identifier: `nti.receipt.pq/4`. WIMSE projections carry `profile`:
`nti.wimse.interop/1`, `/2` or `/3`. Base `/4` receipts carry no `profile` and use
`observed_status`; WIMSE projections use `receiver_observation` instead.

### 2.1 Merkle slots, in order

| Profile | Slots committed by the root |
| :--- | :--- |
| base `nti.receipt.pq/4` | `action`, `{decision}`, `observed_status`, `{receipt_id, issued_at}` |
| `nti.wimse.interop/1` | `action`, `{decision}`, `receiver_observation`, `{receipt_id, issued_at}` |
| `nti.wimse.interop/2` | the four above, plus `{signing_key_id}` |
| `nti.wimse.interop/3` | the five above, plus `{anchor}` |

The single-member slots are wrapped in an object before hashing, so the member name is inside
the committed bytes. Identical content under a different name is not identical content.

Revision 2 puts `signing_key_id` in the root so a key cannot be re-pointed after signing.
Revision 3 requires the `anchor` key to be present even when its value is `null`, so a
receipt cannot be downgraded from anchored to unanchored, and a revision 2 receipt cannot be
relabelled revision 3.

Source: `packages/nti-conformance/src/nti_conformance/cli.py`, functions `v4_leaves` and
`wimse_leaves`.

### 2.2 Exact root recipe

```text
leaf_i    = sha256_hex( canonical_bytes(slot_i) )        # 32-byte hex digest
h_leaf_i  = SHA256( "nti-s5-leaf-v1:" || bytes.fromhex(leaf_i) )
h_node    = SHA256( "nti-s5-node-v1:" || left || right )
root      = levels_of(leaves)[-1][0].hex()
```

Tree shape is RFC 6962: ordered leaves, an odd node is promoted unchanged, nodes are never
duplicated. Domain prefixes are `nti-s5-leaf-v1:` and `nti-s5-node-v1:` — not RFC 6962's
`0x00`/`0x01`. A verifier that uses the raw RFC prefixes rejects roots this project produces,
which is why the prefix pair is part of the format and not an implementation detail.

Source: `packages/nti-conformance/src/nti_conformance/canonical.py` (`leaf_digest`,
`node_digest`, `levels_of`, `merkle_root`, `inclusion_path`), and `ube-foundation/src/merkle.rs`
(`DOMAIN_LEAF`, `DOMAIN_NODE`) for the Rust side.

### 2.3 Canonicalisation, as implemented

```python
json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

That is the whole rule in `canonical_bytes`: UTF-8 JSON, sorted keys, no whitespace, no ASCII
escaping.

**Verified 2026-12-20.** The strict rules do exist in this ecosystem, just not in
`nti-conformance` 0.5.0. They live on an unmerged branch of another repository,
`abisheakp197/wimse-delegation-interop-profile` commit `e4d164d`, file
`conformance/nti-receipts/verify_wimse_receipt.py`, proposed upstream as
`webMethodMan/wimse-delegation-interop-profile` PR #5 (open). Upstream `main` at `a88bfe5`
carries the same `json.dumps` rule as this repository.

| Property | `nti-conformance` 0.5.0 | interop PR #5 |
| :--- | :--- | :--- |
| UTF-16 code-unit key order | no — `sort_keys=True` sorts by code point | yes — `:251` |
| duplicate-key rejection | no | yes — `:99-108` |
| integer outside 2^53 refused | no | yes — `:114-129` |
| non-integral number refused | no | yes — `:213-220` |
| ECMAScript number formatting | no — emits `1.0`, `1e-07` | yes — `:169-201` |
| NaN / Infinity refused | no — emits `NaN` | yes — `:110-112` |
| frozen timestamp and digest forms | no — `fromisoformat` accepts any ISO form | yes — `:260-292` |
| `body_digest` | no | yes — `:427-428` |

The two disagree silently on documents both accept: `{"x":1.0}` becomes `{"x":1.0}` here and
`{"x":1}` there, and keys `U+FFFF` and `U+1F600` sort differently. They agree on every committed
fixture: 103 JSON documents scanned, with zero floats, zero non-BMP keys, zero duplicate keys
and zero roots that differ.

Scored against the strict vectors this repository already ships at
`interop/external/njal-2026-12/vectors/canonicalization-vectors.json`
(`NTI-Strict-JCS/1`, 15 cases): `nti-conformance` 0.5.0 passes 10/15, interop PR #5 passes
15/15. That file cites `NTI-1.md` section 3.4, a document that is not in this repository.

Treat the contract here as: sorted-key compact UTF-8 JSON, which is what the IETF draft
(`docs/ietf/draft-abisheak-nti-receipts-01.md`) says. Anything stricter is a requirement to
write, not a property to describe.

### 2.4 Signature

ML-DSA-87 (FIPS 204), public key 2,592 bytes, signature 4,627 bytes, via `dilithium-py`. The
CLI also accepts ML-DSA-65 (1,952 / 3,309) and ML-DSA-44 (1,312 / 2,420). Key identifier is
`"sha256:" + sha256(public_key_bytes)`.

Source: `cli.py` (`ALGS`, `key_id`).

## 3. Verdict semantics

Layers are reported separately, then combined by severity:
`SEVERITY = {PASS: 0, INCONCLUSIVE: 1, FAIL: 2}`; `final_verdict` is the most severe layer.

Exit codes: `0` PASS, `1` FAIL, `2` INCONCLUSIVE, `64` usage error. 64 exists so that a
malformed invocation can never be read as a finding.

| Layer | Present in | Answers |
| :--- | :--- | :--- |
| `integrity_verdict` | `/1`, `/2`, `/3`, base `/4` | do the bytes rebuild the root and verify under the named key |
| `authority_verdict` | `/1`, `/2`, `/3`, base `/4` | is the recorded decision well founded — provenance present, status fresh |
| `anchor_verdict` | `/3` only | is the redemption in an accepted log, with a checkpoint signature that pins |
| `clearing_verdict` | `/3` only | is this redemption single-use in the global order |

Fail-closed rules, as implemented:

- Missing or stale provenance → `INCONCLUSIVE`, never `FAIL`. The evidence is absent, not wrong.
- Tamper, swapped capability, swapped key id, broken inclusion, equivocation, duplicate
  redemption → `FAIL`.
- The recorded decision is never rewritten. A verifier reports on the document; it does not
  re-decide the call.
- Status read older than `--max-status-age` (default 300 seconds, relative to `issued_at`)
  stops the authority layer from answering.

### 3.1 Revision 2 additions

`source_version` is required in the observation; `signing_key_id` becomes slot 5. Fields that
make a receipt checkable stay in the integrity layer; fields that make its claim well founded
move to the authority layer, so a reader can see which layer refused.

### 3.2 Revision 3 additions

A sixth slot for `anchor`; `anchor_verdict` and `clearing_verdict`; two modes (`local`,
`high-assurance`); an accepted-log trust store; a separate anchor-state input for checkpoints
and redemptions observed elsewhere.

## 4. Committed fixture tables

### 4.1 `interop/wimse-v2/cases.json` — 6 cases

| Case | integrity | authority | final | exit |
| :--- | :--- | :--- | :--- | ---: |
| `receipt-v2-clean` | PASS | PASS | PASS | 0 |
| `receipt-v2-no-response-digest` | PASS | INCONCLUSIVE | INCONCLUSIVE | 2 |
| `receipt-v2-no-source-version` | PASS | INCONCLUSIVE | INCONCLUSIVE | 2 |
| `receipt-v2-stale-status` | PASS | INCONCLUSIVE | INCONCLUSIVE | 2 |
| `receipt-v2-swapped-capability` | FAIL | PASS | FAIL | 1 |
| `receipt-v2-swapped-key-id` | FAIL | PASS | FAIL | 1 |

### 4.2 `interop/wimse-v3/cases.json` — 14 cases

| Case | mode | integrity | authority | anchor | clearing | final | exit |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | ---: |
| `clean-high-assurance` | high-assurance | PASS | PASS | PASS | PASS | PASS | 0 |
| `clean-local` | local | PASS | PASS | PASS | PASS | PASS | 0 |
| `no-anchor-local` | local | PASS | PASS | PASS | PASS | PASS | 0 |
| `no-anchor-high-assurance` | high-assurance | PASS | PASS | INCONCLUSIVE | INCONCLUSIVE | INCONCLUSIVE | 2 |
| `bad-inclusion` | high-assurance | PASS | PASS | FAIL | PASS | FAIL | 1 |
| `log-not-accepted` | high-assurance | PASS | PASS | INCONCLUSIVE | PASS | INCONCLUSIVE | 2 |
| `log-accepted-by-another-policy` | high-assurance | PASS | PASS | PASS | PASS | PASS | 0 |
| `checkpoint-key-not-pinned` | high-assurance | PASS | PASS | INCONCLUSIVE | PASS | INCONCLUSIVE | 2 |
| `missing-source-version` | high-assurance | PASS | INCONCLUSIVE | PASS | PASS | INCONCLUSIVE | 2 |
| `equivocation` | high-assurance | PASS | PASS | FAIL | PASS | FAIL | 1 |
| `duplicate-redemption` | high-assurance | PASS | PASS | PASS | FAIL | FAIL | 1 |
| `cross-silo-duplicate` | high-assurance | PASS | PASS | PASS | FAIL | FAIL | 1 |
| `swapped-key-id` | high-assurance | FAIL | PASS | PASS | PASS | FAIL | 1 |
| `swapped-capability` | high-assurance | FAIL | PASS | PASS | PASS | FAIL | 1 |

Note the asymmetry worth knowing before quoting it: `bad-inclusion` fails the anchor layer but
passes clearing, and `duplicate-redemption` passes the anchor layer but fails clearing. The
layers are independent on purpose.

### 4.3 Revision 1

Revision 1 has no standalone `cases.json`. Its pinned receipts are
`packages/nti-conformance/tests/fixtures/WIMSE-EX-01-*.json` and
`WIMSE-A-zero-arrivals-window-open.json` / `WIMSE-B-zero-arrivals-sealed-submission.json`, and
three `v1/*` cases inside the reciprocal bundle (section 6).

## 5. `nti-conformance` 0.5.0 behaviour

Profile dispatch: the receipt's own `profile` field selects the rule set. `--profile` forces
one. A base `/4` receipt forced through a WIMSE profile is **out of scope** and returns
`INCONCLUSIVE` with exit 2 — the tool reports that it cannot read the document, which is
different from the document being wrong.

| Invocation | Exit |
| :--- | ---: |
| clean receipt, pinned key | 0 |
| swapped key id, swapped capability, tampered field | 1 |
| missing provenance, stale status, out-of-scope profile, unaccepted log | 2 |
| bad arguments, unreadable file | 64 |

Flags that matter: `--receipt`, `--public-key`, `--pair A B` (two receipts sharing a receiver
log; the exit code follows the more severe verdict), `--profile`, `--max-status-age`,
`--mode {local,high-assurance}`, `--trust-store`, `--anchor-state`, `--json`.

It verifies: Merkle root rebuild, ML-DSA signature under the named key, profile-required field
presence, provenance freshness, anchor inclusion against a checkpoint, accepted-log membership,
checkpoint signature, and single-use of `jti` in the supplied clearing view.

It refuses: to invent a verdict when a field is absent; to treat absence as tampering; to
re-decide the recorded decision; to check whether the action was authorized in any legal or
policy sense.

## 6. Independent evidence actually present

`interop/external/njal-2026-12/` contains `run_all.py`, `results.json`, `vectors/`,
`MANIFEST.sha256` and a README. `run_all.py` reads the expected table from each directory's
`cases.json` and exits non-zero if any verdict differs.

Counts read from `results.json`:

| Measure | Value |
| :--- | :--- |
| cases | 31 |
| `"ok": true` | 31 |
| expected PASS | 11 |
| expected INCONCLUSIVE | 9 |
| expected FAIL | 11 |
| split by revision | v1: 3, v2: 6, v3: 14, njal: 8 |

So "31/31" is accurate for this bundle, and it is a self-check of one verifier build against
a fixed table, not an independent audit.

**Verified 2026-12-20:** "WIMSE PR #2 merged / PR #5 open" is correct for
`webMethodMan/wimse-delegation-interop-profile`, not for this repository. PR #2
(`add-nti-receipt-schema`, from the same fork) is merged; PR #5
(`nti-receipts-canonicalization-hardening`) is open at head `5eed7d4`. Neither number exists in
`abisheakp197/Neutral-Trust-Infrastructure`, and in `abisheakp197/nti-spec` the same numbers are
unrelated merged PRs. Cite them with the repository name attached.

**SAG-CTR / SCITT registration, 2026-12-20.** One evidence bundle is registered in the
SAG-CTR / SCITT ledger. Label
`softwareassuranceguardian.com/labellink/getTrustedProductLabel?ProductID=94F1F243…4E38`,
ledger entry `sebbi.pro/entries/2e560b58…344e1b`. Product
`nti-sagctr-evidence-20261219.zip`, version `nti-wimse-v2-ex01-20261219`, SHA-256
`94f1f243…4e38`; the ProductID is the digest of the zip, checked against a local copy of it.
Three details matter before quoting this: the statement's `EvidenceFileHash`
(`5E6BCA84…D3C9`) is over a SAG-CTR `.txt` record, not the zip; the label page carries no
ledger URL, so the two artefacts are not linked on the page itself; and the statement's
signature does not verify from the artefact alone, because its confirmation key carries an x
coordinate only and no issuer key is published. Raw copies and hashes:
`interop/external/sag-ctr-2026-12/`.

Boundary: registration of one bundle after a third-party risk assessment. Not Linux Foundation
approval, not EU AI Act compliance or certification, not endorsement of all NTI claims, not
independent validation of execution reality.

Issue #161 is real and open: "nti-conformance: optional --expected-payload-hash for permit
effect_digest equality (c′ gap)".

## 7. `examples/firecrawl-mcp-nti`

One `firecrawl_scrape` call goes through `deploy/nti-proxy` and the response is bound into an
`nti.receipt.pq/4` receipt, signed with ML-DSA-87, verified with `nti-conformance` 0.5.0.

- The bundled `firecrawl_mcp_server.py` is a stand-in speaking the same JSON-RPC shape and
  returning `fixtures/example-com.json`, so the demo runs with no API key and no network.
- Real server path: `FIRECRAWL_MCP_CMD="npx -y firecrawl-mcp"` plus `FIRECRAWL_API_KEY` in the
  environment. The demo reads the key from the environment and never writes it to disk.
- Observed output on a clean run: proxy `Allow (granted, chain hash 1a565f62cba7311e…)`,
  payload `sha256 af431070f676476200662cc7517950a60dc4db65662b55dd1e24fca130ed5e51`,
  response `sha256 9bf2c240b58c965e4b1af26bfd3c592f6b7a1a1ba8f1268c8fa639a7860934de`,
  verify `PASS (integrity PASS, authority PASS)` exit 0, signer `org:nti-demo` same operator as
  actor.

The README states it is an integration demo, not an endorsement by Firecrawl, and not part of
their product.

## 8. Known gaps and limits

1. **Representational integrity is not execution reality.** The receipt proves what was signed
   and what the receiver observed. It does not prove the action was authorized, and it does not
   prove the effect on the world matched the intent, unless an expected payload or effect
   digest is supplied and compared. That comparison is not in the profile today: issue #161.
2. **Proof-of-possession and replay are upstream.** `jti` uniqueness is enforced by the gate
   and by the clearing view; it is not enforced inside the receipt itself. DPoP-style binding
   is a transport concern here.
3. **No delegation authority check inside the receipt profile.** There is no DID-based
   delegation verification in the profile. `docs/NTI-Agent-DID-INTEROP.md` describes interop;
   it is not a check the verifier performs.
4. **Single-signer independence.** When the signer and the actor are the same operator, the
   verifier still prints `PASS` and prints the fact that they are the same operator. Integrity,
   not independence. Independence needs a counterparty signature or a transparency log.
5. **No legal claim.** No receipt, bundle, verdict or exit code constitutes legal advice, a
   compliance determination, or certification.

---

# PART 2 — Boundaries, clearing sketch, questions

## 1. Trust model

| Property | What NTI establishes | What it does NOT establish | Assumption required |
| :--- | :--- | :--- | :--- |
| Receipt integrity | The bytes rebuild the Merkle root and verify under the named key | That the content is true | The hash and signature implementations are correct; ML-DSA-87 is sound |
| Signer authenticity | The signature was made by the private key matching `signing_key_id` | That the key belongs to the organisation it names | You pinned the public key out of band |
| Signing authority | Nothing on its own; `authority_verdict` reports on recorded provenance, not on mandate | That the signer was entitled to act for the actor | An external mandate, contract or delegation check |
| Execution occurrence | That a request and a response were recorded at a point in time, in the order the log asserts | That the effect happened in the outside world | The receiver reports arrivals honestly |
| Receiver observation | `arrivals`, `response_digest`, `observed_through` bound into the root | That the receiver is independent of the signer | A receiver that is not the operator, for independence |
| Completeness | Nothing. A receipt covers one action | That no action is missing from the set | An external process that accounts for all actions |
| Freshness | `recorded_at` vs `issued_at` against `--max-status-age` | That the clock is honest | Bounded clock skew between issuer and verifier |
| Non-repudiation | A signature the issuer cannot later deny making with that key | Legal non-repudiation, or that the key was not stolen | Key custody, revocation practice, and a legal regime that accepts the record |

The honest summary: NTI moves the question from "do you trust my database" to "do you trust
my key and my receiver". That is a smaller question, not a solved one.

## 2. Neutral anchor and clearing, exactly as revision 3 implements it

**Sixth slot.** `{"anchor": <object or null>}` is committed by the root. The key must be
present; the value may be null. Dropping an anchor changes the root.

**Anchor object keys, all required when an anchor is present:** `log_id`, `policy_id`,
`tree_size`, `tree_head`, `leaf`, `leaf_index`, `inclusion_path`, `beacon_round`,
`checkpoint_signature`. Leaf keys: `attempt_id`, `jti`, `receipt_id`, `global_sequence`.
Checkpoint signature keys: `alg`, `key_id`, `value`.

**Accepted inputs.** An RFC 6962-shaped inclusion proof (`leaf_index`, `tree_size`,
`inclusion_path`) that must rebuild `tree_head`; a checkpoint signature over the statement
`(log_id, tree_size, tree_head, beacon_round)`; a `beacon_round` for ordering.

**Trust store.** Schema `nti.trust.accepted-logs/1`, with `policy_id` and an `accepted` list of
`{log_id, status}`. The receipt's `policy_id` must match the store's. A log absent from the
store, or present with a status other than `accepted`, yields `INCONCLUSIVE` — the checkpoint
is self-asserted.

**Anchor state.** Schema `nti.anchor.state/1`, carrying checkpoints and `redemptions` observed
elsewhere, used for equivocation and replay.

**Verdict mapping as implemented:**

| Situation | Layer | Verdict |
| :--- | :--- | :--- |
| No anchor, `local` mode | anchor, clearing | PASS with a note: no single-use claim is made |
| No anchor, `high-assurance` | anchor, clearing | INCONCLUSIVE |
| Inclusion proof does not rebuild the head | anchor | FAIL |
| Log not in the trust store, or not `accepted` | anchor | INCONCLUSIVE |
| `policy_id` mismatch | anchor | INCONCLUSIVE |
| Checkpoint key not pinned | anchor | INCONCLUSIVE |
| Same `jti`, two `global_sequence` values, or two logs | clearing | FAIL (duplicate redemption / cross-silo duplicate) |
| Same `jti`, same sequence | clearing | PASS with an `idempotent` note |

Two design choices to keep: a missing anchor is INCONCLUSIVE, not FAIL, because absence is not
tampering; and a cross-silo duplicate is a clearing failure, not an anchor failure, because the
anchor proof itself can be perfectly valid in both logs.

**What revision 3 does not have:** no operator identity, no fee, no settlement, no
cross-log consensus beyond what a trust store says, no privacy layer (leaves are plaintext
hashes of structured fields, and `jti` is visible to any log), no revocation of anchors, and no
way for a verifier to distinguish "no redemption exists" from "redemptions were not supplied".

## 3. Landscape, neutral

Named in the request, listed without evaluation, because this pack cannot verify their current
state from the repository:

- Payment and commerce: Visa Trusted Agent Protocol, Mastercard Agent Pay, Google Agent
  Payments Protocol (AP2, FIDO-based), Coinbase x402 (Linux Foundation), Stripe/OpenAI Agentic
  Commerce Protocol.
- Workload identity and delegation: SPIFFE/SPIRE, OAuth, W3C WAG, VAID, DPoP.
- Transparency and provenance: SCITT (RFC 9943 architecture), PTI Trust Registries, Sigstore,
  in-toto.
- Observability: OpenTelemetry GenAI semantic conventions, Langfuse.
- Agent-security vendors: commercial runtime guards and AI gateways.

NTI's only defensible position in that list is the narrow one: it is a receipt format plus an
independent verifier, and revision 3 adds an anchor that can point at any log a trust store
accepts. It does not replace any row above.

## 4. The hypothesis, and the questions

Treat this as a hypothesis to break, not a plan to validate. No flattery. No generic "network
effects are hard" filler.

The sketch: Neutral Trust Infrastructure (NTI) is an open-source execution-receipt protocol for
AI agents. Beyond the protocol, the idea is a neutral clearing/evidence network for the machine
economy:

- Every cross-boundary agent action emits a signed execution receipt.
- Receipts anchor in a neutral append-only transparency layer with global ordering,
  replay/double-redemption detection across silos, accepted-log trust store, and neutral
  status-freshness anchor.
- Metered fee per anchored cross-boundary event, settlement bps on cleared value, enterprise
  trust-store/audit tier.
- Private internal silos stay free/local. Cross-org/high-assurance/regulated actions require the
  neutral anchor or verifier fails closed as INCONCLUSIVE.
- Not replacing payment rails (Visa/Mastercard/x402/AP2), identity (SPIFFE/OAuth/WAG/VAID/DPoP),
  or transparency registries (SCITT/PTI/Sigstore/in-toto). It is the neutral referee between
  them when parties do not trust each other's private logs.

Questions:

1. Is this sketch correct for the emerging machine economy, or fantasy already covered by
   existing networks?
2. If correct: what is the smallest real version worth building — one sentence, who pays, why?
3. If wrong: name exactly which existing network or combination covers the gap, and what must
   change for a neutral clearing layer to be genuinely needed.
4. What specific signal would prove the sketch is NOT worth continuing (so I should abandon it)?
5. What one thing should I do this week using only this repo/evidence to strengthen or falsify
   the hypothesis?

Rules: If the answer is "abandon it," say so plainly and name what covers the gap. If a narrow
version survives, name exactly who pays and why. Do not assume the sketch is right.
