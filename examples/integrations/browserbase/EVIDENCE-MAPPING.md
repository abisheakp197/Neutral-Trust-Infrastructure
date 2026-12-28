# Evidence mapping

This file documents three mappings and keeps them apart:

1. **Implemented and tested**: normalized synthetic evidence → NTI receipt fields.
2. **Confirmed from public Browserbase documentation**: interfaces a future
   adapter may use.
3. **Proposed, not yet validated**: mapping from future Browserbase responses to
   normalized evidence, and where evidence acquisition must stop.

No live Browserbase response has been observed while writing this file.

## 1. Normalized evidence schema (implemented, synthetic)

Schema: `nti.browser-evidence/1`. The frozen deterministic example is
`fixtures/synthetic-evidence.json` (SHA-256 in `fixtures/MANIFEST.sha256`).

| Normalized field | Example value (synthetic) | NTI receipt / verification mapping |
| --- | --- | --- |
| `schema` | `nti.browser-evidence/1` | validated by `nti_adapter.validate_evidence`; preserved in `diagnostics.evidence.schema` |
| `evidence_id` | `ev-synthetic-browserbase-0001` | `diagnostics.evidence.evidence_id` |
| `synthetic` | `true` | preserved in evidence and diagnostics; receiver `evidence` layer rejects inconsistent labels |
| `provenance.data_origin` | `synthetic` | prefix of `observed_status.source_id`; preserved in `diagnostics.evidence.provenance` |
| `provenance.synthetic` | `true` | must agree with top-level `synthetic` |
| `provenance.provider` | `none` | synthetic evidence must not claim a provider |
| `provenance.provider_statement` | "Not produced by Browserbase. No Browserbase account, API key, SDK, or API call was used." | preserved in diagnostics; shown by receiver as synthetic statement |
| `provenance.browserbase_session` | `false` | synthetic evidence must be `false` |
| `provenance.producer` / `component` / `acquisition_method` / `source_authenticity` | `org:nti-reference-harness`, `.../synthetic_producer.py`, `local deterministic fixture (no network)`, `not_applicable_synthetic` | preserved inside signed `diagnostics.evidence.provenance` |
| `session.session_id` | `synthetic-session-0001` | `diagnostics.evidence.session_id`; no Browserbase identifier is claimed |
| `session.started_at` / `ended_at` | `2026-12-22T08:00:00Z` / `08:00:03Z` | diagnostics via evidence digest |
| `task.task_id` / `operation` / `capability_id` / `url` | `task-synthetic-0001`, `observe_page`, `browser:observe`, `https://example.test/synthetic-portal` | task effect → `action.payload_hash`; capability → `action.capability_id`; operation checked against delegation scope |
| `task.effect` | `{"task_id", "operation", "url", "units": 1, "max_pages": 1}` | `receipts.digest_of_effect(effect)` → `action.payload_hash`; must equal `delegation.expected_effect_digest` |
| `events[]` | four synthetic events (`session.created`, `navigation.requested`, `page.observed`, `session.closed`), each `synthetic: true`, `source: synthetic` | `digests.events_sha256`; evidence digest in receipt |
| `content` | `synthetic: true`, title, text, status 200 | `digests.content_sha256`; evidence digest in receipt |
| `digests.content_sha256` | SHA-256 of canonical `content` | recomputed by adapter and receiver; mismatch fails |
| `digests.events_sha256` | SHA-256 of canonical `events` | recomputed by adapter and receiver; mismatch fails |
| whole document | canonical normalized evidence | `receipts.observed_status(response=evidence)` → `observed_status.response_digest`; recomputed by receiver `evidence` layer |
| `metadata` | `synthetic: true`, event count, statement, limits | diagnostics via evidence digest |

### How digests are computed and what they mean

* Canonical bytes: UTF-8 JSON with sorted keys and no whitespace
  (`nti_conformance.canonical.canonical_bytes`, the same canonical form used by
  the existing receipts).
* `content_sha256 = sha256(canonical(content))`
* `events_sha256 = sha256(canonical(events))`
* Whole-evidence digest: `receipts.digest_of_effect(evidence)`, placed in
  `observed_status.response_digest`. The receiver recomputes it from the supplied
  evidence and compares it with the signed receipt.
* **Integrity is not origin.** These digests prove that the supplied bytes are
  the bytes the signer committed to. They do not prove that Browserbase produced
  the evidence, that a browser session existed, or that the content is true. The
  receipt signature proves the signing key signed the receipt body. Both facts
  are reported as cryptographic integrity; source authenticity is reported
  separately as `not_established` / producer-asserted / synthetic.

### Identity, delegation and authorisation mapping

| Document field | NTI field |
| --- | --- |
| `identity.actor` | `action.actor` |
| `identity.operator` | `action.signer_id` |
| `delegation.delegation_id` | `action.capability_token_ref` |
| `delegation.scope.contract_id` | `action.capability_id` |
| `delegation.expected_effect_digest` | must equal `action.payload_hash` |
| `delegation.scope.operations` | receiver checks operation `observe_page` |
| `delegation.issued_at_ms` / `expires_at_ms` | receiver `delegation_scope` layer at `--now-ms` |
| approver authorisation arguments | must digest to `action.payload_hash` |
| approver authorisation principal | receiver passes `delegation.delegate` |
| approver authorisation window | receiver `authorization` layer at `--now-ms` |

The delegation is signed as `nti.delegation/2` by the planner (ML-DSA-87). The
authorisation is an `agentic_datacenter.action_authorization/1` document signed
by the approver with Ed25519, checked by the existing ported rule.

## 2. Confirmed public Browserbase interfaces (researched, not called)

Checked against official Browserbase documentation on **2026-12-28**. Only these
interfaces are named in `browserbase_contract.py`. No call was made: there are no
credentials and no account.

| Interface | Confirmed detail | Source |
| --- | --- | --- |
| Authentication | API key in header `X-BB-API-Key` | <https://docs.browserbase.com/reference/api/overview> |
| API base | `https://api.browserbase.com` | <https://docs.browserbase.com/reference/api/overview> |
| Create Session | `POST /v1/sessions`; optional body fields include `labels`, `projectId`, `extensionId`, `userMetadata` | <https://docs.browserbase.com/reference/api/create-a-session> |
| List Sessions | `GET /v1/sessions`; query `status` (`PENDING`, `RUNNING`, `ERROR`, `TIMED_OUT`, `COMPLETED`) and `q` (query by user metadata) | <https://docs.browserbase.com/reference/api/list-sessions> |
| Get a Session | `GET /v1/sessions/{id}`; Session fields include `id`, `createdAt`, `updatedAt`, `projectId`, `startedAt`, `endedAt`, `expiresAt`, `status`, `size`, `proxyBytes`, `keepAlive`, `contextId`, `region`, `userMetadata`; optional `labels`, `connectUrl`, `seleniumRemoteUrl`, `signingKey` when requested | <https://docs.browserbase.com/reference/api/get-a-session> |
| Session Logs | `GET /v1/sessions/{id}/logs`; returns array of SessionLog objects with `method`, `pageId` (integer), `sessionId`, `request` (`timestamp`, `params`, `rawBody`), `response` (`timestamp`, `result`, `rawBody`), `timestamp`, `frameId`, `loaderId` | <https://docs.browserbase.com/reference/api/session-logs> |
| Session metadata | `userMetadata` is a flat JSON object with string values, at most 512 characters; persists for the session; sessions can be queried by metadata | <https://docs.browserbase.com/platform/browser/core-features/session-metadata> |
| Session Logs / observability description | Session Logs API returns CDP events including console logs, network activity and page lifecycle events | <https://docs.browserbase.com/platform/browser/observability/observability> |
| Session Replay | SDK methods `bb.sessions.replays.retrieve(sessionId)` (pages) and `bb.sessions.replays.retrievePage(sessionId, pageId)` (HLS playlist); segment URLs are signed CDN URLs valid for 6 hours | <https://docs.browserbase.com/platform/browser/observability/session-replay> |

Anything not listed above is not asserted here.

## 3. Proposed future Browserbase adapter mapping (not implemented)

This section is a **proposal** and has **not been validated** against real
Browserbase responses. `UnavailableBrowserbaseAdapter.acquire()` raises
`BrowserbaseLiveAccessUnavailable` for every request.

### Required inputs (`BrowserbaseEvidenceRequest`)

| Input | Purpose |
| --- | --- |
| `session_id` | Browserbase Session `id` to acquire evidence for |
| `task_id`, `operation`, `capability_id`, `url`, `effect` | the authorised task and its effect digest |
| `agent_identity`, `delegation_id` | the NTI identity and delegated authority to bind |
| `expected_project_id` (optional) | guard that the session belongs to the expected Browserbase project |

Credentials must come from the process environment (`BROWSERBASE_API_KEY`), not
from request objects, evidence, logs or receipts. Missing credentials fail closed
before any network call.

### Acquisition boundary

* The adapter runs on the **producer** side after the browser task ends.
* It calls Browserbase with the producer's own credentials, reads session
  metadata (`GET /v1/sessions/{id}`) and logs
  (`GET /v1/sessions/{id}/logs`), optionally replay information if a later
  implementation supports it.
* It normalizes those responses into `nti.browser-evidence/1` and hands them to
  `nti_adapter.build_receipt`.
* The **receiver never calls Browserbase** and never reads producer state. It
  checks only the exported bundle, the evidence bytes, and its own policy.
* Browserbase does not sign NTI receipts. A receipt remains signed by the
  producer's key. Source authenticity remains a producer assertion unless a
  provider later signs evidence.

### Expected session metadata → normalized evidence (proposed)

| Browserbase Session field | Normalized evidence destination | Notes |
| --- | --- | --- |
| `id` | `session.session_id` | must be the id returned by Browserbase, recorded in provenance |
| `status` | `session.status` (add under contract) | only `COMPLETED` should be treated as a completed task; others still record their observed status |
| `createdAt`, `startedAt`, `endedAt`, `expiresAt` | `session.created_at`, `started_at`, `ended_at`, `expires_at` | RFC 3339 values; do not infer missing times |
| `projectId` | provenance project id | check against `expected_project_id` if provided |
| `region`, `size`, `proxyBytes`, `keepAlive`, `contextId`, `userMetadata` | `session.metadata` | never store secrets; omit `connectUrl`, `seleniumRemoteUrl`, `signingKey`, cookies and API keys |
| `labels` (optional) | session metadata | only if requested and non-secret |
| HTTP status / request timing / endpoint | `provenance.acquisition` | record API base, endpoint, acquisition instant, authenticated true/false, retry/truncation facts |

### Session logs → normalized events (proposed)

`GET /v1/sessions/{id}/logs` returns `SessionLog[]` with `method`, `pageId`,
`sessionId`, `request`, `response`, `timestamp`, `frameId`, `loaderId`.

| Browserbase SessionLog field | Normalized event field | Notes |
| --- | --- | --- |
| array index / `timestamp` | `seq`, `at` | preserve ordering; record conversion from epoch milliseconds |
| `method` | `type` | CDP method name, e.g. page lifecycle or network event |
| `pageId`, `sessionId` | event detail | keep for correlation; `sessionId` must match session evidence |
| `request.params`, `request.rawBody` | event detail (redacted policy required) | may contain sensitive data; a real adapter must define redaction before signing |
| `response.result`, `response.rawBody` | event detail | may be large; record pagination/truncation policy |
| `frameId`, `loaderId` | event detail | CDP identifiers |

Page title/text extraction from CDP logs is **not implemented and not
validated**. A real adapter must define which CDP events it reads, how it
extracts content, how it handles missing or partial logs, and how it records the
selection policy in provenance. Do not treat a log subset as the complete page.

### Provenance requirements (future adapter)

A real bundle must declare, and the contract validator enforces:

* `data_origin: "browserbase"`, `synthetic: false`, `provider: "browserbase"`;
* `provider_statement` that explicitly states Browserbase did not sign the
  evidence / the receipt signer is the producer;
* API base and endpoints used, session id, acquisition times, authentication
  flag, observed session status, log count and any truncation/pagination facts;
* secrets never included: API keys, connect/signing URLs, cookies, credentials;
* `source_authenticity` must not be upgraded to a provider-attested value without
  a real provider signature.

`browserbase_contract.validate_browserbase_evidence()` is implemented and tested
for these rules. It rejects synthetic evidence labelled as `browserbase`.

### Error handling (contract)

| Condition | Required behaviour |
| --- | --- |
| Missing credentials | Fail closed before network call; raise `BrowserbaseLiveAccessUnavailable`. |
| HTTP 401/403 | Report authentication/authorisation failure; do not try other keys silently. |
| HTTP 404 | Report session not found; do not synthesise a session or an empty success log list. |
| HTTP 429 | Report rate limit and acquisition time; do not silently truncate. |
| HTTP 5xx or timeout | Report transport failure; produce no successful receipt for that attempt. |
| Non-JSON or schema drift | Report schema mismatch; do not guess fields. |
| Session not `COMPLETED` | Record observed status in provenance; do not treat as completed task. |
| Partial logs / pagination | Record acquisition limits; do not claim completeness not established. |

### Unsupported capabilities (current build)

* Live Browserbase API calls of any kind.
* Session creation and browser control.
* Session replay download / HLS parsing.
* CDP log parsing into page title/text.
* Provider-signed attestations (Browserbase does not sign NTI evidence).
* Webhook/stream ingestion.

`PROPOSED_CAPABILITIES_AFTER_ACCESS` lists the interfaces a future implementation
could use once credentials and validated responses exist; they are not claimed
as supported today.

## Evidence basis vocabulary used by the receiver

| Term | Meaning in `receiver.py` reports |
| --- | --- |
| `synthetic` | Evidence explicitly declares `data_origin: synthetic` / `synthetic: true` and `provider: none`. It was generated locally, not by Browserbase. |
| `asserted` | A producer-declared claim (browser events, page content, observed effect) that the receipt binds but does not independently confirm. |
| `independently_verified` | A check the receiver performed with its own policy and the independent verifier: signatures, Merkle root, trust anchors, delegation/approval binding, evidence digest match, replay, revocation. This still does **not** establish Browserbase origin or real-world truth. |
