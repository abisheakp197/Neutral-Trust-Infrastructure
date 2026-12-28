# Limitations

This file states plainly what the reference integration is, is not, and cannot
yet claim.

## 1. No Browserbase credentials, account, or live session

* There are no Browserbase API credentials in this repository and none were used.
* No Browserbase account, project, browser session, API call, SDK call or log
  fetch happened.
* Every browser evidence item is **synthetic** and says so. Not produced by Browserbase. The session id `synthetic-session-0001` is invented; it is not a Browserbase session identifier.
* Nothing here is an endorsement, certification or product claim by or about
  Browserbase.
* `UnavailableBrowserbaseAdapter` is the only implementation of the live adapter
  protocol. It supports nothing and raises `BrowserbaseLiveAccessUnavailable`.

## 2. What cryptographic checks do and do not establish

A `PASS` from the receiver establishes that:

* the receipt bytes are intact and the ML-DSA-87 signature verifies under the
  receiver-pinned key;
* the receipt was signed by an issuer the receiver accepted;
* the receipt commits to the effect digest the receiver itself expected;
* a signed delegation binds the receipt id/contract/effect/actor and covers the
  operation, effect and verification instant;
* a receiver-accepted approver signed this exact principal, contract, effect and
  window;
* the supplied evidence hashes to the digest committed by the signed receipt;
* identity, capability, operation, revocation and replay checks under the
  receiver's policy passed.

A `PASS` does **not** establish:

* that Browserbase produced the evidence, or that any Browserbase session
  existed;
* that the synthetic events describe a real browser run or a real page;
* that the page content is true, complete, lawful, or of good quality;
* that the producer's identity was verified beyond the receiver's pinned trust
  store (the trust anchor exchange is simulated locally);
* **evidence-source authenticity** — a digest and a signature do not prove origin;
* that the execution effect was independently observed by anyone other than the
  producer (the effect remains `provider_claim_only` / producer-asserted);
* compliance with any law, regulation or contract.

## 3. Revocation, expiry and time

* **Expired authority**: the receiver evaluates delegation and authorisation at
  the explicit `--now-ms` instant. The demo uses fixed 2026-12-22 timestamps.
  Verifying a valid bundle at `1766407200000` produces `FAIL` at
  `delegation_scope` and `authorization`. This is an expiry failure at the
  verification instant, not a finding of tampering.
* **Revoked authority**: the receiver applies its own policy list
  `revoked_authority_ids`. This repository does not use a normative NTI portable
  revocation document for `nti.delegation/2`; the receiver-local list stands in
  for a revocation feed. Do not describe this as a signed revocation or a
  protocol standard. Key revocation via the trust store is a separate mechanism
  supported by `nti_domain.trust`.
* The demo claims no clock accuracy beyond the fixed instants. Real deployments
  must decide clock skew, freshness windows and where `--now-ms` comes from.

## 4. Key handling

* Demonstration keys are generated locally under `run/.../keys/`, mode `0600`,
  and are gitignored. They are not production keys. The published public keys in
  `run/.../published-keys/` are copied by the receiver setup script; in a real
  deployment they must arrive out of band and be pinned independently.
* Private keys are never exported in the bundle. The receiver never reads them.
* The approver key is a file on the same machine, not a hardware token behind a
  person. The approval workflow is simulated.

## 5. Future Browserbase adapter contract only

* The contract documents confirmed public Browserbase interfaces (checked
  2026-12-28) and proposes a field mapping. The mapping has **not been validated**
  against real Browserbase responses.
* Session metadata fields are taken from public docs. Real responses can contain
  additional or changed fields; the adapter must fail closed on schema drift
  rather than guess.
* Session Logs are documented as CDP events (`SessionLog` objects). Extracting
  page title/text from them, ordering across pages, handling pagination,
  truncation, very large bodies and redaction of sensitive request/response data
  are **not implemented and not validated**.
* Session Replay, webhooks/streams, session creation, rate-limit retries and
  authentication/error paths are **not implemented**.
* Browserbase does not sign NTI receipts. A future adapter would still produce a
  producer-signed receipt; provider-attested evidence would require Browserbase
  to sign something, which is outside this repository's control.

## 6. Receiver and transport limitations

* Producer and receiver run on one machine in the demonstration. The code and
  state boundary is real (separate process, separate policy, no producer
  imports), but the filesystem and network boundary is not.
* The transport envelope (`nti.evidence.bundle/1`) uses a content checksum
  (`bundle_id`), which is not a signature. An edited envelope without a rebuild
  is rejected as "not adjudicated" (exit `65`); an attacker who rebuilds the
  envelope is caught by the signed receipt and evidence digest, as the
  `modified-evidence` demo shows.
* Replay memory is one JSON file owned by the receiver. Two receivers with two
  files each can accept the same receipt once.
* The receiver's `evidence` layer checks internal consistency and the committed
  digest; it does not validate the truth of browser events or content.
* Identity mismatch is tested as a policy rejection: the receipt is genuinely
  signed and bound, but the actor is not the identity the receiver accepts for
  this task. It is not a test of DID resolution or external identity proofing.
* The local Ed25519 approval and ML-DSA-87 agent keys are demonstration keys.
  Post-quantum signing uses the existing `nti_domain.receipts.build` /
  `nti_receipt.build_v4` interfaces with `ube-foundation` ML-DSA-87.

## 7. Synthetic fixture cannot validate Browserbase behaviours

Because the data is invented, this example cannot validate:

* real Browserbase session status sequences or metadata;
* real Session Log content, ordering or completeness;
* rate limiting, pagination, retries, timeouts, 401/403/404/5xx handling;
* replay availability or lifetime;
* whether any field mapping preserves the meaning of real evidence;
* any claim that Browserbase evidence has a particular signature or authenticity
  property.

Those require a Browserbase account, credentials, a real session, and validation
against official responses. Until then they remain **not yet validated**.

## 8. What requires Browserbase credentials/access

* Implementing and testing the live adapter (`acquire`), using only confirmed
  documented endpoints.
* Observing actual Session metadata and Session Logs JSON to validate the
  proposed mapping and write log parsing/extraction rules.
* Testing error handling with real HTTP status codes, rate limits and timeouts.
* Deciding whether Session Replay adds useful evidence and how to label it.
* Any statement about what Browserbase itself attests: today, nothing; the
  producer signs the receipt.

## 9. Status summary

| State | Items |
| --- | --- |
| **Implemented** | Synthetic producer, NTI adapter, delegation/approval flow, export bundle, independent receiver, receiver layers, reliance decisions, Browserbase contract stub, docs, tests. |
| **Tested** | Producer determinism and frozen fixture; adapter validation, digest recomputation, reuse of existing receipt builder, nti-conformance acceptance; eight receiver scenarios; receiver independence; contract fail-closed behaviour; secret and documentation checks. |
| **Synthetic** | All browser evidence, identity, delegation, approval and page content; fixed timestamps. |
| **Proposed** | Browserbase Session/Logs field mapping, acquisition boundary, provenance requirements, error handling, unsupported list. |
| **Not yet validated** | All live Browserbase behaviour, real metadata/log shapes, content extraction, replay, auth/error flows, provider-signed evidence. |
