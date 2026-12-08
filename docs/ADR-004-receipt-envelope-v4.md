# ADR-004: the `nti.receipt.pq/4` envelope

Status: accepted, 2026-12-07. Supersedes the envelope shape of
`nti.receipt.pq/3`, which stays verifiable.

## Context

`/3` commits to four opaque digests in `leaves` and carries a free-form
`diagnostics` object. That is enough for a verifier that has this repository,
and not enough for anyone else. An interoperability partner reading a receipt
had to ask what the fields meant, which defeats the purpose of a receipt that a
third party can check without trusting the issuer.

## Decision

Adopt the envelope agreed with the AMEP exchange, identified as
`nti.receipt.pq/4`:

- `receipt_id`, `issued_at`: identity, inside the signature, so neither can be
  re-labelled afterwards.
- `action`: `actor`, `capability_id`, `capability_token_ref`, `payload_hash`.
- `decision`: `Allow` or `Deny`, the enforcement outcome only.
- `observed_status`: `reported_mode`, `reason_code`, `source_id`,
  `response_digest`, `revoked_at`, `recorded_at`.
- `signing_key_id`, `merkle_root`, `signature`.

`merkle_root` is computed from the four components that the receipt already
carries, so a verifier recomputes it from what it was given. `/3` asks the
verifier to trust a `leaves` list; `/4` does not.

`decision` is enforcement. Whether the evidence holds up is the verifier's
finding and is never inside the receipt: `evidence_verdict` is `PASS`, `FAIL` or
`INCONCLUSIVE`, reported by whoever checked the signature.

## Consequences

- `/3` and `/2` receipts keep verifying. Nothing already issued becomes
  unverifiable.
- The gate adapter (`integrations/agentic-datacenter/adapter.py`, `pq_receipt`)
  now emits `/4`. `/4` gained an optional `diagnostics` member for exactly this
  reason: `observed_status` is the one status an executor reads, and
  `diagnostics.chain` keeps every link the engine reported, so the migration
  loses nothing. `diagnostics` is inside the signature and outside the Merkle
  root — the root stays a four-leaf commitment an executor can recompute.
- `action.signer_id` was added after the first `/4` revision, because without it
  the AMEP same-operator case was a manifest-level claim rather than a
  receipt-level one. It is now inside the signed body. The comparison it enables
  relies on a convention: `actor` is a URI of the form `scheme:id@operator`.
  Where an issuer's actor strings do not follow that form, the claim is
  unanswerable, and a verifier must say so rather than infer an operator from a
  name. Clients written against the first `/4` revision, which had no
  `signer_id`, are reported as missing a field (`INCONCLUSIVE`), not as failing.
- Receipts must be generated with `ube-foundation` **0.5.0 or later**. The 0.4.x
  core signs the pre-standardisation Dilithium variant: correct key and
  signature sizes, valid under its own verifier, rejected by any FIPS 204
  implementation. This was observed while producing the interop set, from a
  venv that had resolved 0.4.2 — six receipts signed correctly and verified
  internally, and every one of them rejected by `dilithium-py`. The version is
  therefore part of the artifact's meaning, not an implementation detail.
