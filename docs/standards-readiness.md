# Readiness against the eight gaps

A reviewer at a standards body asks one question in eight forms: *can someone
other than you do this?* This page answers each form with a file and a command,
and says plainly where the answer is no.

Nothing here is approved, certified, or adopted by anybody. A checklist that is
full is not a standard; it is a packet ready to be examined.

| # | Gap | Where it lives | State | What is still missing |
|---|---|---|---|---|
| 1 | Independent second implementation | `interop/second-implementation`, `tests/three-domain-interop/test_second_implementation.py` | Two implementations agree on canonicalisation, Merkle trees and seven receipt cases, in CI | A third implementer who is not the author |
| 2 | HSM-backed key management | `nti_domain/keys_hsm.py`, `tests/test_keys_hsm.py` | PKCS#11 signing inside a token with a non-extractable key, tested against SoftHSM 2.6.1; post-quantum keys behind a signing service | A hardware module, and a token that offers ML-DSA-87 |
| 3 | Mutual TLS | `nti_domain/service.py`, `test_mutual_tls.py` | Server requires a client certificate the CA signed, and binds its CN to the producer | Certificate lifecycle: issuance, rotation, revocation |
| 4 | Distributed receiver state | `nti_domain/state_postgres.py`, `test_state_postgres.py` | Two receivers on one database accept a receipt exactly once, proven from two processes | A second database, replication, and a documented failure model for partitioning |
| 5 | Distributed log | `nti_domain/log.py`, `test_log.py`, `test_log_replication.py` | Hash-chained append-only log, pull replication between two live receivers, divergence reported and refused | Merge policy: this detects divergence, it does not heal it |
| 6 | `/5` authority slot | `integrations/agentic-datacenter/nti_receipt.py`, `nti_domain/verify.py`, `test_receipt_v5.py` | The permission is a fifth Merkle leaf; a receipt for an effect nobody approved fails | Scope vocabulary beyond `capability_id`, which is the only member evaluated |
| 7 | Post-quantum authorisation throughout | `nti_domain/authorization.py`, `integrations/.../authorizations.py` | ML-DSA-87 and Ed25519, with a policy that refuses a classical signature | Nothing technical; the migration story is in `docs/NTI-PQ-MIGRATION.md` |
| 8 | Standards and legal agreements | `docs/legal/` | A packet, two contract templates marked NOT EXECUTED, a cover letter, a report template | Capacity. A minor cannot grant a licence, and no agreement has been executed |

## The two defects the work found

Both were found by tests written to check a design, and both were real:

1. **Replay could be accepted twice.** The receiver checked for a replay and then
   remembered the receipt. Two receivers sharing a database could both pass the
   check before either wrote, so both answered `PASS`. The insert is now the
   decision. A single-process SQLite file hid this completely.
2. **Canonicalisation was language-specific.** Python sorts keys by code point,
   JavaScript by UTF-16 code unit, so `U+1F600` and `U+FFFD` sort differently in
   the two. Two canonical forms of one document means two signatures for one
   document. The second implementation compares code points explicitly.

Neither would have been found by reading the specification again.

## Commands

    .venv/bin/python -m pytest packages/nti-three-domain/tests -q        # 126
    .venv/bin/python -m pytest tests/three-domain-interop -q             # 61
    .venv/bin/python -m pytest packages/nti-conformance/tests -q         # 79
    .venv/bin/python -m pytest integrations/agentic-datacenter -q        # 81

The token tests need `softhsm2` and its PKCS#11 module; the shared-state tests
need a PostgreSQL server at `NTI_POSTGRES_DSN`; the differential tests need
`npm install` in `interop/second-implementation`. Each skips with that
instruction in the reason rather than passing quietly, because a skip is not a
satisfied requirement.

## What a CEN reviewer would press on

* **One author.** Every implementation, the specification and the tests have one
  author. A second implementation written by the same person is weaker evidence
  than it looks, and the packet says so.
* **No implementation reports.** The document committees actually read is the
  report from someone who implemented the specification without help, and there
  are none. `docs/legal/IMPLEMENTATION-REPORT-TEMPLATE.md` is the form to fill.
* **No IPR statement.** It requires a person with capacity to make a patent
  commitment.
* **Scope vocabulary.** `/5` evaluates one scope member and reports the rest as
  unevaluated, which is honest and also narrow. A committee will ask for more,
  and inventing semantics now would be worse than leaving the gap visible.
