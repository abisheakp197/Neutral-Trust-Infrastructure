# Limitations and non-claims

- **No VAID tooling was run.** `vaid-mint` was not installed; no badge here was produced by VAID;
  none of this is a statement about VAID's implementation.
- **Replay is not addressed.** NTI receipts have no nonce, no counter and no receipt-level
  freshness field. A receipt replayed to a second receiver verifies there — correctly, since it is the same bytes and
  the same signature. Detecting replay needs a receiver-side store keyed on `receipt_id`, and NTI
  does not specify one. This is the largest unanswered item in the request.
- **Delegation attenuation against VAID's algebra is not tested.** NTI's own chain rule *is* measured
  on four `pq/7` vectors in both implementations (`EXPECTED_RESULTS.md` §4). What is missing is a
  VAID chain: `/7` checks narrowing against its own scope fields (`capability`, `amount_max`, and
  whatever the policy names in `unknown_scope_constraint`). VAID's scope may carry keys `/7` does not
  understand; those go to policy, not to the verifier. A test with a real VAID chain would show
  whether the two algebras agree, and has not been run.
- **Revocation is evidence-driven, not resolved.** `revocation_status` answers from a signed
  authority-state snapshot the caller supplies as a file, or from one the verifier fetches with
  `--authority-state-url`. A fetch is transport, not a second source of truth: the fetched object
  goes through the same signature, grant-binding, timeliness and `next_update` checks. A single
  response does not prove that no later statement was published; that remains a freshness limit,
  not a VAID interoperability result.
- **NTI has no hybrid scheme.** VAID documents an Ed25519 + ML-DSA hybrid path; this package did not
  receive, run or evaluate it, and makes no claim about it. `MAPPING.md` §5 describes only what an
  NTI-side hybrid profile would need; it is not implemented, and no schema has been written.
- **Not an endorsement.** Nothing here says VAID adopted NTI, or that NTI endorses VAID.
- **The mixed-signature question is open.** If VAID requires the record to be signed with the
  badge's own key, Option A in `MAPPING.md` §4 is unusable and Option B needs a rule neither
  specification has.
