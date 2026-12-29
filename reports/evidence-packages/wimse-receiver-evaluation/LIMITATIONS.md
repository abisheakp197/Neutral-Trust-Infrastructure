# Limitations and nonclaims

## 1. A2 and A7 were the same defect, now closed

Before this revision, A2 and A7 returned PASS/0 when the receiver supplied only
the statement the grant names by content hash (`revocation_ref`), which records
no revocation, and did not supply a revocation statement that exists outside
the input. A7's revocation statement is issued later; A2's is a separate
statement that names the grant. The implementation selected the latest
*supplied* statement and treated it as the statement of record, and it read a
missing `next_update` as "current".

That disagreed with the supplied interpretation:

> No current-state evidence or holder unreachable: NOT EVALUABLE.

The exact cause was the rule, not a signature or a missing field. The supplied
statement was signed by the authority and content-bound to the grant, but it
made no claim about the present. The revocation statement was a separate
document bound by `authorization_id`, and it was absent from the input.

The correction is a clarification of `current` in
`docs/ietf/draft-abisheak-nti-receipts-01.md` and the two implementations: a
statement that leaves the grant live at the instant must carry `next_update` at
or after that instant. A statement that records a revocation at or before the
instant may omit `next_update`. A2 and A7 now return INCONCLUSIVE/2 in both
implementations; A0, which supplies a statement with
`next_update=2027-05-01T19:00:00Z`, still returns PASS/0. The runner reports
`mismatches=0 errors=0`.

**Live lookup added.** The CLI now accepts `--authority-state-url` (repeatable)
and fetches the statement at verification time. The fetch is transport only:
the response goes through the same schema, signature, grant-binding, timeliness
and `next_update` checks as a file, and the selected statement's source is
recorded under `claims.time.authority_state.selected_source`. A failed fetch is
an evidence gap and produces INCONCLUSIVE, not a usage error.

**Residual:** this closes the reported behaviour and the manual-file-only
limitation, not the general freshness problem. A single fetched statement still
does not prove that no later statement was published after it. `next_update`
bounds how long the response may be read, and the endpoint could serve an old
but still-valid statement inside that bound. An optional append-only publication
path now uses a pinned checkpoint key and a previous checkpoint to establish a
later revocation (see §8); it does not prove absence, and this package's A0–A9
runner does not use it. The transport is covered by local HTTP tests; the package
does not establish that a third party validated the endpoint or the verifier.

## 2. A3 is not itself the literal "expired at receipt time" case

A3 tests a delegation link that expires after the grant it was cut from. The
chain is invalid because a delegation may not outlive its parent. The action is
evaluated at 09:59:30, and the link's own expiry is 20:00; the grant expires at
17:00. That is a delegation-lifetime failure, but it is not the same as a link
that expires between issuance and arrival.

The exact timeline is now covered, separately from A0–A9:

- `interop/authorization-v7-vectors/33-delegation-valid-at-arrival` — live at
  09:59:30, PASS.
- `34-delegation-expired-before-arrival` — link expires at 16:00, arrival at
  16:30, FAIL.
- `35-delegation-expiry-boundary` — arrival exactly at 16:00, PASS: the expiry
  instant is inclusive.
- `36-delegation-expired-after-boundary` — arrival at 16:00:01, FAIL.
- `37-authority-expired-before-arrival` and `38-parent-grant-expiry` cover the
  grant window and the parent-chain interaction.

Those vectors are replayed by `test_authorization_v7_vectors.py`,
`authorization-v7.test.ts` and the Python/Node parity test. They are not part of
this package's 15-case A0–A9 runner, so do not read A3 as proving the exact
expired-at-arrival timeline. Cite 34/36 for that case.

## 3. WIMSE v3 does not carry authorization evidence

The WIMSE v3 projection commits an action, decision, receiver observation,
receipt identity, signing key id and anchor. It does not carry a delegation
chain, a scope object, or a revocation statement. W1–W5 therefore cannot answer
Steven's four scenarios.

The four scenarios are run against `nti.receipt.pq/7` in A0–A9. That is the rule
set that carries the grant, chain, policy and authority state. This package must
not be cited as evidence that WIMSE v3 implements delegation or scope
verification. It is evidence that NTI's separate authorization rule set does.

## 4. "Outside revocation evidence: REFUSE" needs the receiver's own record

A1, A4 and A8 return INCONCLUSIVE/2. A current revocation statement bound to the
grant establishes that the authority withdrew it; it does not establish when this
receiver applied the withdrawal, and ordering the two needs the receiver's own
signed `nti.revocation.application/1` record. Before 2026-12-26 these cases
returned FAIL/1, which failed a receiver on the authority's clock; the REFUSE
posture is now a receiver policy that supplies that record, and
`interop/revocation-application/` pins the FAIL/1, PASS/0 and INCONCLUSIVE/2
answers on one receipt.

The implementation does not have a general "refuse if revocation evidence is
outside the package" switch: it cannot know what the receiver did not supply.
When the evidence is missing, A6 returns INCONCLUSIVE/2. When only a historical
no-revocation statement is supplied, A2 and A7 return INCONCLUSIVE/2, because
that statement does not describe the present.

So the supplied interpretation is implemented for the case where the receiver
holds the revocation evidence and its own application record: it returns FAIL. It
is also implemented for the case where the evidence is absent: it returns
INCONCLUSIVE, not PASS. What it cannot do is prove that a document the receiver
never saw does not exist.

## 5. No independent third-party validation

Every run in this package was executed on this repository tree by the NTI
maintainer. The Python and TypeScript verifiers were written by the same author
from the same rule set. They share no code, but that is implementation
diversity, not an independent review. Larry, Steven, the WIMSE chairs and
Xinghua have not run these commands as part of this package.

No W3C, IETF, WIMSE, ISO, CEN or company approval is claimed.

## 6. Synthetic identities and times

The receipts use example operators (`org:example`, `org:example:authority`,
`org:example:ops`), example logs (`log:transparency:example-a`), example policy
ids and a synthetic 2027 timeline. They are test vectors, not production
records. The keys are public test keys; they are not production key custody
evidence.

## 7. What is not covered

- A live revocation service, holder-unreachable network test, or clock source.
- A delegation link that expires between issuance and arrival inside the A0–A9
  runner. The separate vectors 33–38 cover it (see §2), but the runner does not.
- A receipt whose producer signs with a different algorithm or key lifetime.
- A receiver that changes its own policy between the two runs. The package
  changes only the supplied authority state; policy, admission and keys stay
  fixed for A1/A2 and A7/A8.
- WIMSE v3 delegation, scope or revocation semantics, which the profile does not
  define.
- Any claim that the expected verdicts are the only defensible readings. They
  are the readings documented by the fixtures and the supplied receiver
  interpretation. A disagreement is the useful output.

## 8. Append-only publication is optional and narrow

`--require-append-only-revocation` makes the revocation question depend on an
`nti.authority-publication/1` record. The record must carry a checkpoint signed
by a receiver-pinned publication key, a complete entry list matching the
checkpoint root, and a previous signed checkpoint that is a prefix of the same
entries. A statement must be signed, bound to the grant, and issued between the
evaluation instant and the checkpoint.

This establishes a bound revocation when the record contains one. It does not
establish absence: a publisher can sign two inconsistent histories, and a
snapshot cannot prove that no statement exists outside it. A verified record
with no revocation leaves `revocation_status` `not_established`, so the mode is
a refusal to pass on a current endpoint statement, not a proof that the grant is
live. A verified record that does contain a revocation also leaves
`revocation_status` `not_established` unless the receiver supplies its own
`nti.revocation.application/1` record: the publication orders the authority's
withdrawal against the checkpoint, not against the receiver's decision.

The vector set is `interop/authority-publication-vectors/`; it is not part of
the A0–A9 runner. The endpoint-only case is INCONCLUSIVE, the record with the
later revocation is INCONCLUSIVE, and a record without a previous checkpoint or
with a root that does not match its entries is INCONCLUSIVE. A required
publication that cannot be fetched is INCONCLUSIVE.
