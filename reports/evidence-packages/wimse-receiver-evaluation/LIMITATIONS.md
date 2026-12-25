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
but still-valid statement inside that bound. Proving absence of a later
statement needs an append-only publication or a trusted freshness service.
Neither is in this package. The transport is covered by local HTTP tests; the
package does not establish that a third party validated the endpoint or the
verifier.

## 2. A3 is not a literal "expired at receipt time" case

A3 tests a delegation link that expires after the grant it was cut from. The
chain is invalid because a delegation may not outlive its parent. The action is
evaluated at 09:59:30, and the link's own expiry is 20:00; the grant expires at
17:00.

That is a delegation-lifetime failure, but it is not the same as a link that
expires between issuance and arrival. No fixture in `interop/authorization-v7-vectors`
tests the latter. A4 covers revocation before the action. The request's
"expired or revoked" wording is therefore covered in two parts:

- expiry/lifetime: A3, with the distinction above;
- revocation: A4.

Do not read A3 as proving that a wall-clock-expired delegation is rejected at
receipt time. The general rule is implemented, but this package does not contain
a fixture for that exact timeline.

## 3. WIMSE v3 does not carry authorization evidence

The WIMSE v3 projection commits an action, decision, receiver observation,
receipt identity, signing key id and anchor. It does not carry a delegation
chain, a scope object, or a revocation statement. W1–W5 therefore cannot answer
Steven's four scenarios.

The four scenarios are run against `nti.receipt.pq/7` in A0–A9. That is the rule
set that carries the grant, chain, policy and authority state. This package must
not be cited as evidence that WIMSE v3 implements delegation or scope
verification. It is evidence that NTI's separate authorization rule set does.

## 4. "Outside revocation evidence: REFUSE" is conditional

A1, A4 and A8 return FAIL/1 only when a current revocation statement is supplied
and bound to the grant. The implementation does not have a general "refuse if
revocation evidence is outside the package" switch: it cannot know what the
receiver did not supply. When the evidence is missing, A6 returns
INCONCLUSIVE/2. When only a historical no-revocation statement is supplied, A2
and A7 return INCONCLUSIVE/2, because that statement does not describe the
present.

So the supplied interpretation is implemented for the case where the receiver
holds the revocation evidence: it returns FAIL. It is also implemented for the
case where the evidence is absent: it returns INCONCLUSIVE, not PASS. What it
cannot do is prove that a document the receiver never saw does not exist.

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
- A delegation link that expires between issuance and arrival (see §2).
- A receipt whose producer signs with a different algorithm or key lifetime.
- A receiver that changes its own policy between the two runs. The package
  changes only the supplied authority state; policy, admission and keys stay
  fixed for A1/A2 and A7/A8.
- WIMSE v3 delegation, scope or revocation semantics, which the profile does not
  define.
- Any claim that the expected verdicts are the only defensible readings. They
  are the readings documented by the fixtures and the supplied receiver
  interpretation. A disagreement is the useful output.
