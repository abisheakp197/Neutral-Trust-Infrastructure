# Mapping: NTI verifier ordering and MolTrust's AAE revocation fixture class

This page maps two published structures onto each other field by field, and then states
which parts do not map at all. It is written for a reviewer who has both documents open.
Every NTI member named here exists in this repository at the commit recorded in
[`MANIFEST.sha256`](MANIFEST.sha256); every AAE member named here exists in
`fixtures/revocation-report-without-lookup-v1/` of
[MoltyCel/aae-conformance-vectors](https://github.com/MoltyCel/aae-conformance-vectors) at
commit `9b7cb53`.

The machine-readable form of the case-by-case table is [`crosswalk.json`](crosswalk.json).

## 1. The two questions are not the same question

The whole mapping turns on this, so it comes first.

**AAE step 8 asks a question about the relying party, now.** The envelope names a
`validity.revocation_check` endpoint. The relying party MUST query it and MUST reject when
the status cannot be determined. The answer is supplied out of band in
`context.revocation_responses`. An entry carrying `http_status` records that the endpoint was
asked and answered; an entry without one is a report with nothing behind it.

**NTI verifier ordering asks a question about the verifier's own past.** A party that both
applied a withdrawal and answered an authorization question has one committed history. NTI
asks where in that history the two events sit, and answers from a quorum-signed position, not
from a clock and not from anyone's timestamp.

Both questions are about revocation. They are not the same proposition, and neither answer
implies the other:

| | AAE step 8 | NTI verifier ordering |
|---|---|---|
| subject of the claim | the relying party's query, at verification time | the verifier's own committed history |
| evidence | a recorded HTTP lookup | a signed application record plus a quorum commit |
| what "unknown" means | the relying party has no answer, so it must not proceed | this verifier's knowledge at the instant is not established |
| what decides refusal | the verification algorithm (`MUST reject`) | the receiver's policy, over the evidence |
| can it be answered later | only by querying again, and the answer is about then | yes, from stored records, by anyone the verifier's membership is shown to |

A reviewer should read every row below with that table in mind. Where the two agree on a
disposition, they usually agree for different reasons.

## 2. Provenance of both sides

| | NTI side | AAE side |
|---|---|---|
| source | this repository, `interop/moltrust/` and `interop/verifier-ordering/` | `MoltyCel/aae-conformance-vectors` |
| pinned revision | the commit that added this package, which is also the commit that generated `MANIFEST.sha256` | commit `9b7cb530a192a808c3a6c06a815c2f11b1356408` (2026-12-30) |
| document | NTI receipt and verifier-ordering schemas, as implemented | `draft-kroehl-agentic-trust-aae-03`, published 2026-11-15 |
| fixture class | `scenario/` (four questions over one history) | `fixtures/revocation-report-without-lookup-v1` (seven cases) |
| executed here | yes, both implementations, see the README | the upstream checker only, by NTI, on a clone; see §7 |

## 3. Field mapping

### 3.1 Grant and authorization

| AAE member | meaning | NTI member | notes |
|---|---|---|---|
| `id` (`urn:uuid:…`) | identifier of the envelope | `receipt_id` | NTI cites a receipt by `receipt_id` and by its digest; the digest is what signatures and commits bind |
| `issuer` (`did:web:…`) | the party that signed | `authority.authorizer_id` plus `authority.authorizer_key_id` | AAE binds a DID; NTI binds a key id and resolves the name through the receiver's admission document |
| `credentialSubject.id` | the agent | `action.actor` | |
| `credentialSubject.aae.mandate.actions` | what may be done | `action.capability_id` | AAE carries a list; NTI names one capability per receipt |
| `mandate.scope` | free-form scope | `authority.scope.capability` | both are descriptive; neither is machine-checked as a constraint |
| `credentialSubject.aae.constraints.max_transaction_value` | an amount bound | `authority.scope.amount_max` plus `action.parameters.amount` | AAE checks the bound at step 7; NTI records the scope in the authority block |
| `validity.not_before` / `validity.not_after` | the envelope's window | `authority.authorized_at` / `authority.expires_at` | AAE's step 3 compares to `current_time`; NTI's `evaluation_time_validity` compares the instant to the authority block |
| `validFrom` | credential issue time | `issued_at` | both are claims by the signer |
| `validity.single_use` | replay bound | no receipt member | NTI's replay protection is not in the receipt; see §5 |

### 3.2 Revocation report, lookup, and application

This is where the two structures diverge most, and the divergence is the useful part.

| AAE member | meaning | NTI member | notes |
|---|---|---|---|
| `validity.revocation_check` | the endpoint the relying party must query | no receipt member | NTI does not name an endpoint in the receipt; the status source is named in the verifier's own record |
| `context.revocation_responses[id]` | the answer the relying party obtained | `authority-state.json` (`nti.authority-state/1`) | in AAE the answer is supplied to the verifier; in NTI the statement is a signed document the receiver already holds |
| `revocation_responses[id].http_status` | presence records that a query happened | **no equivalent** | NTI does not record transport. It records that the verifier acted, not that it asked |
| `revocation_responses[id].revoked` | the authority's answer | `authority-state.revoked_at` (present means withdrawn) | AAE reports a boolean; NTI reports an instant claimed by the authority |
| — | — | `nti.revocation.application/2`: `verifier.id`, `applied_at`, `revocation.status_source`, `revocation.status_record_digest`, `event.{id,logical_id,epoch,sequence}` | the verifier's own signed statement that it applied *this* withdrawal. There is no AAE counterpart: step 8 asks what the relying party knows now, and NTI asks what the verifier did then |
| — | — | `nti.verifier.commit/1`: `entry`, `entry_digest`, `acks[]`, `quorum`, `root`, `tree_size`, optional `anchor` | the quorum proof of *where*. This is the ordering evidence, and AAE has no equivalent member |
| — | — | `nti.verifier.membership/1` | the replica set the receiver is willing to believe, supplied by the receiver |

The consequence is worth stating plainly. **AAE can say that a relying party has no recorded
lookup; NTI can say that a verifier applied a withdrawal at a particular committed position.
Neither can say the other's sentence.**

### 3.3 Delegation chain

| AAE member | meaning | NTI member | notes |
|---|---|---|---|
| `mandate.delegation.delegator_did` | the parent's subject | `delegation[].issuer_id` | |
| `mandate.delegation.delegator_aae_id` | the parent envelope's `id` | `delegation[].parent_authorization_id` | NTI links to the authority's authorization id, not to a receipt id |
| `mandate.delegation.depth` / `max_depth` | position in the chain, and the bound | `policy.max_delegation_depth` | NTI carries the bound in the receiver's policy, not in the receipt |
| `mandate.delegation_policy.max_depth` | a root's permission to delegate onward | no receipt member | the receiver's policy supplies the depth bound |
| step 9 ancestor walk | verifies every ancestor, including step 8 for each | `delegation_validity` dimension | NTI's delegation check is a receipt dimension, not a separate walk over supplied envelopes |
| `delegation[].signature` | the delegator's signature | `delegation[].signature` (`nti.delegation/1`) | both are signed links |

The existing AAE fixture class does not exercise delegation: the AAE in it is a root
envelope with no `mandate.delegation`. The comparison above is therefore structural, taken
from the draft and from vectors 06-11, and **not** exercised by this package. Delegation is
listed here so a reviewer can see where the two structures would meet, not to claim it has
been tested.

### 3.4 The decision and its order

| | AAE | NTI |
|---|---|---|
| the decision | the verifier's `ACCEPT` at step 8 (and the preceding steps) | the receipt, plus the `authorization_decision` dimension |
| when it was made | `current_time`, supplied by the caller | the instant the policy selects (`observed_status.recorded_at` here) |
| what orders it against a revocation | nothing: step 8 is evaluated at `current_time` and the question of what the relying party knew earlier is not asked | `nti.verifier.commit/1` for the decision event, compared by committed position with the commit for the application event |
| the answer when nothing orders them | not applicable | `not_established`, exit 2, with a reason |

## 4. The five events, kept apart

The brief for this package asked for these to be distinguished, and the distinction is what
keeps the two systems from being confused with one another:

| event | who can establish it | AAE | NTI |
|---|---|---|---|
| the withdrawal was **issued** | the authority, by signing a statement | `revoked: true` in the endpoint's answer | `authority-state.revoked_at`, signed |
| the withdrawal was **received** by the verifier | the verifier, by signing a receipt for it | not modelled | `nti.revocation.receipt/1` and `nti.revocation.application/3`'s `received` block |
| the withdrawal was **applied** by the verifier | the verifier, by signing an application record | not modelled | `nti.revocation.application/2` with `applied_at` |
| the authorization decision was **committed** | the verifier's replica set, by quorum | the verifier's own output; nothing durable is claimed | `nti.verifier.commit/1` with kind `authorization.decision` |
| the **order** of the two | the verifier's committed history | not asked | the comparison of two commits in one log, one epoch |

Two things follow, and both are stated in
[`interop/verifier-ordering/README.md`](../verifier-ordering/README.md) and in the docstring of
`packages/nti-conformance/src/nti_conformance/ordering.py`:

- **A later revocation does not retract an earlier decision.** The scenario's case B is the
  pin: the withdrawal is committed at position 3 and the decision at position 2, and the
  answer stands. Nothing in NTI reads the authority's `revoked_at` to decide this.
- **A quorum proves order, not truth.** The replicas may be dishonest in the Byzantine
  sense; the design is crash-fault. What the commit proves is that at least `quorum.required`
  members signed this entry at this position under this membership.

## 5. What an independent verifier can conclude

From the NTI material in this package, a verifier that holds the receiver's own trust
material (keyring, membership, policy, admission, the authority statement) can conclude:

1. that the receipt is intact and signed by the key it names;
2. that the withdrawal statement in hand is the one the verifier's record names
   (`status_record_digest`), or that it is not;
3. that the verifier's record of applying it is signed by the verifier the receiver accepts;
4. that a quorum of the receiver's configured replicas committed that record at a stated
   position in a stated epoch;
5. that the decision was committed at a stated position in the same log and epoch;
6. therefore, which of the two came first **in that log**, or that the evidence does not
   establish it.

From the AAE material in the upstream fixture class, a verifier can conclude that the relying
party has, or has not, a recorded answer to its step-8 query, and what that answer was.

## 6. What neither can conclude

- That the authority's statement is **true**. A valid signature proves the signer said it.
- That the verifier was **honest** about `applied_at`, or about having applied anything. The
  record is the verifier's claim; the commit proves when the claim entered the log, not that
  the underlying action happened.
- That the **replicas are independent operators**, or honest. Membership is the receiver's
  belief, and a quorum can commit a lie.
- That the decision was **correct, permitted, or executed**. That is the authorization layers'
  business, and the receipt's.
- That a revocation being issued **retroactively invalidates** an earlier decision. Only the
  order of the verifier's own events speaks to that, and only about that verifier.
- That consensus ordering proves anything about the **physical world**. A log orders records.
- Anything at all about a party whose key the receiver does not already accept.

## 7. Where the structures do not align

Recorded rather than smoothed over. The first three are differences in what the systems are
for; the last two are limits of this package.

1. **R03: a report of revoked without a lookup.** AAE rejects with `revoked`; NTI reports
   `not_established`. AAE believes a revocation report in the fail-closed direction even with
   nothing behind it; NTI will not conclude in either direction from a report it cannot bind.
   Both refuse to accept. Only one concludes that the grant is revoked. This is the one row in
   [`crosswalk.json`](crosswalk.json) marked `nti_agrees: "no"`, and it should stay that way:
   changing either behaviour to make the row green would weaken a verifier.
2. **Where refusal lives.** AAE makes refusal part of the verification algorithm (step 8,
   `MUST reject`). NTI keeps the evidence verdict and the receiver's decision apart: an
   `INCONCLUSIVE` report becomes `HOLD` or `REFUSE` only when a receiver policy says so
   (`nti.receiver.decision/1`, dispositions `ACCEPT_EVIDENCE_ONLY` / `HOLD` / `REFUSE`).
   A receiver that requires revocation evidence reaches the same refusal; the difference is
   that the refusal is a recorded, attributable decision rather than an exit code.
3. **C02 and C03: same disposition, different proposition.** Both accept C02 and both refuse
   C03, and in neither case does one answer confirm the other. A shared test should report
   these as two findings, not one.
4. **C04 has no NTI analogue.** NTI does not model an HTTP status, and this package does not
   propose adding one. An unreachable endpoint is a fact about a query; NTI's question is a
   fact about a committed history.
5. **The two adapted cases are not here.** The collaborator identified two further cases for
   a shared handover example and expects to publish them in the first week of January 2027.
   They are not in this package and no expected result is claimed for them. See
   [`PENDING.md`](PENDING.md).

## 8. What would a wire-level adapter require

Nothing in this package parses an AAE, and no adapter is proposed. For the record, a
wire-level bridge would have to settle at least: which DID resolution a `did:web` issuer needs
before an NTI key id can be bound to it; whether an AAE's `id` or its JWS digest is the
identifier a commit should cite; how `revocation_responses` (a lookup the relying party
performs) relates to an application record (a statement the verifier signs); and which party
signs the application record when the relying party is not the verifier that answered. Each of
those is a design question with a security consequence, and none of them is answered by the
comparison in this document. The proposed test is at the level of questions and
dispositions, which is the level at which the two systems can be compared without inventing
a mapping.
