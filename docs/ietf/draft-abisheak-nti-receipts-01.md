---
title: "Decision Receipts for Automated Agent Actions"
abbrev: "NTI Receipts"
docname: draft-abisheak-nti-receipts-01
category: info
submissiontype: IETF
ipr: trust200902
area: sec
keyword:
  - post-quantum
  - ML-DSA
  - agent authorization
  - audit
author:
  - name: Abisheak P
    organization: Neutral Trust Infrastructure
    email: abisheakp197@gmail.com
normative:
  RFC2119:
  RFC3339:
  RFC6962:
  RFC3161:
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    target: https://doi.org/10.6028/NIST.FIPS.204
    author:
      - org: NIST
    date: 2024-08
informative:
  RFC8725:
  WIMSE:
    title: "Workload Identity in Multi-System Environments"
    author:
      - org: IETF
    target: https://datatracker.ietf.org/wg/wimse/
...

--- abstract

Automated agents act on behalf of principals, and the record of what they
were authorised to do is currently produced by the party that benefits from
it being believed.  This document defines a signed decision receipt: a JSON
object committing to the action authorised, the decision, the status the engine
observed, and the operator that signed, verifiable offline by any third party
holding only the issuer's public key and an implementation independent of the
issuer's.  It also specifies
the property that makes such receipts checkable in practice: an algorithm
identifier is a claim, and only verification by an implementation independent
of the issuer establishes which algorithm a key actually is.

--- middle

# Introduction

When an agent performs an action, three questions follow it: what was asked,
what was decided, and who decided it.  Today the answers live in logs held by
the operator, in a format of the operator's choosing, attested by nobody.
A party that must rely on such a record is trusting the party that wrote it.

A receipt changes that by making the record a signed object.  It does not
prove the decision was correct, nor that the action was carried out.  It
proves that a specific decision was made, over specific inputs, at a specific
time, by the holder of a specific key, and that none of it was altered
afterwards.

The format is presented here because implementations of the algorithms
involved are now shipping, and because a defect class exists that no
self-test detects: an implementation may name one algorithm while computing
another, with identical output sizes, and pass every internal check.  Section
5 specifies the requirement that closes it.

# Conventions and Terminology

The key words MUST, MUST NOT, SHOULD, and MAY are to be interpreted as
described in [RFC2119].

Receipt: a signed JSON object recording one decision.
Issuer: the party that signs a receipt.
Verifier: any party that checks a receipt without access to the issuer's
systems.
Body: the receipt with the `signature` member removed.
Canonical body: the body serialised per Section 4.

# Receipt Format

A receipt is a JSON object with the following members.  All are required
unless marked optional.

| Member | Type | Description |
|---|---|---|
| `schema` | string | `nti.receipt.pq/4`. |
| `receipt_id` | string | Identifies this receipt.  Inside the signature. |
| `issued_at` | string | RFC 3339 UTC timestamp.  Inside the signature. |
| `action` | object | What was authorised; see below. |
| `decision` | string | `Allow` or `Deny`.  The enforcement outcome. |
| `observed_status` | object | What the engine established about the grant; see below. |
| `signing_key_id` | string | `sha256:` followed by the digest of the signing public key. |
| `merkle_root` | string | Lowercase hex root over four digests derived from the receipt (Section 4). |
| `diagnostics` | object, optional | The delegation chain the decision rested on, as the engine reported it. |
| `signature` | object | `alg`, `value`.  Excluded from the signed body. |

The `action` member carries `actor`, `signer_id`, `capability_id`,
`capability_token_ref` and `payload_hash`, the last being the hex SHA-256 of
the action payload that was authorised.

`signer_id` names the operator that ran the signer.  An `actor` SHOULD be a URI
of the form `scheme:id@operator`; when it is, a verifier answers the question
"did the agent and the signer run under one operator" by comparing the operator
in `actor` with `signer_id`.  When `actor` does not carry an operator, the
question is unanswerable, and a verifier MUST NOT infer an operator from a name.
The distinction matters: an assessor signing for another party's agent and a
sidecar signing for its own operator are different trust positions, and a
receipt that does not say which one it is cannot be read.

The `observed_status` member carries `reported_mode`, `reason_code`,
`source_id`, `response_digest`, `revoked_at` and `recorded_at`.
`reported_mode` says how the status was obtained -- `policy_constant`,
`assumption`, `none`, `not_attempted`, or a wired source such as
`revocation_service`.  `reason_code` says what came back -- for example
`active`, `revoked` or `unknown`.  The pair is why a refusal can be read: a
denial because a grant is revoked and a denial because nobody checked are
different facts, and a verdict alone cannot distinguish them.

`diagnostics` preserves what a summary cannot.  `observed_status` is the one
status an executor reads; `diagnostics` keeps every link of the delegation
chain as the engine reported it, so compressing the summary loses no evidence.
It is inside the signature and outside the Merkle root, for the reason given in
Section 4.

A receipt that states a verdict without stating what was established is not
evidence of authorisation; it is evidence of an opinion.

## Earlier versions

`nti.receipt.pq/3` and `nti.receipt.pq/2` receipts verify under the procedure
of this document for those versions: `/3` carries `leaves`, `merkle_domain`,
`recorded_at`, a `decision` object and `diagnostics`; `/2` is `/3` without
`recorded_at`.  A verifier MUST continue to accept them, and MUST NOT report
them as `/4`: the shape it checked has to be the shape it reports.

# Canonicalisation and Commitment

The signed input is the canonical body: the receipt without `signature`,
serialised with sorted keys, no insignificant whitespace, separators `","`
and `":"`, and non-ASCII characters preserved as UTF-8 rather than escaped.
Everything in a `/4` receipt is inside the signature, including `diagnostics`.

`merkle_root` commits to four digests derived from the receipt itself, in this
order:

~~~
digest_action   = SHA-256(canonical(         action   ))
digest_decision = SHA-256(canonical({"decision": decision}))
digest_status   = SHA-256(canonical(observed_status   ))
digest_identity = SHA-256(canonical({"receipt_id": receipt_id,
                                     "issued_at":  issued_at}))

leaf_X          = SHA-256("nti-s5-leaf-v1:" || digest_X)
~~~

where `SHA-256` is computed over the octets and `canonical(X)` is the
canonical serialisation of `X` as defined above. The leaf is the digest of the
component's canonical bytes, domain-separated by one further hash. An
implementation that hashes the canonical bytes once, prefix included, computes a
different root; so does one that feeds a leaf's hex text into the tree instead of
its 32 bytes. Both mistakes are easy and silent, which is why Section 8 carries a
vector.

The tree over those four leaves is RFC 6962 in shape -- ordered leaves, an odd
node promoted unchanged, never duplicated -- with domain separation fixed:

~~~
node_digest(l,r) = SHA-256("nti-s5-node-v1:" || l || r)
~~~

These prefixes are not the octets RFC 6962 uses.  A verifier applying the RFC
6962 prefixes will compute a different root, which is why a `/3` receipt
carries `merkle_domain` and a verifier MUST refuse any other pair.  `/4` fixes
the prefixes in this document and carries no `merkle_domain` member.

A `/4` receipt carries no `leaves` array.  The verifier derives the four
digests from members the receipt already carries, which is the difference
between a commitment that can be checked and a list that must be believed.  A
verifier that cannot re-derive a leaf has not verified the root.

`diagnostics` is deliberately outside the root.  The root is a four-leaf
commitment an executor can recompute cheaply; `diagnostics` may carry a chain
of arbitrary depth.  Excluding it from the root does not weaken it: it is
inside the signed body, so a chain cannot be edited or removed after signing.

# Canonical Forms

Two canonical JSON forms appear in this space, they are not interchangeable, and
a signature over one is not a signature over the other. This section names both
and fixes which is which.

`nti.canonical.sorted-keys/1` is the form `/2` through `/6` use: keys sorted by
Unicode code point, no insignificant whitespace, separators `","` and `":"`,
non-ASCII characters written as UTF-8, and numbers written as Python's `repr`
(`2.0` stays `2.0`).

`nti.canonical.jcs/1` is RFC 8785: keys sorted by UTF-16 code unit, the same
whitespace and separator rules, and numbers written by the ECMAScript rule
(`2.0` becomes `2`, `1e21` becomes `1e+21`).

| Document | `sorted-keys/1` | `jcs/1` |
|---|---|---|
| `{"b":1,"a":2}` | `{"a":2,"b":1}` | `{"a":2,"b":1}` |
| `{"protocol_version":2.0}` | `{"protocol_version":2.0}` | `{"protocol_version":2}` |
| `{"\uE000":1,"\u{1F600}":2}` | astral key first | BMP key first |
| `-0` | `-0.0` | `0` |
| lone surrogate | permitted | refused: not valid Unicode |

The two agree on documents made of integers and strings, which is most receipts
and which is why a mismatch can survive a test suite. They disagree the moment a
non-integer number or an astral code point appears, and the disagreement is
silent: both sides verify their own bytes and report the other side's signature
as invalid.

A producer MUST state which form it signs. A verifier MUST canonicalise with the
form the document declares and MUST NOT fall back to the other, because a
fallback turns "I cannot check this" into "this signature is invalid". A format
that signs RFC 8785 bytes MUST NOT be described as JCS while its verifier
canonicalises the other way; the defect is in the name, and it is cheap to fix
and expensive to discover later.

`jcs/1` carries one further refusal. It canonicalises the IEEE-754 double a
parser produces, so an integer literal a double cannot hold exactly -- `2^53+1`,
or anything above the range in which doubles are spaced by one -- cannot be
written without changing it. Writing the digits anyway produces a document whose
reader parses back a different number, computes different bytes, and reports a
valid signature as invalid. A canonicaliser MUST refuse such a value, naming it,
and MUST NOT round it silently or re-serialise the rounded value. A producer that
needs the digits exactly MUST carry them as a string.

Test vectors for both forms, with expected octets produced by the `jcs` package
on PyPI rather than by this project, are in `interop/jcs-vectors/`, together with
the documents both forms must refuse.

# Decision and Evidence Verdict

Two questions are easily confused in an audit record, and keeping them apart is
the point of `/4`.

| | `decision` | `evidence_verdict` |
|---|---|---|
| Question | What did the engine enforce? | Does the record of it hold up? |
| Values | `Allow`, `Deny` | `PASS`, `FAIL`, `INCONCLUSIVE` |
| Stated by | the issuer, inside the signature | the verifier, after checking |
| Meaning | enforcement | integrity |

`decision` is never a judgement about the quality of the evidence, and
`evidence_verdict` is never a member of a receipt.  An issuer that reports its
own evidence verdict is marking its own paper; the claim is worth reading
precisely because a different party made it.  An executor reads `decision` to
know what was allowed.  An auditor reads `evidence_verdict` to know whether to
believe the record.

`INCONCLUSIVE` is not a soft `FAIL`.  It means the verifier could not reach a
finding: an unrecognised schema, an algorithm this build does not implement, or
a required member absent.  Reporting absence as `FAIL` would state that the
evidence is false when it is merely missing, and a reader acts differently on
each.

# Authorized Execution

`PASS` answers a question about bytes. It does not answer whether the effect the
receipt describes was authorised, and a verifier that lets a reader believe
otherwise has overstated what it checked. This section fixes the dimensions that
separate the two questions, and the rule that a receipt MUST NOT contradict
itself and pass.

| Dimension | Question | Values |
|---|---|---|
| `receipt_integrity` | do the bytes and the root hold up? | established, contradicted, not_established |
| `signature_validity` | does the signature verify over the canonical body? | established, contradicted, not_established |
| `signer_identity` | is the signing key bound to the claimed signer? | established, contradicted, not_established |
| `authority_validity` | does the authority object verify and cover the effect? | established, contradicted, not_established, not_applicable |
| `authorization_decision` | does the decision agree with the status the receipt carries? | established, contradicted, not_established, not_applicable |
| `observed_execution_effect` | what does the receipt say happened? | established, not_established, not_applicable |
| `expected_effect_match` | does it match the effect the authority approved? | established, contradicted, not_established, not_applicable |
| `evaluation_time_validity` | was the authority live at a named instant? | established, contradicted, not_established, not_applicable |

`not_applicable` is reserved for a dimension the receipt's schema does not ask.
Revisions 2 and 3 carry no observed status and no authority object, so the five
dimensions that read a decision, a status or an authority -- `authority_validity`,
`authorization_decision`, `observed_execution_effect`, `expected_effect_match` and
`evaluation_time_validity` -- are not part of their rule set. Their bytes are still
checked, so `receipt_integrity` and `signature_validity` still answer, and
`signer_identity` still answers from `signing_key_id` whenever the caller names the
key it expects. It is not a softer `not_established`: a revision 4 or later receipt
that omits the field a dimension needs is `not_established`, because the schema does
ask and the evidence does not answer.

`not_established` and `contradicted` are different answers and MUST NOT be
collapsed. A missing revocation time is `not_established`: nobody said when the
withdrawal took effect. A withdrawal time earlier than the receipt's own
`issued_at`, on a receipt whose decision is `Allow`, is `contradicted`: the
receipt says two things that cannot both be true. The first is `INCONCLUSIVE`;
the second is `FAIL`.

The contradiction rule is normative and local: it needs no trust store and no
second document.

> A receipt whose `decision` is `Allow` and whose `observed_status.revoked_at`
> is present and not later than the receipt's `issued_at` MUST be reported as
> `FAIL`, naming both timestamps. A verifier MUST NOT report such a receipt as
> `PASS`.

The rule is deliberately narrow. It does not decide whether the gate was entitled
to allow, and it does not treat a revoked status as evidence about any other
receipt. It says only that this document, read on its own, does not support the
decision it records.

Two further requirements follow from the same principle:

* A verifier MUST state, in output a reader sees, that its verdict is not an
  authorization claim. A `PASS` that a reader can mistake for "the effect was
  authorised" is worse than an `INCONCLUSIVE`.
* A verifier MUST NOT infer the evaluation instant. A rule that governs
  authority at signing and a rule that governs it at acceptance give different
  answers over identical bytes, and which rule applies is the receiver's
  decision, not a property of the evidence. Where an instant is required and
  absent, the answer is a usage error, not a verdict.

`nti.receipt.pq/6` is the profile that asks the question. Its shape is `/5`, and
the difference is that a `/6` receipt is a claim about authorized execution, so
an unresolved authorization dimension is `INCONCLUSIVE` rather than a pass.

## The questions /5 and /6 cannot ask

The eight dimensions above are answerable from the receipt and the objects a
receiver already holds, and that is what makes them useful. They are also, for
the same reason, incomplete: five questions a receiver needs to answer have no
place in a `/5` or `/6` document, and no verifier can recover them by looking
harder at the same bytes.

| Question | Why `/5` and `/6` cannot answer it |
|---|---|
| Was the capability the action used within the authority's `scope`? | `scope` is carried and is never read. A grant bounded to `reports:read` admits an action on `transfers:write` |
| Did the authority reach the principal that acted? | The grant names `authorizer_id` and no subject, so a grant issued to one party can be presented by another |
| Was any authority delegated, and did each step narrow? | there is no place for a chain, so attenuation is unchecked |
| Was the grant live, on evidence the issuer did not write? | `revocation_at` and `observed_status` are written by the issuer of the decision under examination; the receipt is being asked to certify itself |
| Which rule was the decision taken under, and does the receiver accept that rule? | a policy is named in prose if at all; the receiver has no document to compare |

The first of these was measured, not argued: at revision `0.6.0` a `/5` receipt
whose authority was bounded to `reports:read`, whose action asked for
`transfers:write`, and whose payload matched the approved digest, verified
`PASS`. Every object in it was authentic. The scope field was simply never read
by anything.

`nti.receipt.pq/7` closes the five, and adds nothing else. It is `/5` with the
authority's subject, the rule it was decided under, a reference to revocation
evidence, and a chain, plus the three questions those members make answerable.

## `nti.receipt.pq/7`

The envelope is `/5` with one member added and one member's shape replaced.

| Member | Change from `/5` |
|---|---|
| `authority` | schema `nti.authority/2`: adds `subject_id`, `policy`, `revocation_ref` |
| `delegation` | new; an array of `nti.delegation/1` links, empty when the grant names the actor directly |
| `merkle_root` | computed over six leaves: the four of `/4`, the authority, and `{"delegation": [...]}` |

The `nti.authority/2` object:

| Member | Meaning |
|---|---|
| `authorizer_id`, `authorizer_key_id`, `signature` | who granted it, and under which key |
| `subject_id` | the principal the grant was issued to. Without it no chain can be anchored |
| `authorization_id` | `sha256:` of the object without `signature` and without itself |
| `approved_effect_digest` | the effect approved, as the same digest the action carries |
| `scope` | what the subject may do: a capability and a set of named bounds |
| `authorized_at`, `expires_at` | the window the grant is live in |
| `policy` | `policy_id`, `version`, `digest`, `evaluate_authority_at`: which rule, and when authority is judged |
| `revocation_ref` | what the authority's statements about this grant must be bound to: the `sha256:` of one statement, or the grant's `authorization_id`, or `null` |

An `nti.delegation/1` link:

| Member | Meaning |
|---|---|
| `delegation_id` | `sha256:` of the link without `signature` and without itself |
| `issuer_id`, `issuer_key_id`, `signature` | the party narrowing the authority, and its key |
| `subject_id` | who receives the narrowed authority |
| `scope` | what the receiver may do, which MUST be within the issuer's scope |
| `issued_at`, `expires_at` | the window, which MUST be within the issuer's |
| `parent_authorization_id` | the grant or link above it. The chain is a sequence, and each link names the one it attenuates |

## The thirteen dimensions of /7

`/7` asks the eight questions of `/5` and five more. A verifier answering a `/7`
receipt MUST answer all thirteen and MUST report which rule set it answered
under: the same receipt bytes are judged against eight questions by a `/5`
verifier and thirteen by a `/7` verifier, and a report that does not say which is
not comparable with another report.

| Dimension | Question | Values |
|---|---|---|
| `receipt_integrity` | do the bytes and the root hold up? | established, contradicted, not_established |
| `signature_validity` | does the signature verify over the canonical body? | established, contradicted, not_established |
| `signer_identity` | is the signing key the one the receiver expected? | established, contradicted, not_established |
| `authority_validity` | does the grant verify, cover the instant, and name a subject? | established, contradicted, not_established |
| `capability_validity` | does the effective scope admit this capability and these parameters? | established, contradicted, not_established |
| `delegation_validity` | does every link verify, narrow, stay in window, and reach the actor? | established, contradicted, not_established |
| `revocation_status` | does a bound, signed statement place the grant live at the instant? | established, contradicted, not_established |
| `policy_compliance` | is the named policy the one held, and is it satisfied? | established, contradicted, not_established |
| `authorization_decision` | does the decision agree with the status the receipt carries? | established, contradicted, not_established |
| `expected_effect_match` | does it match the effect the authority approved? | established, contradicted, not_established |
| `observed_execution_effect` | what does the receipt say happened? | established, not_established |
| `evaluation_time_validity` | was the grant live at a named instant? | established, contradicted, not_established |
| `receiver_admission` | does this receiver's admission policy accept the evidence? | established, contradicted, not_established |

`authorized execution` is `established` only when all thirteen are, and
`contradicted` when any is. It does not read `PASS`. `PASS` is a statement about
bytes; `established` is a statement about every question the rule set asks, and
the two are reported separately so that neither is read as the other.

A `/7` receipt is a claim about authorized execution, so a verifier MUST treat an
unresolved dimension as `INCONCLUSIVE` unless the caller has said otherwise. An
unresolved dimension here is not a gap in the tool: it is what the evidence does
not answer.

### Scope and attenuation

A scope is a capability and a set of named bounds. Two rules, both normative:

> A scope `S_child` is within `S_parent` when every bound `S_parent` carries
> appears in `S_child` narrowed, and every capability `S_child` names is named by
> `S_parent`. A bound that `S_parent` carries and `S_child` omits is a widening,
> not an absence: the parent said "at most 5000" and the child said nothing.

> A verifier MUST judge the action against the narrowest scope in the chain, not
> against the grant's scope. A grant of 5000 narrowed to 100 by one link does not
> admit an action of 400.

`capability` and `capabilities` are the same member under two spellings, and a
verifier MUST read them as one set. A scope that names no capability grants no
capability: it is not a wildcard, and a grant carrying only a money bound does
not authorise an operation of any kind. An action asking for a capability such a
grant does not name is `contradicted`, not `not_established`, because the grant
says what it grants and the receipt says the action fell outside it.

The lattice is deliberately small. `_max` bounds narrow downward, `_min` bounds
narrow upward, `_one_of` sets narrow by subset, and any other constraint carries
no lattice, so it narrows only by equality. A bound whose value is not a number
is not a bound, and a comparison against it is `not_established`: a validator
that compared `true` with `1` would report a widening it never measured. A constraint the verifier does not
know is `not_established`, never a pass; a receiver may set
`unknown_scope_constraint` in its policy to `refuse` and turn that gap into a
failure.

### Chain continuity and binding

> Each link MUST be issued by the subject named above it, MUST name that
> document's identifier as its parent, MUST verify under the key it names, MUST
> expire no later than its parent, and the chain MUST terminate at the actor.

A link's window is read at the instant the verifier is judging, not at the
instant the link was issued. A link issued while live and expired before the
action or acceptance is not live at the question being asked; issuance time is
not an arrival time and is not a default evaluation instant.

The parent identifier is what makes a chain a chain rather than a pile. A link
that verifies, narrows correctly, and names a different parent is a valid link
to a different grant, and presenting it here is a substitution. A chain that
returns to a subject already in it is a cycle and is refused. A chain longer
than the receiver's `max_delegation_depth` is refused; the depth limit is a rule,
so exceeding it is a finding, not a warning.

An empty chain is not a missing one. When the grant's `subject_id` is the actor,
the authority reached the principal that acted without an intermediary, and the
chain of zero links is complete.

### Revocation on evidence the issuer did not write

The receipt's own `observed_status.revoked_at` is written by the party whose
decision is under examination. A `/7` verifier MUST NOT read it as evidence about
whether the grant was live. The answer comes from an `nti.authority-state/1`
statement:

| Member | Meaning |
|---|---|
| `authorizer_id`, `authorized_at`, `expires_at` | the authority and the window the statement speaks about |
| `authorization_id` | optional: the grant this statement is about |
| `revoked_at` | when the authority withdrew the grant, or `null` |
| `issued_at` | when the authority said this |
| `next_update` | optional in the schema, but required by a verifier when the statement leaves the grant live at the instant: when this statement stops describing the present |
| `signature` | `alg`, `key_id`, `value` over the object without `signature` |

A statement is evidence about a grant only when it is all of these:

1. **signed** by a key the receiver holds, under a `key_id` the receiver's keyring
   registers. When the keyring also says whose key that is, and the statement
   names an authoriser, the two MUST agree. A signature proves a key; it does not
   prove a name.
2. **bound** to this grant, by either of two bindings. Its content hash equals the
   grant's `revocation_ref`; or its `authorization_id` equals the grant's
   `authorization_id`, and it is signed under the `authorizer_key_id` the grant
   names as its own.
3. **timely**: its `issued_at` is at or after the instant being judged.
4. **current**: if the statement leaves the grant live at the instant -- its
   `revoked_at` is `null`, or later than the instant -- it carries a
   `next_update` and the instant is at or before it. A statement that records a
   revocation at or before the instant may omit `next_update`: a withdrawal
   already observed is not made less true by age.

An absent `next_update` is not a claim of freshness. A statement without it can
describe a revocation that has already happened, but it cannot establish that no
revocation happened after it was written. This is a clarification of the
receiver rule, not a new field: the schema already carries `next_update`, and
the statement that leaves the grant live is the statement that needs it.

Both bindings are needed and neither replaces the other. A content address binds
one exact statement, which is strong and frozen: a revocation published after the
grant was issued cannot carry the hash the grant committed to, so hash binding
alone makes revocation unobservable after issuance. Naming the grant is what lets
a later statement be read as being about the same authority. It is weaker -- it
does not pin the bytes -- which is why it requires the signing key to be the key
the grant itself names, and why `next_update` exists: a statement that is never
refreshed is a statement that can be replayed.

A statement may be supplied as a file or fetched by the receiver from an
HTTP(S) endpoint at verification time. A fetch is transport, not evidence: the
fetched object is subjected to the same signature, binding, timeliness and
currency checks as a file. Fetching reduces the interval between publication and
reading, but a single response does not prove that no later statement was
published after it; the signed `next_update` remains the bound on how long the
response may be read.

#### Append-only publication evidence

An HTTP response, an unsigned log entry or a timestamp is not append-only
evidence. A receiver that requires publication evidence MUST verify a signed
checkpoint and the entries that support it. An `nti.authority-publication/1`
record is:

| Member | Meaning |
|---|---|
| `schema` | `nti.authority-publication/1` |
| `log_id` | the log the receiver pinned |
| `checkpoint` | `log_id`, `tree_size`, `root_hash`, `issued_at`, and a `signature` over the object without `signature` |
| `entries` | the complete entry list at `tree_size`; each entry carries a signed `nti.authority-state/1` statement |
| `previous_checkpoint` | a second signed checkpoint at a smaller positive `tree_size` |

The leaf value of an entry is `sha256(canonical_bytes(statement without
signature))`. The tree is the RFC 6962 shape already used by this document:
sha256 with the project's leaf and node prefixes, and an odd node promoted
unchanged. A receiver MUST:

1. verify both checkpoint signatures under the publication key it pinned and
   require the checkpoint `log_id` to equal the pinned log id;
2. recompute `checkpoint.root_hash` from every supplied entry, and require the
   entry count to equal `tree_size`;
3. recompute the previous root from the first `previous_checkpoint.tree_size`
   entries and require it to equal `previous_checkpoint.root_hash`;
4. verify each statement signature, bind the statement to the grant as above,
   and require its `issued_at` to be at or before the checkpoint and at or after
   the evaluation instant;
5. require the checkpoint `issued_at` to be at or after the evaluation instant.

The previous checkpoint makes the supplied history append-only at checkpoint
level. It does not prove completeness. A publisher can sign two inconsistent
histories, and a snapshot cannot prove that no statement exists outside it.
Therefore a verified record that contains a bound revocation at or before the
instant is `contradicted`; a verified record with no such revocation is
`not_established`, not `established`. A receiver MUST NOT turn the absence of a
revocation in one snapshot into a claim that the grant is live.

A missing, unreadable, unpinned or structurally invalid publication is an
evidence gap: `not_established`, never a pass. A required publication that cannot
be fetched is likewise `not_established`; a network failure is not proof about
the grant.

A statement issued before the instant cannot say what was true at it, however
correctly it is signed. A statement that verifies but binds to something other
than the grant is a statement about something else, and a verifier that reads it
anyway has answered a question nobody asked.

#### Which statement speaks when there are several

A receiver may hold more than one statement about one grant. Among those that
satisfy the four conditions above, **the one with the latest `issued_at` is the
statement of record**: it is the authority's latest signed word about its own
grant. A verifier MUST:

* order by `issued_at` and read the latest, never by the order it was given;
* report `contradicted` when two statements share the latest `issued_at` and
  disagree about `revoked_at`, because nothing in the evidence orders them and a
  verifier that picked one would be choosing an answer;
* name every statement it declined to read and why, so a receiver that supplied
  the wrong file learns which one was wrong.

A grant's `revocation_ref` may name one statement by hash. A verifier that holds
that statement and a later one bound by grant name reads the later: the authority
changed its mind, and a grant that could only ever be judged against one frozen
statement would make revocation after issuance unwritable.

### Time

`/7` keeps `/5`'s rule: the instant is resolved from the policy and is never
inferred from the verifier's clock. Three policies are named, and each reads a
different field, or none:

| `evaluate_authority_at` | The instant | What that means |
|---|---|---|
| `authority-at-signing` | `authorized_at` | was the grant live when it was made |
| `authority-at-execution` | `observed_status.recorded_at` | was the grant live when the effect happened |
| `authority-at-acceptance` | `acceptance.accepted_at` | was the grant live when the receiver took the effect |

The same receipt bytes can be `established` under one policy and `contradicted`
under another, and that is the point of naming the policy: the question "was this
authorized" has no answer without a "when". A verifier MUST NOT substitute its own
clock for a missing field, and a receipt that carries no window for the named
policy is `not_established` for every dimension that reads the instant. Where the policy names an instant the receipt
does not carry -- `authority-at-acceptance` on a receipt with no acceptance
record -- the answer is `not_established` for the dimensions that read it, and
`--evaluate-at` is a usage error if absent when required.

The comparison is `revoked_at <= instant` for contradiction: a withdrawal at the
same instant as the decision precedes it. A window `authorized_at..expires_at`
contains its endpoints.

### Policy, and who gets to decide

The grant names the policy it was decided under by digest. The receiver holds
documents. A `/7` verifier MUST:

* report `not_established` when it holds no document matching the named digest,
  because a rule it cannot read is not a rule it can check;
* report `contradicted` when the digest names one document and the receiver holds
  a different one;
* apply the receiver's admission policy to the dimensions the receiver requires,
  and report `receiver_admission` separately from `policy_compliance`.

The last is the point of the separation. The sender says "this was decided under
policy P". The receiver says "and P is one I accept, and these are the questions I
require answered". Those are different statements made by different parties, and
collapsing them into one `PASS` is how a sender's claim becomes a receiver's
conclusion.

### What a /7 PASS establishes, and what it does not

A `/7` `PASS` with `established` authorized execution establishes that every
question in the rule set was answered from evidence the receiver could check, and
that none of the answers contradicted another. It does not establish:

* that the policy is a good policy, or that the authority was right to grant
  what it granted;
* that the signer is honest, only that the bytes are the signer's;
* that the effect had the consequences its digest implies;
* that a statement the receiver never obtained does not exist.

A report MUST NOT present a `/7` verdict as more than this, and a verifier MUST
report the dimension states alongside the verdict rather than the verdict alone.
A verdict without the dimensions is a number a reader cannot check.

Vectors for all of the above, including the wrong and the unanswerable cases, are
in `interop/authorization-v7-vectors/`, and both implementations replay them.

# Algorithm Identification

The algorithm is named in the receipt and MUST NOT be inferred by the
verifier from key length, signature length, or any other observable
property.

The following names and identifiers are defined:

| Name | OID | Public key | Signature |
|---|---|---|---|
| ML-DSA-87 | 2.16.840.1.101.3.4.3.19 | 2592 B | 4627 B |
| ML-DSA-65 | 2.16.840.1.101.3.4.3.18 | 1952 B | 3309 B |
| Ed25519 | 1.3.101.112 | 32 B | 64 B |

A verifier MUST:

* report `INCONCLUSIVE` for a receipt whose `signature.alg` it does not
  implement, and `FAIL` for one whose rule set does not admit that algorithm
  (see "Admission by rule set");
* key its allow-lists by OID, not by name;
* verify with an implementation the issuer did not supply.

The third requirement is not stylistic.  Section 6.1 records a case in which
a key pair generated by a pre-standardisation variant of ML-DSA-87 was
registered under the FIPS 204 name and OID, with the correct public key and
signature sizes, and passed every self-test the issuing system could perform.
It failed every independent verification.  Length checks, name checks and
OID checks all passed; only a second implementation distinguished the two.

An issuer that cannot produce a signature a third party can verify has not
implemented the named algorithm, whatever the registry says.

## Admission by rule set

Naming an algorithm is not the same as being entitled to use it. A `.pq` schema
is a claim that the signature is post-quantum, and a classical signature under
that schema is not a weaker pass: it is a document that does not conform to the
profile it names.

| Rule set | Admits |
|---|---|
| `nti.receipt.pq/2`, `/3`, `/4`, `/5`, `/6`, `/7` | ML-DSA-87, ML-DSA-65, ML-DSA-44 |
| `nti.wimse.interop/1`, `/2`, `/3` | ML-DSA-87, ML-DSA-65, ML-DSA-44 |
| `nti.receipt.ed25519/1` | Ed25519 |

A verifier MUST:

* verify a signature under an algorithm it implements, whatever the rule set,
  because refusing to check a signature that can be checked is not caution;
* report `FAIL` when the rule set does not admit the algorithm, naming both;
* report `not_applicable` or `false` for quantum safety under a classical
  algorithm, and never report `PASS` in a way that implies quantum resistance.

`nti.receipt.ed25519/1` exists for the producers whose format is Ed25519. It is
not a downgrade of `/4`: it is a different schema, and a verifier always reports
which one it checked. A producer that signs Ed25519 SHOULD name this schema
rather than a `.pq` one, and a receiver SHOULD treat the two answers — "valid
signature, classical algorithm" and "valid signature, post-quantum algorithm" —
as different facts.

## The mismatch case

| Property | Value |
|---|---|
| Registry name | ML-DSA-87 |
| Registry OID | 2.16.840.1.101.3.4.3.19 |
| Public key length | 2592 bytes (correct) |
| Signature length | 4627 bytes (correct) |
| Implementation underneath | pre-standardisation variant |
| Self-verification | passed |
| Independent verification | rejected every signature |

The two variants agree on both lengths, so no length check, no schema check
and no self-test separates them.  The defect is invisible from inside the
issuing system by construction.

# Verification Procedure

A verifier MUST perform the following in order, and MUST fail closed at each
step:

1. Read `schema`.  If it is not one this verifier implements, report
   `INCONCLUSIVE`; do not attempt a shape it does not know.
2. For `/4`, reject if `signature.alg` is absent or not on the verifier's
   allow-list.
3. Recompute the canonical body and each of the four component digests of
   Section 4.
4. Recompute the root over those digests and compare it with `merkle_root`.
5. Verify the signature over the canonical body using an implementation the
   issuer did not supply.
6. Report which of the above succeeded, as `evidence_verdict`, with the reasons.
   A verifier that reports only an overall verdict does not tell a reader
   whether a check took place.
7. Where `action.signer_id` and an operator in `action.actor` are both present,
   compare them and report the result.  A verifier MUST NOT report "same
   operator" when the actor names no operator; the answer there is unknown.

For `/3` and `/2`, steps 3 and 4 apply to the `leaves` array the receipt
carries, and `merkle_domain` is checked for the fixed prefix pair before the
root is computed.

# Inclusion Paths

A Merkle inclusion path is verified against a root, an index and a tree size.
The path MUST advance the index by exactly one level at each step, and MUST NOT
be applied to an index outside the tree.

A verifier MUST reject, rather than accept with a caveat:

* a path whose length disagrees with the index it claims to prove, since a
  promoted leaf and a duplicated node both consume a level and a path that skips
  one is a path for a different tree;
* an index at or beyond `tree_size`;
* a path padded or truncated to the expected length;
* a path for one root presented against another.

Two implementations of this rule are shipped, in Python and in TypeScript, and a
matrix of negative cases runs both. A verifier that accepts a path for the wrong
index is not verifying inclusion; it is verifying that some path hashes to
something.

# Conformance Vectors

Implementations SHOULD be tested against published vectors covering, at
minimum: a valid receipt; a receipt whose decision was altered after signing;
a receipt whose `action`, `observed_status` or identity members were altered;
a receipt whose `diagnostics` chain was altered, which leaves `merkle_root`
valid and the signature invalid; a receipt whose `signer_id` was replaced with
another operator's; a receipt with an unrecognised schema, which must be
reported `INCONCLUSIVE` rather than `FAIL`; a receipt whose algorithm
identifier does not match the algorithm that produced the signature.

The final case is the one Section 6 addresses, and it is the case that
implementations pass by accident when they verify with the same code that
signed.

# Security Considerations

A receipt proves the decision was signed; it does not prove the decision was
right.  Systems that present receipts as proof of correctness overstate them.

A receipt is only as good as the key that signed it.  Key custody, rotation
and revocation are out of scope here and are the subject of separate work in
the workload identity space [WIMSE].

Timestamps carried inside the signed body are the issuer's assertion.  Where
an independent time is required, an RFC 3161 anchor is included in `anchor`,
and a verifier SHOULD treat an unanchored `recorded_at` as a claim rather
than as evidence.

A `signer_id` equal to the operator in `actor` establishes that one operator
ran both the agent and the signer.  That is a weaker position than an
independent signer, and a receipt recording it should not be read as
independent attestation: the party whose action is recorded also holds the key
that records it.  The same-operator case is worth having in a format because it
is honest about what it is; it is not worth overstating.

Post-quantum signatures are large and verification is not free.  Implementers
should expect receipts in the tens of kilobytes when a signature and an
anchor are both present.

# IANA Considerations

This document requests no IANA actions.  Algorithm identifiers are taken
from existing registries.

--- back

# Change Log

## draft-abisheak-nti-receipts-01

* Added "Canonical Forms": `nti.canonical.sorted-keys/1` and
  `nti.canonical.jcs/1`, the table of divergences, and the requirement that a
  producer name the form it signs.
* Added "Authorized Execution": the eight dimensions, the distinction between
  `not_established` and `contradicted`, the self-contradiction rule, and the
  requirement that a verdict state what it is not.
* Added "Admission by rule set", and the classical profile
  `nti.receipt.ed25519/1`.
* Added "Inclusion Paths", fixing what a verifier must reject rather than
  accept with a caveat.

- Envelope is `nti.receipt.pq/4`: `receipt_id`, `issued_at`,
  `action{schema:actor, signer_id, capability_id, capability_token_ref,
  payload_hash}`, `decision` as one word, `observed_status`, `signing_key_id`,
  `merkle_root`, `signature`, and an optional `diagnostics`.
- `merkle_root` is no longer carried as a list of leaves to be believed.  It is
  derived from four components of the receipt, with the derivation specified in
  Section 4, so a verifier recomputes it.
- `action.signer_id` added: the operator that ran the signer is inside the
  signature, which makes the same-operator case checkable from the receipt.
- `diagnostics` is inside the signature and outside the root; it carries the
  delegation chain that `/3` recorded, so migrating to `/4` loses no evidence.
- New Section 5 separates `decision` (enforcement, signed) from
  `evidence_verdict` (integrity, reported by the verifier), and defines
  `INCONCLUSIVE` as distinct from `FAIL`.
- Verification procedure rewritten for the derived root, with an explicit step
  for reporting the operator comparison without guessing.
- `/3` and `/2` receipts remain verifiable under their own procedure.

## draft-abisheak-nti-receipts-00

First revision: envelope with `leaves`, `merkle_domain`, `recorded_at`, a
`decision` object and `diagnostics`; the algorithm-registry requirement and the
mismatch case.

# Acknowledgements

The mismatch described in Section 6.1 was found while implementing this
format, and the conformance vectors exist because it was.
