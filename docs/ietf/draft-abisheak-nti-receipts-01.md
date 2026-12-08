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

* reject a receipt whose `signature.alg` is not on its own allow-list;
* key that allow-list by OID, not by name;
* verify with an implementation the issuer did not supply.

The third requirement is not stylistic.  Section 6.1 records a case in which
a key pair generated by a pre-standardisation variant of ML-DSA-87 was
registered under the FIPS 204 name and OID, with the correct public key and
signature sizes, and passed every self-test the issuing system could perform.
It failed every independent verification.  Length checks, name checks and
OID checks all passed; only a second implementation distinguished the two.

An issuer that cannot produce a signature a third party can verify has not
implemented the named algorithm, whatever the registry says.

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
