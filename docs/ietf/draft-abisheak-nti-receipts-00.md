---
title: "Decision Receipts for Automated Agent Actions"
abbrev: "NTI Receipts"
docname: draft-abisheak-nti-receipts-00
category: info
submissiontype: IETF
ipr: trust200902
area: sec
workgroup: none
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
object committing to the request, the engine input, the engine answer and the
decision, signed with a post-quantum signature algorithm, verifiable offline
by any third party holding only the issuer's public key.  It also specifies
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
| `schema` | string | `nti.receipt.pq/3`. |
| `recorded_at` | string | RFC 3339 UTC timestamp, inside the signed body. |
| `correlation_id` | string or null | Names the step this receipt answers. |
| `merkle_domain` | object | `leaf_prefix` and `node_prefix`, both fixed by this document. |
| `leaves` | array of string | Four lowercase hex SHA-256 digests, in order: request, engine input, engine answer, decision. |
| `merkle_root` | string | Lowercase hex root over `leaves`. |
| `decision` | object | The verdict as signed: verdict, reasons, policy reference. |
| `diagnostics` | object or null | What the engine established about each link of the delegation chain. |
| `anchor` | object, optional | RFC 3161 timestamp: `kind`, `imprint`, `gen_time`, `token_b64`. |
| `signature` | object | `alg`, `key_id`, `value`. Excluded from the signed body. |

The `diagnostics` member exists because a verdict alone cannot show that a
check took place.  A receipt that says "allowed" without saying what was
established is not evidence of authorisation; it is evidence of an opinion.

# Canonicalisation and Commitment

The signed input is the canonical body: the receipt without `signature`,
serialised with sorted keys, no insignificant whitespace, separators `","`
and `":"`, and non-ASCII characters preserved as UTF-8 rather than escaped.

The Merkle tree is RFC 6962 in shape -- ordered leaves, an odd node promoted
unchanged, never duplicated -- with domain separation fixed by this document:

~~~
leaf_digest(i)   = SHA-256("nti-s5-leaf-v1:"  || bytes.fromhex(leaves[i]))
node_digest(l,r) = SHA-256("nti-s5-node-v1:"  || l || r)
~~~

These prefixes are not the octets RFC 6962 uses.  A verifier applying the
RFC 6962 prefixes will reject roots this document produces, which is why
`merkle_domain` travels inside the receipt and a verifier MUST refuse any
other pair.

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

The third requirement is not stylistic.  Section 5.1 records a case in which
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

1. Reject the receipt if `schema` is not recognised.
2. Reject if `merkle_domain` is not the pair fixed in Section 4.
3. Recompute the canonical body and confirm each leaf digest matches.
4. Recompute the root over `leaves` and confirm it equals `merkle_root`.
5. Reject if `signature.alg` is absent, or not on the verifier's allow-list.
6. Verify the signature over the canonical body using an implementation the
   issuer did not supply.
7. Report which of the above succeeded.  A verifier that reports only an
   overall verdict does not tell a reader whether a check took place.

# Conformance Vectors

Implementations SHOULD be tested against published vectors covering, at
minimum: a valid receipt; a receipt whose decision was altered after signing;
a receipt whose committed leaf was replaced; a receipt whose algorithm
identifier does not match the algorithm that produced the signature.

The final case is the one Section 5 addresses, and it is the case that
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

Post-quantum signatures are large and verification is not free.  Implementers
should expect receipts in the tens of kilobytes when a signature and an
anchor are both present.

# IANA Considerations

This document requests no IANA actions.  Algorithm identifiers are taken
from existing registries.

--- back

# Acknowledgements

The mismatch described in Section 5.1 was found while implementing this
format, and the conformance vectors exist because it was.
