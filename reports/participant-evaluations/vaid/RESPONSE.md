# Response to Solara & Associates — draft, not sent

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-24. Not posted. No adoption or
endorsement is claimed. VAID's tooling was not run for this note; the attestation used here is
labelled as written to VAID's documented shape, not produced by VAID.*

> ## Status of this draft, checked 2026-12-15 — read before sending
>
> **Finding 1 below has been overtaken.** When this was written, an Ed25519-signed receipt was
> `INCONCLUSIVE` to the released verifier and `--alg Ed25519` was exit 64. Both were real; both are
> fixed. Measured on the current tree:
>
> | Invocation | Result |
> | :--- | :--- |
> | `--receipt vectors/ed25519-receipt.json` (classical signature under `nti.receipt.pq/4`) | `FAIL`, exit 1 — a classical signature over a document naming a post-quantum rule set is a different claim, not a weaker pass |
> | `--receipt vectors/ed25519-receipt-classical-profile.json` | `PASS`, exit 0 — `nti.receipt.ed25519/1` |
> | `--alg Ed25519` over the raw signature | `PASS`, exit 0 |
>
> So the boundary is no longer "NTI cannot check Ed25519". It is "NTI can check it, and refuses to
> call a classical signature a post-quantum receipt". The two integration options in the README
> stand, and the first one — bind the badge by digest — is still the one recommended for the
> protocol. `README.md` carries the same correction; the numbered findings below are left as they
> were written, because they are the review as it stood.
>
> **The addressee is unverified.** This repository attributes VAID to Solara & Associates
> (Dmitry Sorokin) (`../vaid/README.md`), while the delivery list for this packet names Allan
> Smeyatsky. Confirm which before this leaves the machine; nothing else in the letter depends on
> the salutation.

Dmitry,

You asked what NTI can carry of a VAID badge, and where the two stop agreeing. I have written the
answer as a runnable artefact rather than a mapping table alone
(`reports/participant-evaluations/vaid/` in the NTI repository). Four things, in order of how
much they cost to fix.

**1. Ed25519 cannot be verified by NTI's released verifier.** Not "is a different algorithm" —
measurably refused. NTI's own receipt library mints and verifies an Ed25519 receipt cleanly, and
the conformance verifier handed the same bytes answers:

```
INCONCLUSIVE: nti.receipt.pq/4 decision=Allow (exit 2)
  ? algorithm 'Ed25519' is not one this tool can check
```

and `--alg Ed25519` is a usage error (exit 64: known algorithms ML-DSA-44/65/87). So a
VAID-backed receipt reaches a receiver as INCONCLUSIVE, which must not be read as a pass. Two
options are in the README: bind the badge by digest and verify it with your tooling (works
today, keeps the post-quantum claim intact), or add Ed25519 to the verifier under an explicit
statement of what a mixed PASS means. I prefer the first for the protocol.

**2. NTI cannot check attenuation, and VAID can.** NTI's `/5` authority object has a `scope` the
verifier does not interpret: it cannot tell a narrowed scope from a widened one, and it does not
carry the delegation chain. If VAID's verifier refuses a child scope that widens its parent, that
is a property NTI receipts should point at rather than duplicate. The exercise in the README
includes a widened variant precisely so the two verifiers can be asked about the same bytes.

**3. The canonicalisation has to match before anything else.** VAID signs Ed25519 over canonical
JSON. NTI's canonical form is sorted keys, `(',',':')`, UTF-8, `ensure_ascii=false`, with Python
number formatting — which is *not* RFC 8785 once a float is involved (I measured that with a real
JCS implementation for the Creduent exchange: `2.0` is `2` under JCS and `2.0` under NTI's
canonicaliser, and the signature then fails). If VAID's documents can contain non-integer
numbers, a digest binding between a badge and a receipt will not survive the trip. One
comparison over the same document settles it, and I would rather do it before writing any
mapping text.

**4. The question that decides the integration.** Would VAID accept an ML-DSA-87 receipt as the
record of a badge-backed action, with the badge bound by digest — or does VAID require the record
itself to be signed with the badge's key? Everything about how these two fit follows from that
answer, and it needs no code to answer.

Reciprocally: the negative vector in `../synomosai/negative-vector.json` and the
`../emilia/` authorization-timing exercise are the two places where I would most value an outside
verifier's opinion, because both are about claims that a green tick can quietly overstate.

Abisheak P
