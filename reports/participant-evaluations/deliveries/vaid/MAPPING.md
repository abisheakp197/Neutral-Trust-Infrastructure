# The mapping, both directions, and the three boundaries

The first table was written against NTI `/5`, then corrected against `/7` on 2026-12-24. The `/7`
row matters: `/5` had no chain, `/7` does. Where a row says VAID was not run, it was not run.

## 1. VAID → NTI

| VAID concept | NTI counterpart under `nti.receipt.pq/7` | What still does not carry |
| :--- | :--- | :--- |
| Badge: a signed document naming who may do what | `authority` object, schema `nti.authority/2`: `authorizer_id`, `authorizer_key_id`, `scope`, `authorized_at`, `expires_at`, `policy`, `approved_effect_digest`, `signature` | The badge itself. A receipt records the authority for *one* effect, not a standing grant |
| Delegation chain, each link narrowing | `delegation` array, `nti.delegation/1` per link: `issuer_id`, `issuer_key_id`, `scope`, `issued_at`, `expires_at`, `parent_authorization_id`, `signature` | Chain *reuse*. Each receipt carries its own chain; NTI has no grant registry |
| Attenuation is structural (child ⊆ parent) | Checked: `delegation_validity` is `contradicted` if a link widens scope, leaves its window, or fails to reach the actor; `capability_validity` checks the effective scope admits the capability and parameters | **The scope algebra is NTI's, not VAID's.** `amount_max` and `capability` are the fields `/7` understands; a VAID scope with other keys goes to `unknown_scope_constraint` in the policy, which can be `deny` or `ignore` |
| Revocation of a badge | `authority.revocation_ref` (hash of, or the `authorization_id` of, the grant) plus a signed authority-state snapshot supplied as `--authority-state` or fetched with `--authority-state-url`; `revocation_status` compares the instant | NTI does not resolve a VAID registry. It checks a signed statement from a file or URL. If none is supplied, `revocation_status` is `not_established`, not `established`; a fetch is transport, not proof that no later statement exists |
| Ed25519 over canonical JSON | ML-DSA-87 over canonical JSON, or Ed25519 under `nti.receipt.ed25519/1` | Nothing, in principle — the canonicalisation rule is the same shape (sorted keys, `(',',':')`, UTF-8, `ensure_ascii=false`). Number formatting differs from RFC 8785; see `../creduent/` |

## 2. NTI → VAID

| NTI object | Nearest VAID counterpart | What VAID would have to accept |
| :--- | :--- | :--- |
| A receipt for one action | An instance of the badge being used | Nothing: a receipt is evidence, not authority |
| `authority` object | A badge, for one effect | A badge that expires at `expires_at` and names one `approved_effect_digest` |
| `delegation` link | A chain link | A chain where the link's parent is `parent_authorization_id` rather than the parent badge's own identifier |
| `observed_status` | Badge status at use time | That the status is the gate's reading, not the registry's answer |

## 2.1 Delegation, measured on NTI's side

Four of NTI's own `nti.receipt.pq/7` vectors were run through both implementations on 2026-12-24
(`RUN.md` step 6, output in `EXPECTED_RESULTS.md` §4):

| Vector | Question it asks | Python | TypeScript |
| :--- | :--- | :--- | :--- |
| `01-established` | does a one-link chain that narrows the grant establish authority? | PASS, exit 0 | PASS, exit 0 |
| `03-delegation-widens` | can a child link add a capability the parent never held? | FAIL, exit 1 | FAIL, exit 1 |
| `04-delegation-chain-broken` | does a link issued by a different principal continue the chain? | FAIL, exit 1 | FAIL, exit 1 |
| `24-link-key-belongs-to-another-principal` | does a signature under a key the receiver knows belongs to someone else bind to the claimed issuer? | FAIL, exit 1 | FAIL, exit 1 |

This is NTI's scope algebra (`capability`, `amount_max`, and policy-named constraints), not VAID's.
It shows that NTI's chain rule is enforced, and that the two implementations read it the same way.
It says nothing about whether VAID's chain would pass NTI's rule, which needs a VAID chain.

## 3. The three boundaries, drawn explicitly

These are the boundaries Allan asked to see separated. They are separated here because conflating
them is how an evidence format turns into an authority system by accident.

| Boundary | Identity | Authorization | Receipt |
| :--- | :--- | :--- | :--- |
| The question | who is this? | may this subject do this? | what happened, and who says so? |
| NTI answers it with | `signer_identity` — is the signing key bound to the claimed signer? | `authority_validity`, `delegation_validity`, `capability_validity`, `revocation_status`, `evaluation_time_validity` | `receipt_integrity`, `signature_validity`, `observed_execution_effect` |
| What a PASS in that dimension means | the bytes are attributable to that key | the evidence *as supplied* says the effect was authorised at the named instant | the record is intact and attributable; it does not assert the effect was right |
| What it does not mean | that the identity is trustworthy | that the authoriser was right, or that the policy was good | that the effect happened in the world |
| VAID's position | VAID's subject is the badge's subject | VAID's chain is the authority | VAID does not have a receipt layer; that is NTI's contribution |

`authorized_execution` is the NTI `/7` claim that joins the first two: it is `established` only if
every authorisation dimension is established *and* the receipt is not contradicted by its own
contents. It does not read `PASS`, and a `PASS` with `authorized_execution: not_established` is the
honest answer for a receipt that carries no authority object at all.

## 4. Two integration options, with costs

**Option A — badge by digest (recommended).** The receipt's `authority` object stays NTI-signed;
the VAID badge is bound by `approved_effect_digest` or by a digest in `scope`. Cost: a VAID
verifier that wants to check the binding must be handed the badge out of band. Benefit: no change
to either signature scheme, no mixed-signature record, and the badge keeps its own semantics.

**Option B — mixed signatures in one record.** The receipt carries an Ed25519 authority object and
an ML-DSA-87 receipt signature. Cost: a decision about what a mixed `PASS` means, which `/7`
currently answers by *refusing* — an Ed25519 signature under `nti.receipt.pq/4` is `FAIL`,
`algorithm … is not admitted`, and the classical profile must be declared. Benefit: one artefact.
This option needs a rule neither specification has.

## 5. NTI's side of a hybrid, as far as it can be specified today

NTI has no hybrid profile. VAID documents an Ed25519 + ML-DSA path; it was not supplied or run,
and nothing in this section evaluates it. What `/7` already provides, which an NTI-side hybrid
would use:

1. **Bind, do not merge.** A classical signature can be evidence *inside* a post-quantum receipt
   (as a digest reference or as an attested object), not a substitute for its signature.
2. **Declare the profile.** `nti.receipt.ed25519/1` exists precisely so a classical record says it
   is classical. A hybrid record must be a third profile with its own name; quietly accepting
   either algorithm under one name is what the FAIL above prevents.
3. **Two dimensions, two answers.** A hybrid receipt should report `signature_validity` per
   signature, not one aggregate. `/7` has one `signature_validity` dimension today, so a genuine
   hybrid needs a schema change — which is a specification decision, not an implementation detail.

What we have not done: written that schema, tested a VAID signature inside an NTI receipt, or run
VAID's hybrid. A VAID hybrid artifact would be tested as a VAID artifact; passing NTI verification
would not make it an NTI hybrid.
