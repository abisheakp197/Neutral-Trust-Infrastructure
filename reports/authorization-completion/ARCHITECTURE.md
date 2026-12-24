# NTI authorization architecture

*Written by an AI agent (OpenHands) on behalf of Abisheak P. Baseline measured at
`7f3c978` on 2026-12-24, before any change in this review. Every claim below was
read out of the code or the committed vectors, not out of a previous report.*

This file has two parts. Part 1 is the architecture as it was, with the gaps
measured. Part 2, added after the work, is the architecture as it now stands.
Part 1 is left as written so the difference between the two is legible.

---

# Part 1 — Baseline, measured at `7f3c978`

## What exists

| Component | Where | Role |
|---|---|---|
| Reference verifier | `packages/nti-conformance/src/nti_conformance/cli.py` (1462 lines) | dispatch, integrity, authority, anchor, clearing layers, verdict |
| Authorization report | `.../authorization.py` (650 lines) | eight dimensions, evaluation-instant resolution, authority-state snapshots |
| Canonical forms | `.../canonical.py`, `.../jcs.py` | `nti.canonical.sorted-keys/1` (signed) and JCS (not signed) |
| Second implementation | `packages/nti-verify-ts/src/verify.ts` (879 lines) | profiles `/1`–`/3`, base `pq/4`, `ed25519/1`; ML-DSA and Ed25519 |
| Third implementation | `packages/nti-three-domain/nti_domain/verify.py` | shells out to conformance, adds a `permission_layer` over `/5` |
| Draft | `docs/ietf/draft-abisheak-nti-receipts-01.md` | normative text for `/2`–`/6`, the dimension table, the contradiction rule |
| Vectors | `interop/authorization-vectors/` | 15 cases, `expected.json` per case |
| Generator | `tools/vectors/make_authorization_vectors.py` | rebuilds those vectors |

## The layers, as implemented

The verifier answers four separate questions and combines them: `integrity`,
`authority`, `anchor`, `clearing`. On top of those, `authorization.evaluate()`
fills in eight dimensions and derives `authorized_execution` as
`established` iff *all eight* are `established`, `contradicted` if any is
`contradicted`, `not_established` otherwise. `--require-authorized-execution`
(and any `/6` receipt) turns a non-established result into `INCONCLUSIVE`, and a
contradicted one into `FAIL`.

The eight dimensions at baseline: `receipt_integrity`, `signature_validity`,
`signer_identity`, `authority_validity`, `authorization_decision`,
`observed_execution_effect`, `expected_effect_match`, `evaluation_time_validity`.

## The authority object, as it was

`nti.authority/1` is defined only by the vector generator and by
`integrations/agentic-datacenter/nti_receipt.py`; the draft names it but does not
give its members normatively.

```
schema, authorizer_id, authorizer_key_id, approved_effect_digest,
scope {capability, amount_max}, authorized_at, expires_at,
authorization_id (sha256 of the block minus signature and itself),
signature {alg, key_id, value}
```

It is the fifth Merkle leaf of `/5` (`v5_leaves` = the four `/4` leaves plus
`sha256(canonical(authority))`). `/6` has the same shape and differs only in what
the verdict does with an unresolved dimension.

## Gaps, measured

These are the ones I could demonstrate, not a wish list.

**G1 — `scope` is never read.** `authorization.py` contains no occurrence of
`scope`. An authority granted `{"capability": "reports:read"}` validates a receipt
whose `action.capability_id` is `transfers:write`, because nothing compares them.
The Merkle root commits to the scope and no rule consults it. This is the gap
VAID's finding names ("NTI cannot tell a narrowed scope from a widened one") and
it is worse than stated: NTI does not check the *direct* grant either.

**G2 — there is no delegation chain in the evidence.** `diagnostics` is described
in the draft as "the delegation chain the decision rested on, as the engine
reported it", but it is inside the signature, outside the root, unvalidated and
unreferenced. A receiver cannot check attenuation, chain continuity, depth,
cycles, or that the last link reaches the actor.

**G3 — the authority names who granted it, never who received it.** There is no
`subject_id`. Given a receipt whose authority was granted to Alice, nothing says
the action was taken by Alice's agent rather than Bob's key.

**G4 — the applicable rule is a verifier flag, not evidence.** `--policy` selects
`authority-at-signing|execution|acceptance|instant` at the command line. The
receipt records neither the policy identifier nor its digest nor which instant
the issuer applied, so two receivers can read the same receipt under different
rules with nothing in the evidence to show which rule the decision was taken
under. EMILIA's exercise shows the two readings and has to pass the policy as a
file because the receipt cannot carry it.

**G5 — revocation freshness is not required.** `_evaluation_time` reports
`established` with the basis "no revocation is recorded in the receipt's own
status field" when no signed snapshot is supplied, and that field is written by
the party whose decision is under examination. `revocation_status` is not a
dimension at all: "authority was live" and "revocation was checked against
independent evidence" are the same claim in the report.

**G6 — the action's parameters are not in the evidence, only their digest.** A
scope constraint such as `amount_max: 5000` cannot be evaluated against a
`payload_hash`, so no numeric or set constraint can ever be checked.

**G7 — the receiver's admission policy is not a first-class input.** `--trust-store`
configures anchors for the WIMSE profiles; the base schemas have no equivalent, and
"would this receiver admit this receipt" is not a reported dimension.

**G8 — `/5` and `/6` are absent from the TypeScript verifier.** `checkBase`
reaches `schema ... is not one this tool implements` for both, so a Node receiver
answers `INCONCLUSIVE` on every authorization-bearing receipt. The parity test
therefore compares nothing on the authorization surface.

**G9 — `authority_validity` can be contradicted without its signature being
checked.** In `_authority_validity`, when no authorizer key is supplied the claim
is set to `not_established`, and the window check that follows can overwrite it
with `contradicted`. The window is read from the same block whose signature the
verifier did not check. The ordering is defensible (self-contradiction is local)
but the basis text does not say the signature was never checked, so a reader
cannot tell the two paths apart.

**G10 — one scope vocabulary, two spellings.** `three-domain` evaluates
`scope.capability_id`; the vectors write `scope.capability`. Neither side is
wrong by any written rule, because no rule is written.

## What is not broken

- The contradiction rule (`Allow` with `revoked_at <= issued_at` ⇒ `FAIL`) holds
  and is covered by vectors 02 and 03.
- `INCONCLUSIVE` and `FAIL` stay distinct in the code and in the vectors.
- Algorithm admission by rule set is enforced in both implementations.
- `PASS` carries `NOT-AN-AUTHORIZATION-CLAIM` whenever `authorized_execution` is
  not established.
- The eight dimensions are checked against the draft's table in both directions
  by `tests/test_dimension_values_match_draft.py`.

## Baseline test state

conformance 188 passed; neutral 34; participant reports 25; three-domain 52;
firecrawl 49; TypeScript 89 passed and 1 skipped.

---

# Result

This section records what changed, what it now answers, and what it still does
not. The findings above are kept as written at baseline so the diff is legible:
G1 through G10 are the problem statement, and the sections below say which of
them closed and how.

## What was built

**`grants.py`** — the scope algebra and chain verifier, as pure functions with no
receipt access and no I/O. `scope_covers(parent, child)` returns whether one
scope is within another and why not; `scope_admits(scope, capability, parameters)`
returns an established/contradicted/not_established verdict with the unevaluated
constraints named; `verify_chain(...)` walks a delegation array and returns a
`ChainVerdict` carrying the state, the reasons, the evidence, the depth, the
terminal subject and the terminal scope.

**`authorization_v7.py`** — the `/7` evaluator. Thirteen dimensions, each a claim
with a state, a basis a human can read, and the evidence the basis rests on.

**`nti.authority/2`, `nti.delegation/1`, `nti.policy/1`, `nti.admission/1`,
`nti.keyring/1`, `nti.authority-state/1`** — the documents the rule set needs. A
grant that names its subject, its rule and its revocation evidence; a chain of
links that each name their parent; a policy a receiver holds; an admission policy
the receiver writes for itself; a keyring whose entries are checked against their
own key material; a signed statement about the grant's window.

**`authorization.ts`** — a second implementation, written from the rule set and
sharing no code with the Python one. It answers `/4`, `/5`, `/6` and `/7`.

## Which findings closed

| Finding | Status |
|---|---|
| G1 — the capability the action asks for is never compared with `scope` | **closed** for `/7`. `capability_validity` judges the action against the narrowest scope in the chain. `/5` and `/6` receipts keep their published behaviour, because a schema revision that has shipped is not silently redefined |
| G2 — a grant names no subject, so delegation cannot be anchored | **closed**. `subject_id` is required in `nti.authority/2`; without it `authority_validity` is `not_established` |
| G3 — no place for a chain, so attenuation is unchecked | **closed**. `delegation` is a leaf of the root and a dimension of its own |
| G4 — revocation is answered from the document under examination | **closed**. `revocation_status` reads only a signed, bound, timely `nti.authority-state/1` statement |
| G5 — which policy applied is prose, not a document | **closed**. `policy` carries a digest the receiver can compare against a document it holds |
| G6 — the receiver's own rule has no place in the answer | **closed**. `receiver_admission` is a dimension, and `policy_compliance` is a different one |
| G7 — the instant is inferred when the policy's instant is absent | **closed by not regressing**: still `not_established`, now named in `time.instant_source`, with `verification_time_used: false` |
| G8 — the two implementations could not be compared on authorization | **closed**. `interop/authorization-v7-vectors/` and `test_authorization_parity.py` run both over identical bytes |
| G9 — a contradicted window does not say the signature was never checked | **closed** in both implementations. The basis appends "the grant's own signature was never checked, because no key was supplied for it" |
| G10 — one scope vocabulary, two spellings | **open, narrowed**. `/7` admits `capability` and `capabilities` and treats them as the same set; the three-domain adapter still reads `capability_id`. The draft now says which spelling `/7` uses |

## Bugs found while building, and fixed

Four defects were found by the vectors and the parity test rather than by
reading, which is the useful kind:

1. **The action was checked against the root scope, not the narrowest one.** A
   grant of 5000 narrowed to 100 by one link admitted an action of 400, because
   `scope_admits` was called with `authority.scope`. `ChainVerdict.terminal_scope`
   is the fix, and vector 17 is the case.
2. **Re-signing a block that still carried its old signature.** The generator
   signed a JSON object that already had a `signature` member, so the signature
   covered its predecessor. Every link in the first run of the vectors failed to
   verify for a reason that had nothing to do with the rule under test.
3. **An absent instant was reported as the string `"unknown"`.** `report.instant`
   is now `None` when no instant was resolved, so a caller can tell absence from
   a value. `time.instant` follows.
4. **TypeScript compared `JsonNumber` with `typeof === "number"`.** `parseStrict`
   keeps numbers as `JsonNumber` to preserve precision, so every parsed bound was
   read as absent and every numeric constraint came back "cannot be compared".
   `numberOf()` is the fix. The Python side never had this bug, which is exactly
   why a second implementation earns its cost.

## What the rule set still does not establish

Stated here so that no reader of a `PASS` has to infer it:

- **Not that the policy is good.** A receiver that holds a policy can check the
  decision against it. It cannot check that the policy says what it should.
- **Not that a key is bound to a legal identity.** `signer_identity` compares the
  key id with the one the caller expected. Everything above that — that the key
  belongs to the organisation it claims — is a registration question, and no
  receipt answers it.
- **Not that a statement which was never obtained does not exist.** An absent
  authority-state statement is `not_established`, never `established`.
- **Not that the effect happened.** `observed_execution_effect` reads a status
  block and a digest. Whether the world changed is outside the evidence.
- **`/5` and `/6` keep their gaps.** A `/5` receipt still passes with a
  capability outside its scope, because the schema never asked. The finding is
  now measured and documented rather than latent; closing it for `/5` would
  change the meaning of bytes that have already been published and verified.

## Test state after the work

| Suite | Result |
|---|---|
| `packages/nti-conformance/tests` | **282 passed** |
| ├ `test_authorization_v7_vectors.py` | 24 (21 vectors, 3 meta) |
| ├ `test_authorization_adversarial.py` | 32 |
| └ `test_authorization_parity.py` | 38 (21 `/7` + 17 `/5`, Python vs TypeScript) |
| `packages/nti-verify-ts` (`npm test`) | **89 passed, 1 skipped** (the skip needs a Python verifier on `PATH`; the parity suite above covers the same ground) |
| `tests/three-domain-interop` | **52 passed** |
| `packages/nti-three-domain/tests` | **119 passed, 7 skipped** |
| `packages/nti-neutral/tests` | **not run**: `nti_neutral` is not installed in this venv. Unrelated to this work; recorded rather than reported as a pass |

The `/7` vectors are 21 cases, each with its reason in
`interop/authorization-v7-vectors/README.md`. The suite is required by its own
test to contain at least one `PASS`, one `FAIL` and one `INCONCLUSIVE`, so a
verifier that prints `PASS` cannot pass it.

## Files

| File | Change |
|---|---|
| `packages/nti-conformance/src/nti_conformance/grants.py` | new: scope algebra and chain verifier |
| `packages/nti-conformance/src/nti_conformance/authorization_v7.py` | new: the `/7` evaluator |
| `packages/nti-conformance/src/nti_conformance/authorization.py` | `V7_SCHEMAS`, dispatch, keyring-aware snapshot loading, honest basis on an unchecked signature |
| `packages/nti-conformance/src/nti_conformance/cli.py` | `--keyring`, `--policy-file`, `--admission`, `--signer-key-id`, `--evaluate-at`, `--max-delegation-depth` |
| `packages/nti-verify-ts/src/authorization.ts` | new: the second implementation |
| `packages/nti-verify-ts/src/verify.ts` | `/5`, `/6`, `/7` dispatch; claims on every report |
| `packages/nti-verify-ts/src/cli.ts` | the same flags as the Python CLI |
| `tools/vectors/make_authorization_v7_vectors.py` | new: the generator, with every case's reason in the tree |
| `interop/authorization-v7-vectors/` | new: 21 cases, each with its receipt, keyring, policy, admission policy, statement, expectation and reason |
| `packages/nti-conformance/tests/test_authorization_v7_vectors.py` | new: replays them against their stated expectations |
| `packages/nti-conformance/tests/test_authorization_adversarial.py` | new: one test per way to get authority you were not given |
| `packages/nti-conformance/tests/test_authorization_parity.py` | new: holds both implementations to the same answers |
| `docs/ietf/draft-abisheak-nti-receipts-01.md` | `/7` envelope, thirteen dimensions, the normative rules, and what a `PASS` does not establish |

## Owner decisions

Nothing is tagged, pushed or published. Three decisions are the owner's, not
this work's:

1. **Whether `/7` ships as `0.7.0` or waits for `/5` to be revisited.** `/5` and
   `/6` are unchanged by design. A consumer that wants scope enforcement must
   move to `/7`; nothing forces them to.
2. **Whether `authority-at-acceptance` should be the default for `/7`.** The
   default remains `authority-at-signing` for compatibility. EMILIA's case —
   revoked at 10:15, accepted at 10:30 — passes under signing and fails under
   acceptance, and which is right is a policy decision, not an engineering one.
3. **Whether an unverified snapshot should be droppable at all.** The CLI drops
   it and says so on stderr. `evaluate()` accepts an unverified `Snapshot` object
   and reports it as `not_established`, so an embedder cannot accidentally treat
   it as evidence, but the two paths differ in wording.
