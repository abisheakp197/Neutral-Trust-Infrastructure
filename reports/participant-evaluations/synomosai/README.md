# SynomosAI / Xinghua Zhao — receipt proof interoperability

This exchange concerns the inclusion proof an `nti.wimse.interop/3` anchor carries:
`anchor.inclusion_path`, a bare list of sibling digests, with `anchor.leaf_index` and
`anchor.tree_size` beside it.

**What I could verify, and what I could not.** There is no prior defect report from SynomosAI in
this repository, and I could not find a public SynomosAI implementation to test against. So the
ordering question is reproduced here from the specification text and from NTI's own two
implementations, and the claim that a *third-party* verifier gets it wrong is **not** made. What
is shown is that the format is silent in a place where a reasonable implementation can differ,
that NTI's two implementations agree with each other on all ten cases, and what a lenient
implementation would do with the same bytes. The bidirectional exchange in section 6 is a
proposal, not a completed run.

Cross-reference only, not agreement: `contracts/nti-transition-contract-spec-v0.1.4.md` in the
specification repository is cited by `interop/external/njal-2026-12/vectors/public-test-vectors.json`
as a draft for comment authored by Xinghua Zhao, "not agreed by either side". This document does
not rely on it.

## 1. The rule as written

`nti-spec`, `docs/interop/clearing-anchor-extension.md`:

> leaf digest = SHA-256("nti-s5-leaf-v1:" || canonical_json(anchor.leaf))
> node digest = SHA-256("nti-s5-node-v1:" || left || right)
> odd node = promoted unchanged (never duplicated)
>
> `anchor.inclusion_path` is the list of sibling digests from the leaf upwards. A promoted node
> has no sibling at its level, so the path skips that level. A verifier consumes one path entry
> only where a sibling exists, requires the path to be exhausted, and compares the result with
> `anchor.tree_head`. Consuming one entry per level would accept a path built for a different
> tree shape, which is the failure worth refusing.

The path carries **no orientation bits**: whether an entry is a left or a right sibling is not in
the bytes. A verifier recovers it from `leaf_index` (odd index ⇒ the sibling sits on the left) and
from `tree_size` (an index with no right neighbour at its level ⇒ promoted, skip). The document
describes what the entries are and in which order, but never says that orientation is derived
from the index, nor that a proof that reconstructs the head under some *other* index must be
refused.

That is the ambiguity, and it is in the specification, not in either implementation.

## 2. Reproduced: NTI's two implementations agree, and both are strict

`proof_matrix.py` takes the anchor out of `interop/wimse-v3/receipts/receipt-v3-clean.json`
(leaf_index 3 of 4, two-entry path, `tree_head 193ca7f7…`), derives ten variants from those exact
bytes, and runs each through `nti_conformance.canonical.verify_inclusion` (Python) and
`packages/nti-verify-ts/dist/merkle.js` `verifyInclusion` (TypeScript, node v24.22.3).

```console
$ (cd packages/nti-verify-ts && npm ci && npm run build)   # dist/ is not committed; the TypeScript half needs it
$ .venv/bin/python reports/participant-evaluations/synomosai/proof_matrix.py
case                               python  typescript  lenient
honest                             True    True        True
reversed path                      False   False       False
entries swapped at one level       False   False       False
last entry dropped                 False   False       False
first entry repeated               False   False       False
extra entry appended               False   False       False
leaf_index 2, same path            False   False       True
leaf_index 0, same path            False   False       True
tree_size 5, same path             False   False       False
leaf changed by one field          False   False       False

python and typescript disagree on: nothing
lenient reading accepts, besides the honest path: ['leaf_index 2, same path', 'leaf_index 0, same path']
```

Read as three statements:

1. **A reversed path is refused by both**, as is a path with two entries swapped, a truncated
   path, a repeated entry, an extra entry, and any change to the leaf. The domain-separated,
   order-sensitive node digest does its job: `H(left||right) ≠ H(right||left)`, so reordering is
   a reconstruction failure, not a silent success.
2. **Nesting the proof under a different index is also refused**, because both implementations
   derive orientation from `leaf_index`. There is no `leaf_index` that accepts a path not built
   for it, for this anchor.
3. **A verifier that infers orientation instead of deriving it accepts the same path bytes for
   three different positions** (3, 2 and 0). That is what the format's silence permits, and it is
   the concrete cost: the leaf's *membership* still holds, but its *position* — which is what a
   redeeming party would cite ("this was the fourth redemption") — becomes unverifiable, and one
   proof becomes three distinct valid proofs of different claims.

The `lenient` column is a reading I wrote for this report, not an implementation I found. It is
ten lines in `proof_matrix.py`, and it is there so the failure mode is demonstrable rather than
asserted.

## 3. Negative vectors

`negative-vector.json` is the portable form of the table: per case, the exact `index`,
`tree_size`, `path`, `head` and `leaf_hex`, with `expected.strict` (what a verifier that derives
orientation must answer) and `expected.lenient_would_accept` (what the lenient reading gives).
Any implementation can consume it without importing NTI code.

The two vectors that matter for the ordering question are `reversed path` and
`entries swapped at one level`: byte-distinct proofs of the same fact that must be refused.
They are not merely "wrong"; a lenient verifier presented with a reversed two-entry path would
also have to try both orientations at *both* levels, so with a path of length n it must try up to
2^n orderings — which is the second cost of leaving orientation out of the format.

## 4. What the specification should say

Proposed addition to the same section, after the paragraph quoted in section 1:

> `inclusion_path` carries no orientation. Orientation is a function of the position being
> proven, and is derived, never inferred: at each level, a leaf or node at an odd index has its
> sibling on the left, and an even-indexed node with no right neighbour at its level is promoted
> and consumes no path entry. A verifier MUST consume the path against the `leaf_index` and
> `tree_size` it was given and MUST NOT search for another position that makes the path
> reconstruct the head. Because a path is meaningful only relative to a position, two receipts
> that carry the same `leaf`, `tree_head` and path entries in another order are different claims,
> and a verifier MUST answer them differently.
>
> A log SHOULD publish, alongside the head, the `(leaf_index, tree_size)` for each leaf it
> issues a proof for, so that a reader can recompute the proof rather than trust the one it was
> handed.

The third paragraph is the one that makes the ambiguity exploitable in the other direction: if
the log does not publish the position, a prover chooses it, and a lenient verifier will agree
with whatever position the prover chose.

## 5. Where the issue belongs

- **Specification, mainly.** The path format is not self-describing, and the one sentence that
  would remove the ambiguity (orientation comes from `leaf_index`) is missing. That is a
  clarification, not a change: both implementations already behave that way, so no receipt's
  verdict moves.
- **Implementations, additively.** A verifier *may* additionally check that exactly one index in
  `[0, tree_size)` reconstructs the head, which turns the position claim into a checkable one.
  Neither implementation does this today; both would still answer the ten cases above
  identically if they did, because both already require the given index to be the working one.
- **Not a defect in NTI's code, on this evidence.** I found no case where the Python and
  TypeScript verifiers disagree.

## 6. Bidirectional exchange, proposed

The useful reciprocal test is not "does your verifier accept my receipt". It is: does each side
compute the same bytes from the same facts, and does each side refuse the same alternative
encodings. Concretely, four steps, each with an artefact that can be published:

1. **NTI to SynomosAI.** An `nti.wimse.interop/3` receipt with an anchor, plus the leaves of the
   log in order, plus the head. Ask: recompute `leaf_digest`, `inclusion_path` and `tree_head`
   independently, and state whether the receipt's path is the one your tree code produces. If it
   is not, the domain prefixes or the promotion rule differ, and that is the finding.
2. **NTI to SynomosAI, negative half.** The ten cases in `negative-vector.json`. Ask for a
   verdict per case, not a summary. The two index cases are the discriminator: a strict verifier
   answers `false` to both, a lenient one answers `true`.
3. **SynomosAI to NTI.** The same four artefacts from your side, in your format: a leaf, its
   position, the head, and the proof. `proof_matrix.py --anchor <file>` is the shape to point at;
   NTI will state its verdict per case with the reasons, using `verify_inclusion` and the
   TypeScript verifier, and publish both.
4. **The one question worth answering first.** Does your verifier take the position from the
   receipt, or does it search for a position that works? Everything else follows from that
   answer, and it can be answered without exchanging any code.

## Files

| Path | What it is |
| --- | --- |
| `proof_matrix.py` | the ten cases, run through both NTI implementations and the lenient reading |
| `proof-matrix.json` | the same, machine-readable |
| `negative-vector.json` | portable vectors with expected verdicts; no NTI imports needed |
| `RESPONSE.md` | the reply and the exchange proposal, ready to send |
