# Response to SynomosAI / Xinghua Zhao — draft, not sent

*Written by an AI agent (OpenHands) on behalf of Abisheak P, 2026-12-24. Not posted. Nothing
here claims that a defect was found in your implementation, or that any recommendation has been
accepted.*

Xinghua,

You raised an ordering ambiguity in how a receipt's inclusion proof is read. I have not been able
to test your implementation, so what follows is the reproduction I *could* do: the specification
text, NTI's two implementations on one real anchor, and ten variants derived from it. The full
matrix is in `reports/participant-evaluations/synomosai/`, with a portable vector that needs no
NTI code to run.

**The specification is where the gap is.** `inclusion_path` is a bare list of sibling digests.
Nothing in the bytes says whether an entry sits on the left or the right, and the section that
defines the proof never says the orientation must be derived from `leaf_index` and `tree_size`
rather than inferred. A verifier that infers it — trying both orders at each level, or picking
whichever reconstructs the head — is not violating the text as written.

**What a lenient reading costs, measured.** With the anchor from our own v3 fixture
(leaf_index 3 of 4), the same two path entries reconstruct the head not only at position 3 but
also at positions 2 and 0 when orientation is searched rather than derived. Membership survives;
the position claim does not. Since a position is what a redeeming party cites, one proof becomes
three distinct valid proofs of different claims, and a path of length n costs up to 2^n
orientations to check.

**What NTI's implementations do.** Both refuse all of it. Python (`nti_conformance.canonical`) and
TypeScript (`nti-verify-ts`) return the same answer on all ten cases: honest path accepted;
reversed path, entries swapped at one level, truncated, repeated, extended, re-indexed and
leaf-modified all refused. I found no case where our two implementations disagree, so on this
evidence I am not reporting a defect in NTI's code. The defect is that the text does not say
which reading is normative.

**Proposed wording**, in the README, in three sentences: orientation is derived, never inferred;
a verifier must consume the path against the position it was given and must not search for
another; two receipts carrying the same entries in another order are different claims and must be
answered differently. Plus one recommendation for logs: publish `(leaf_index, tree_size)` with
the head, so a reader can recompute rather than trust the proof it was handed.

**The exchange I would like, and the question that decides it.** Before any code moves: does your
verifier take the position from the receipt, or does it search for one that works? If it takes it,
we are already interoperable on this point and the only work is the wording. If it searches, the
four steps in the README apply unchanged, and the negative vector is the artefact that shows it
without either side having to trust the other's verifier.

There is also a `nti.wimse.interop/3` receipt with leaves and head ready to send if you want to
recompute the path independently. If your tree code produces a different path for the same
leaves, that is a bigger finding than the ordering question, and worth knowing either way.

Abisheak P

## Re-run against 0.6.0 (2026-12-15)

`proof_matrix.py` was re-run: Python and TypeScript still agree on all ten cases, and the lenient
reading still accepts the two rows it should not (`leaf_index 2, same path`, `leaf_index 0, same
path`). The inclusion-path rule is now stated normatively in the draft ("Inclusion Paths") with the
four things a verifier must reject rather than accept with a caveat, which is the same finding
written for a reader who is implementing rather than reviewing.
