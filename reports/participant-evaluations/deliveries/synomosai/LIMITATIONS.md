# Limitations and non-claims

- **This is not a resolution of either finding.** The VATE receipt still accepts the published
  proof, the proof with `promoted` removed, and the proof with `promoted` repeated. The WIMSE
  `inclusion_path` still carries no orientation. What exists is a measurement of the cost and a
  proposed normative sentence, quoted below. Until the rule is in the specification, a third-party
  verifier can still accept a proof we reject, and be right by its own reading.
- **The VATE verifier still needs openssl for a verdict.** `verify_receipt.py` has no library
  fallback; on a host without openssl it raises `FileNotFoundError`. The cryptography helper in
  this package demonstrates that the signature is verifiable without openssl, but it is not wired
  into the verifier.
- **The reverse sibling order is rejected here, not accepted.** Xinghua's verifier skips a
  promoted entry wherever it appears and accepts the reverse; ours checks that a promoted sibling
  equals the accumulator and rejects it. The two results should be reported separately.
- **The lenient column is our model, not a participant's implementation.** We did not review the
  `uibc-core` verifier and make no claim about what it does with a path.
- **Two implementations, one author.** Python and TypeScript agreeing is evidence against a
  transcription error, not against a shared misreading. A differential fuzzer over generated
  receipts (`tools/fuzz/differential_authorization.py`) narrows that further; it is still our
  testing, not independent validation.
- **No knowledge of your harness.** We cannot say which of *your* layers accepts both without
  reading it, and we have not.
- **The `uibc-core` gate finding is narrow.** We downloaded the 0.5.12 sdist and ran its
  `tools/shipped_commands_check.py`, which passed. Its own manifest lists
  `python -m check_lab_bundle.py <dir> <zip>`, which does not resolve. We did not run the
  `uibc-core` verifier or audit the rest of the package.
- **Nothing has been filed.** No specification change has been submitted anywhere.

## The proposed sentence

> A verifier MUST NOT infer the orientation of an entry in `inclusion_path` from its digest or from
> trial. It MUST derive, for each level from 1 to `ceil(log2(tree_size))`, whether the current node
> is a left or right child from `leaf_index` and `tree_size`, and MUST reject a path whose length
> does not match the number of levels at which the node has a sibling.

That sentence is also in `reports/participant-evaluations/nti-spec/README.md` §1, which is the
queue of specification edits this exchange produced. It has not been applied to the specification
repository.

## What would count as evidence the finding is fixed

A conformance case in the neutral matrix whose proof is the `leaf_index 2, same path` variant and
whose expected verdict is `reject` under a *lenient-by-default* third-party verifier — i.e. a case
that fails on a verifier that guesses, not on one that derives. We do not have such a case, because
we cannot write a case that constrains somebody else's implementation.
