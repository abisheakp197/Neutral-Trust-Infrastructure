# nti-spec — proposed edits, not applied

Three of this session's deliverables land in the specification rather than in code. They are
collected here as text, because `abisheakp197/nti-spec` (commit `c5a21f4`, 2026-12-18T16:19:34Z)
is a separate repository and none of these edits has been made there. Nothing below has been
agreed with any participant; two of the three came from participant findings.

## 1. Inclusion proof orientation (from the SynomosAI exchange)

Where: `docs/interop/clearing-anchor-extension.md`, after the paragraph that defines
`inclusion_path`.

Why: the path carries no orientation bits, and the text never says orientation must be derived
from `leaf_index` and `tree_size` rather than inferred. Measured: with the anchor from
`interop/wimse-v3/receipts/receipt-v3-clean.json`, a verifier that searches orientation accepts
the same two path entries as a proof for position 3, 2 and 0. NTI's Python and TypeScript
verifiers both refuse all of that, so the change is a clarification and moves no verdict.

Text: `../synomosai/README.md` section 4.

## 2. What a PASS claims (from the REHT exchange)

Where: the receipt schema's description of `action.payload_hash`, and the verifier's `--help` and
README.

Why: `action.payload_hash` is the digest of the effect *the signer says* it acted on, and a bare
PASS establishes integrity and attribution only. REHT's #161 finding is reproduced on their
receipts (`../reht/REPRODUCTION.md` section 2) and the published verifier still returns PASS for a
gate-signed mutated effect. Two parts of their ask are affordable and one is not; the split is in
`../reht/REPRODUCTION.md` sections 6 to 8.

Text: `../reht/REPRODUCTION.md` section 7 — one paragraph for the schema, one for the verifier's
claim label (`authorisation: ESTABLISHED | NOT ESTABLISHED`).

## 3. Authority at an instant (from the EMILIA exercise)

Where: nowhere yet; this is the open design question.

Why: `nti-conformance` has no input for an evaluation instant and does not compare the status it
carries with the decision it carries. A receipt whose own `observed_status` says `revoked` at
10:15 with `decision: Allow` PASSes (`../emilia/transcripts/conformance-acceptance.txt`). EMILIA's
two-case exercise shows what a receiver has to do instead, and what it costs.

This is not a wording change: it is either an evaluation-instant input, a policy document handed
to the verifier, or nothing at all with the limitation stated. It should be decided with EMILIA
rather than written into the specification unilaterally.

## 4. Release provenance (not a spec edit)

`pip install nti-conformance==0.5.1` does not install the code under tag `v0.5.1`. That is a
process defect, recorded in `../reht/REPRODUCTION.md` section 3. The fix is a tag that matches the
release commit or a new version, and it is the maintainer's decision.
