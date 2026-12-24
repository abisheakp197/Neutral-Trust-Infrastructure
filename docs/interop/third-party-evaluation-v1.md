# Evaluating NTI authorization without trusting its authors

This package exists so that someone who has never spoken to the author can reach
their own conclusion about whether `nti.receipt.pq/7` says what it claims, and
whether two independent verifiers agree on what it means.

## What this is not

* It is not an approval, an adoption, a certification, or an endorsement by any
  standards body, regulator, or company. No IETF working group, W3C group, CEN
  committee, or ISO committee has reviewed this document.
* It is not a conformance test suite with an owner. There is no certifying body
  behind it, so "passes the vectors" means "answers these cases as expected",
  not "certified".
* It is not independent of its author in the sense that matters most. Both
  implementations, the specification and the vectors were written by one person.
  Work done by one person is evidence about the work; it is not evidence about
  agreement in a market.

Everything below can be checked from this repository alone.

## What to read, in order

| Step | File | Why |
|---|---|---|
| 1 | `docs/ietf/draft-abisheak-nti-receipts-01.md` | the rule set: thirteen dimensions, scope algebra, chain binding, revocation, time |
| 2 | `interop/authorization-v7-vectors/` | 32 cases, each a receipt plus the inputs a receiver supplies, each with an `expected.json` and a `why.txt` |
| 3 | `packages/nti-conformance/` | the Python verifier |
| 4 | `packages/nti-verify-ts/` | the TypeScript verifier, written from the rule set and sharing no code with the Python one |
| 5 | `interop/differential-fuzz/REPORT.md` | what happened when the two were run against inputs nobody wrote by hand |

## How to run it

    # Python verifier, one case
    cd interop/authorization-v7-vectors/01-established
    /path/to/python -m nti_conformance.cli --receipt receipt.json --public-key receipt.pub \
        --keyring keyring.json --policy-file policy.json --admission admission.json \
        --authority-state authority-state.json --require-authorized-execution

    # the whole Python suite
    python -m pytest packages/nti-conformance/tests -q

    # the TypeScript suite, including the parity harness against Python
    cd packages/nti-verify-ts && npm ci && npm run build && npm test

    # differential fuzzing: random receipts, both verifiers, compared
    python tools/fuzz/differential_authorization.py --cases 120 --seed 20261215

Exit codes are the same in both verifiers: `0` PASS, `1` FAIL, `2` INCONCLUSIVE,
`64` usage, `65` malformed input. A CI gate can swap one for the other only if
those mean the same thing in both, which is what the parity harness checks.

## The questions an evaluator should answer

Answer these yourself before reading our answers, and write down where you
disagree. A disagreement is the useful output of this package.

1. **Does the rule set answer the question it claims to answer?** Read the
   thirteen dimensions. For each, does the case file show evidence being read,
   or is the answer carried by something the party under examination wrote?
2. **Is a gap distinguishable from a failure?** `not_established` must never be
   reported where the evidence says the answer is no, and `contradicted` must
   never be reported where the verifier merely lacks a document. Cases 02, 08,
   09, 13, 26 and 30 are the ones to try.
3. **Can authority be invented?** Cases 22 and 32 are escalation by scope.
   Case 24 is a signature that verifies under a key belonging to a different
   principal. Case 25 is a signature that does not verify at all.
4. **Can a grant be made to admit more than it granted?** Cases 12 and 23 are
   the attenuation cases: one widening, one written with the other spelling of
   the same member.
5. **Can the revocation question be answered by the wrong document?** Cases 08,
   10, 11, 29, 30 and 31. The grant names a statement; the receiver may hold
   several; the one of record is the latest signed by the authority.
6. **Is the answer stable across implementations?** Run both, compare. Then run
   the fuzzer with your own seed and see whether it finds something we did not.

## What is frozen and what may change

Frozen for this version: the thirteen dimension names and their four states, the
exit codes, the vector directory layout (`receipt.json`, `expected.json`,
`why.txt`, plus the inputs), and the meaning of `established`, `contradicted`,
`not_established` and `not_applicable`.

Not frozen: the wording of `basis` strings and the contents of `evidence` arrays.
They are written for a reader, and a test that asserts on their exact text is
testing prose. Compare states, verdicts and exit codes.

## How to report a finding

Open an issue with:

* the case directory, or the fuzzer command and seed;
* both reports (`--json` from each verifier) for the same bytes;
* which implementation you believe is wrong, and which sentence of the rule set
  says so.

A disagreement between the two implementations is treated as a defect in the
rule set until proven otherwise: if two careful readers of one paragraph reach
different answers, the paragraph is the problem.

## Honest state of the evidence

| Question | Answer |
|---|---|
| Are there two implementations? | Yes, Python and TypeScript, tested against 32 shared vector cases |
| Were they written independently? | By the same author, from the rule set, without shared code |
| Has a third party run them? | Not yet |
| Has any standards body reviewed the rule set? | No |
| Has the differential fuzzer ever found a divergence? | Yes. Five in the first sweep of 40 cases; two were real authorization defects, one a CLI validation divergence, two were defects in the harness itself. All fixed. See `interop/differential-fuzz/REPORT.md` |
| Is the vector set complete? | No. It is 32 cases chosen to be adversarial, not exhaustive |
| Is a passing run proof of security? | No. It is evidence that these cases are answered as documented |

That table is the part a reviewer should read first. A pack that claims more
than this is a pack that has stopped being useful.
