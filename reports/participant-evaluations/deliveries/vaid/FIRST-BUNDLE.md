# First bundle exchange — draft, not sent

Prepared 2026-12-24 for Allan Smeyatsky. This defines the smallest useful first exchange. It does
not claim that VAID tooling was run, and it does not claim that a VAID badge was verified.

## 1. The NTI side, ready now

These are NTI's own vectors, not VAID artifacts. They show what the NTI verifier does on bytes
whose shape is described in `FIXTURES.md`. Paths beginning `../../` are relative to this directory;
paths beginning `interop/` are relative to the repository root.

| Artifact | What it is | Command | Measured result |
| :--- | :--- | :--- | :--- |
| `../../vaid/vectors/ed25519-receipt.json` | Ed25519 signature in a document that names `nti.receipt.pq/4` | `RUN.md` step 2 | `FAIL`, exit 1 — the algorithm is not admitted by that rule set |
| `../../vaid/vectors/ed25519-receipt-classical-profile.json` | the same record under `nti.receipt.ed25519/1` | `RUN.md` step 3 | `PASS`, exit 0 |
| `../../vaid/vectors/ed25519-attestation.canonical` + `.json` + `ed25519.pub` | the signed bytes, the VAID-shaped attestation and its key | `RUN.md` step 4 | `PASS Ed25519 signature verifies`, exit 0 |
| `interop/authorization-v7-vectors/01-established` | a one-link chain that narrows | `RUN.md` step 6 | `PASS`, exit 0 in Python and TypeScript |
| `interop/authorization-v7-vectors/03-delegation-widens` | a child that adds a capability | `RUN.md` step 6 | `FAIL`, exit 1 in both |
| `interop/authorization-v7-vectors/04-delegation-chain-broken` | a link issued by another principal | `RUN.md` step 6 | `FAIL`, exit 1 in both |
| `interop/authorization-v7-vectors/24-link-key-belongs-to-another-principal` | a key bound to another principal | `RUN.md` step 6 | `FAIL`, exit 1 in both |

The bad cases are deliberate. They show that NTI's chain rule is enforced rather than decorative.
They are not tests of VAID's chain.

## 2. What we need from VAID for the return half

Please send the smallest bundle that can answer these questions. File names can be yours; the
contents are what matters.

| # | Artifact | Why it is needed |
| :--- | :--- | :--- |
| B1 | `vaid-mint` (or equivalent) version, commit and exact invocation | so a result can be tied to a version, not to "VAID" |
| B2 | the root badge and its issuer public key | the trust anchor for a chain |
| B3 | a two-hop chain that narrows authority | tests the attenuation claim at one boundary |
| B4 | one valid action record using the child badge | the positive control |
| B5 | a widened child, a modified signature, and a revoked-at-use case | the three negative controls; each should be refused by the rule that owns it |
| B6 | the exact signed bytes and the canonicalisation rule for B2–B5 | a digest or signature comparison is meaningless without the preimage |
| B7 | one cross-organization revocation artifact and the time it takes effect | tests status at an instant, not a registry lookup |
| B8 | one Ed25519 + ML-DSA hybrid sample, if the documented path is implemented today | lets us report whether it is a VAID profile, an NTI profile, or neither |
| B9 | the verifier command that consumes B2–B7 offline | so the result is reproducible without your account or service |
| B10 | your expected result for each artifact | a disagreement is only useful if both expectations are written down |

B8 is optional. B1–B7, B9 and B10 are the minimum for a meaningful first exchange.

## 3. How the returned bundle will be run

1. Hash every received file before and after the run; nothing is edited in place.
2. Run your verifier first, using B9, and record its output and exit code as the VAID baseline.
3. Map each artifact through `MAPPING.md`, then run the NTI verifier with
   `--require-authorized-execution` on the `/7` path.
4. For an Ed25519 record, also run it under `nti.receipt.ed25519/1`. A record that names
   `nti.receipt.pq/4` but carries Ed25519 is expected to be `FAIL`, not `INCONCLUSIVE`.
5. Report each result as one of: `accepted`, `rejected`, `not_established`, or `out of scope`.
   "Not established" is not a soft rejection, and `PASS` is not an authorization claim.
6. Send back the transcript and the hashes, including any disagreement.

We will not modify VAID's artifacts to make them fit an NTI schema. If a mapping needs a change,
that is a finding for the next exchange.

## 4. Supported, unsupported and untested

| Combination | Status | Evidence |
| :--- | :--- | :--- |
| NTI receipt signed with ML-DSA-87 | supported | NTI's receipts and `/7` vectors |
| NTI receipt signed with Ed25519 under `nti.receipt.ed25519/1` | supported | `ed25519-receipt-classical-profile.json`, `PASS`/0 |
| Ed25519 inside a document that names `nti.receipt.pq/4` | refused by design | `FAIL`/1, message in `EXPECTED_RESULTS.md` §1 |
| A VAID badge carried by digest inside an NTI authority object | specified, not executed with a VAID badge | `MAPPING.md` §1, §4 Option A |
| VAID Ed25519 bytes passed as an NTI classical-profile receipt | candidate, not tested | needs B2–B6 |
| VAID's Ed25519 + ML-DSA hybrid | not tested, not adopted | needs B8; NTI has no hybrid profile |
| NTI attenuation on NTI's own chain | supported and measured | four `/7` vectors, `EXPECTED_RESULTS.md` §4 |
| VAID attenuation on a VAID chain | not tested | needs B3 and B5 |
| Cross-organization revocation | NTI reads a signed snapshot from a file or URL; VAID's mechanism not tested | needs B7; NTI fetches only the signed statement, not VAID's registry |
| Offline verification | NTI supports it; VAID's claim was not exercised | needs B9 |
| Replay detection | not provided by an NTI receipt | receiver-side store keyed on `receipt_id` is required; see `LIMITATIONS.md` |

## 5. What would count as progress

Agreement means both sides score the same artifact the same way, from the same bytes, and can
repeat it. A disagreement with a named cause is also progress. Neither side's `PASS` is an
endorsement, an adoption, or a statement that the other implementation is correct.

The reciprocal offer stands: the SynomosAI negative proof vector
(`../../synomosai/negative-vector.json`) and the EMILIA authority-timing exercise (`../../emilia/`) are
the two places where an outside verifier's reading would be most useful.
