> **Superseded 2026-12-24.** The authoritative readiness report is
> [`DELIVERY_READINESS.md`](DELIVERY_READINESS.md). This 2026-12-15 review is retained as
> history. Its `HEAD`, changed-path count, participant names, test counts and
> `recompute.py` result are out of date; do not use it as delivery instructions.

# Final delivery status — what is ready to send, participant by participant

Assembled 2026-12-15 (machine date) from the working tree, not from a commit. Every command
below was run against this tree; every count is what the command printed.

**Nothing here has been sent, published, tagged or committed.** No participant has replied to
these documents, agreed with them, or adopted anything. Where this file says "ready", it means
"the artefact is correct and self-consistent", not "approved for sending" — see the blockers at
the end.

## State of the tree you would be sending from

| Fact | Value | Why it matters to a participant |
| :--- | :--- | :--- |
| `HEAD` | `a5513c1` on `main` | The commit a reader can fetch |
| Working tree | 184 changed paths, uncommitted | **The authorization work of this session is not in `a5513c1`.** A participant given "main" gets none of it |
| `packages/nti-verify-ts/dist/` | gitignored (`.gitignore:4` `**/dist/`) | A fresh clone has **no** TypeScript verifier until `npm ci && npm run build` |
| `nti-conformance` on PyPI | 0.5.1, not the code under tag `v0.5.1` | Any pin to 0.5.1 installs a verifier without `--expected-payload-hash` |
| `nti-verify` on npm | not published | The TypeScript verifier is source only |

Because of row 2, no document here should be sent with a commit hash as the reference until the
tree is committed. Until then the honest reference is "working tree, uncommitted, 2026-12-15".

## Identity check before anything is sent — 4 of 7 do not match

The repository and your list disagree on who four of these participants are. I did not change
either side; sending to the wrong name in the first line of a letter is the kind of error that
ends a correspondence.

| Directory | Name in this repository | Name in your list | Where the repository says it |
| :--- | :--- | :--- | :--- |
| `emilia/` | Laura | **Iman** | `emilia/README.md:3` "Participant request (Laura)" |
| `firecrawl/` | no name given | **Laura** | `firecrawl/README.md` — no name, no thread |
| `vaid/` | Solara & Associates (Dmitry Sorokin) | **Allan Smeyatsky** | `vaid/README.md:3` |
| `creduent/` | IDevSec (Kanishka Kanojia) | **Kashish Kanojia** | `creduent/README.md:3` |
| `reht/` | Njål Gaute Solland | Njal | agrees |
| `synomosai/` | Xinghua Zhao | Xinghua Zhao | agrees |
| `buzz-hivelife/` | Hive Life Haven Inc. / Buzz | Buzz | agrees |

The EMILIA/Firecrawl pair is the one to look at first: the repository puts Laura on EMILIA and no
name on Firecrawl, and your list puts Laura on Firecrawl and Iman on EMILIA. That is consistent
with the two having been swapped when the directories were assembled. It is not proof, and I have
not acted on it.

---

# 1. Xinghua Zhao / SynomosAI

**1. Their request, as recorded.** An ordering ambiguity in how a receipt's inclusion proof is
read: `inclusion_path` is a bare list of sibling digests and the specification never says the
orientation must be *derived* from `leaf_index` and `tree_size` rather than *inferred*.
`synomosai/RESPONSE.md` opens by stating what was not claimed: no defect was found in their
implementation, because their implementation was not available to test.

**2. What is done.** Ten variants derived from one real anchor
(`interop/wimse-v3/receipts/receipt-v3-clean.json`, leaf_index 3 of 4, `tree_head 193ca7f7…`),
run through the Python and TypeScript inclusion verifiers; the cost of a lenient reading measured
(the same two path entries are accepted as proof of position 3, 2 and 0; a path of length *n*
costs up to 2^n orientations); a portable negative vector that needs no NTI code; proposed
specification text.

**3. Files, commands, packages.**
- `reports/participant-evaluations/synomosai/README.md` — the finding and the matrix
- `reports/participant-evaluations/synomosai/proof-matrix.json` — stored matrix output
- `reports/participant-evaluations/synomosai/proof_matrix.py` — the generator
- `reports/participant-evaluations/synomosai/negative-vector.json` — portable vector
- `reports/participant-evaluations/synomosai/RESPONSE.md` — draft letter
- `reports/participant-evaluations/nti-spec/README.md` §1 — the proposed text
- Command: `.venv/bin/python reports/participant-evaluations/synomosai/proof_matrix.py`
  (needs `cd packages/nti-verify-ts && npm ci && npm run build` first, see blocker B2)

**4. Incomplete or unavailable.** Their implementation was never located or run, so this is a
report about the specification and about NTI's verifiers, not about their code. The proposed
specification text is **not applied**: `abisheakp197/nti-spec` is a separate repository and no
edit has been made there. Verified today: the script crashes on a clone without a built `dist/`.

**5. The deliverable to send.** `RESPONSE.md` plus the directory, and the one-paragraph proposed
text quoted in it. It needs the build step stated in the README first (I added it, see the change
log at the end).

**6. Ready to send?** **Yes, after the build-step line** — the letter's claims match the
measurement, and it does not claim anything about their code. Not send-ready with a commit hash
(B1).

---

# 2. Allan Smeyatsky / VAID

**1. Their request, as recorded.** What NTI can carry of a VAID badge and where the two stop
agreeing — a mapping plus reciprocal tests, with specific questions about scope attenuation,
revocation, and whether a VAID-issued record may be ML-DSA-87 with the badge bound by digest.
Recorded in `vaid/README.md` and `vaid/RESPONSE.md`.

**2. What is done.** The Ed25519/ML-DSA-87 boundary measured across three NTI entry points; a
mapping table; two integration options with their costs; four numbered findings, including the
one that matters most for them — that a badge bound by digest works today while a mixed-signature
record needs a decision about what a mixed PASS means.

**3. Files, commands, packages.**
- `reports/participant-evaluations/vaid/README.md`
- `reports/participant-evaluations/vaid/RESPONSE.md`
- `reports/participant-evaluations/vaid/ed25519_receipt.py`
- `reports/participant-evaluations/vaid/vectors/` — `ed25519-receipt.json`,
  `ed25519-receipt-classical-profile.json`, `ed25519-attestation.json`, `.canonical`, `ed25519.pub`
- Command: `.venv/bin/python reports/participant-evaluations/vaid/ed25519_receipt.py`

**4. Incomplete or unavailable.** `vaid-mint` was never installed and no VAID badge in the
directory was produced by their tooling; the attestation is written to the shape their
documentation describes and says so in the file. Their three questions remain unanswered by them,
and nothing here can answer them. **And the letter is now wrong about our own tool** — see 6.

**5. The deliverable to send.** The corrected `RESPONSE.md`, the README, the script and the four
vectors.

**6. Ready to send?** **No.** `vaid/RESPONSE.md` still opens with "Ed25519 cannot be verified by
NTI's released verifier … `INCONCLUSIVE` … `--alg Ed25519` is a usage error (exit 64)". Measured
today, on this tree:

```
nti-conformance --receipt …/ed25519-receipt.json          FAIL (exit 1)   # classical sig under .pq/4: correctly refused
nti-conformance --receipt …-classical-profile.json        PASS (exit 0)   # nti.receipt.ed25519/1
nti-conformance --alg Ed25519 …                           PASS (exit 0)   # raw signature verifies
```

`vaid/README.md` carries a correction block ("Correction, this revision"); the letter does not.
I added a correction section to the letter rather than rewriting its findings.

---

# 3. Kashish Kanojia / Creduent

**1. Their request, as recorded.** A mapping and reciprocal tests: Creduent signs Ed25519 over
RFC 8785 JCS bytes, NTI signs ML-DSA-87 over sorted-keys JSON, so what breaks and what does not.
Read from `idevsec/creduent` `SPEC.md` at commit `7cf0f13`.

**2. What is done.** The two canonicalisers compared with a real RFC 8785 implementation as the
oracle; one document shape that agrees byte for byte and one that does not (`"protocol_version":
2.0` — JCS writes `2`, NTI's sorted-keys form writes `2.0`, and the signature covers different
bytes); the divergence reproduced through NTI's own neutral matrix rather than by argument; and
then fixed in 0.6.0 — `nti_conformance.jcs` implements RFC 8785, `demo-sorted-json-ed25519` was
renamed from a misnomer, and `demo-rfc8785-ed25519` was added.

**3. Files, commands, packages.**
- `reports/participant-evaluations/creduent/README.md`
- `reports/participant-evaluations/creduent/RESPONSE.md`
- `reports/participant-evaluations/creduent/jcs_boundary.py`
- `reports/participant-evaluations/creduent/jcs-boundary.json` — stored results (accurate; see 4)
- `reports/participant-evaluations/creduent/vectors/creduent-integral.json`, `creduent-one-float.json`
- Command: `.venv/bin/python reports/participant-evaluations/creduent/jcs_boundary.py --jcs-python .venv/bin/python`
  (`jcs` is installed in the project venv now; it was a throwaway venv when written)

**4. Incomplete or unavailable.** The Creduent SDK was never installed and no Creduent-signed
document was used. Today's run prints:

```
demo-rfc8785-ed25519  [ed25519]
  creduent-integral    accept   python-stdlib accept
  creduent-one-float   accept   python-stdlib accept
gap: demo-rfc8785-ed25519: one verifier and no second opinion
```

`jcs-boundary.json` records `one float … nti_verifies: false`, and that remains correct: the
signature was made over RFC 8785 bytes and the sorted-keys form is a different byte sequence, so
it must not verify there. The two canonical forms were never merged, and should not be — 0.6.0
added a profile that declares RFC 8785, not a canonicaliser that guesses. What is stale is the
letter: it presents "both verifiers reject a document signed the way your specification requires"
as current, when their two vectors now pass under `demo-rfc8785-ed25519`.

**5. The deliverable to send.** The corrected `RESPONSE.md`, the two vectors, and `jcs-boundary.json`.

**6. Ready to send?** **No, one edit short.** The correction block is now in the letter; what it
still needs is for the body sentence asserting the rejection as current to be read against it, and
only the addressee needs confirming after that. The artefacts themselves are accurate.

---

# 4. Iman / EMILIA

**1. Their request, as recorded.** The same order evaluated twice: once under a rule that commits
authority at signing, once under a rule that requires authority at supplier acceptance
(`emilia/README.md:3`, attributed there to Laura).

**2. What is done.** One order, one timeline, one set of signed artefacts, two policy files; the
runs differ in nothing but which policy is passed. Measured today:

| Run | Result |
| :--- | :--- |
| `--policy policy/authority-at-signing.json` | **PASS**, exit 0 |
| `--policy policy/authority-at-acceptance.json` | **FAIL**, exit 1 (`policy FAIL`) |
| `--policy …-acceptance --bundle bundles-missing-when` | **INCONCLUSIVE**, exit 2 — "the authority was withdrawn but the statement does not say when" |

`evaluate.py` refuses to run without a policy and refuses a policy that names no instant.

**3. Files, commands, packages.**
- `reports/participant-evaluations/emilia/README.md`
- `reports/participant-evaluations/emilia/evaluate.py`, `build.py`, `test_emilia.py`
- `reports/participant-evaluations/emilia/policy/authority-at-signing.json`, `…-at-acceptance.json`
- `reports/participant-evaluations/emilia/bundles/`, `bundles-missing-when/` (with `keys/`)
- `reports/participant-evaluations/emilia/transcripts/case-a.txt`, `case-b.txt`,
  `case-b-missing.txt`, `conformance-acceptance.txt`
- Commands: as in the table above; `.venv/bin/python -m pytest reports/participant-evaluations/emilia -q` → **14 passed**

**4. Incomplete or unavailable.** **There is no `RESPONSE.md`** — EMILIA is the one participant
with an exercise and no letter. Their product was not used or evaluated; the order is synthetic and
the directory says so. The bundle is verifiable byte for byte but not reproducible byte for byte
(keys are generated per build and never written). The stored transcript is at `pq/5` and is a
faithful record — re-running it today reproduces the same FAIL — but the question it raises is now
answered by the verifier itself (`nti.receipt.pq/6`, `--require-authorized-execution`), which the
transcript does not mention.

**5. The deliverable to send.** The README, the three transcripts, and a letter that does not yet
exist, saying what changed in 0.6.0 and what the participant got for their question.

**6. Ready to send?** **No** — no letter exists. The technical material is ready; the reply is not.

---

# 5. Laura / Firecrawl

**1. Their request, as recorded.** **None.** `reports/participant-evaluations/firecrawl/README.md`
closes with "Draft note to Firecrawl, if it is ever sent … there is no open thread with Firecrawl
in this repository". If Laura asked for something specific, that request is not in this repository
and nothing here was written against it.

**2. What is done.** An audit of the existing package at `examples/firecrawl-evaluation/`, plus two
wording changes to `LIMITATIONS.md`: a new section "Where the receipt and the run disagree" (the
`success: true` with `metadata.statusCode: 404` case, and the rule that the evaluator's output is
what the package stands behind), and a paragraph naming which `0.5.1` the pin installs.

**3. Files, commands, packages.**
- `reports/participant-evaluations/firecrawl/README.md`
- `examples/firecrawl-evaluation/README.md`, `LIMITATIONS.md` (line 154 onwards), `VERIFICATION.md`
- `examples/firecrawl-evaluation/live-run-20261224/` — the recorded run
- `examples/firecrawl-evaluation/verify_bundle.py`
- Commands: `.venv/bin/python -m pytest examples/firecrawl-evaluation -q` → **49 passed**;
  `.venv/bin/python examples/firecrawl-evaluation/verify_bundle.py --bundle examples/firecrawl-evaluation/live-run-20261224` → `verdict PASS (exit 0)`

**4. Incomplete or unavailable.** No provider signature exists anywhere in the bundle; every
receipt is signed by this repository's recorder, `org:local-recorder`. `nti-verify` is not on npm.
The pin `nti-conformance==0.5.1` installs a verifier that is not the tagged code and lacks
`--expected-payload-hash`. Content truth is out of scope, and completeness is completeness against
one signer's request set.

**5. The deliverable to send.** A pointer to `examples/firecrawl-evaluation/README.md` and the
draft note at the end of the participant README — nothing more.

**6. Ready to send?** **Cannot be answered.** With no request on record there is nothing to check a
reply against. If a real request exists, send it to me in writing and the reply has to be written
against it; the package itself is accurate as it stands.

---

# 6. Njal / REHT

**1. Their request, as recorded.** A reciprocal test of their #161 finding, quoted verbatim in
`reht/REPRODUCTION.md` §1: *"The verifier checks that a receipt is well formed and correctly
signed. It holds no independent reference to the effect that was authorised. A gate can therefore
sign a receipt over a manipulated effect, and the verifier returns PASS."* With three invariants
for what a PASS may claim.

**2. What is done.** Their bytes vendored with SHA-256 provenance from `rrglab/heimel`
`2b8df37`; an 11-case matrix; the source-vs-tag measurement; a classification of which parts of
their ask are affordable; proposed normative wording; two options with compatibility costs.
Ran today: **11/11 agree, 0 disagreements**, `nti-conformance 0.6.0`.

**3. Files, commands, packages.**
- `reports/participant-evaluations/reht/REPRODUCTION.md`, `RESPONSE.md`, `run_matrix.py`, `test_reht_matrix.py`
- `reports/participant-evaluations/reht/inputs/` — five receipts, `observer/*.json` (four),
  `reht-six-vectors.fixture.json`, `PROVENANCE.md`, `results.json`
- `reports/participant-evaluations/reht/results-published-0.5.1.json` (6 agree / 5 disagree),
  `results-source-0.6.0.json` (11 / 0), `results-a5513c1.json` (11 / 0, the current tree), and
  `results-source-main.json` (11 / 0, **labelled 0.5.1** — written before the 0.6.0 work)
- Commands: `.venv/bin/python reports/participant-evaluations/reht/run_matrix.py --python .venv/bin/python --label main-2026-12-15`
  and `.venv/bin/python -m pytest reports/participant-evaluations/reht -q` → **11 passed**

**4. Incomplete or unavailable.** The PyPI 0.5.1 wheel is still not the tagged code — a published
artefact cannot be rewritten, and the fix is a new version. The deployment-level half of their
invariant 3 is not something a verifier can absorb, and the document says so. Two things are stale
or missing:

- `results-source-main.json` reports `nti_conformance_version: 0.5.1` under the label `source-main`.
  It was written before the 0.6.0 work and no longer describes `main`.
- Their exact case is now answered better than the stored matrix shows. Measured today on
  `inputs/njal-c2-signed-over-mutation.json` (the gate-signed mutated effect):

  | Invocation | Verdict | Exit |
  | :--- | :--- | :--- |
  | default (`/5`) | `PASS` | 0 |
  | `--require-authorized-execution` | `INCONCLUSIVE`, `authority_validity: not_established` | 2  |

  So the claim "a gate can sign a mutated effect and the verifier says PASS" is now true only of
  the default invocation; asked the authorisation question, the verifier refuses to say PASS. That
  is the strongest available answer to their finding and it is not in the letter.

**5. The deliverable to send.** `RESPONSE.md` + `REPRODUCTION.md` + `inputs/` + the three results
files.

**6. Ready to send?** **Yes.** Both gaps are closed: a "Re-run against the current tree (2026-12-15)"
section carries the `--require-authorized-execution` measurement below, `results-a5513c1.json` is
the correctly labelled run, and the mislabelled file is described rather than rewritten.

---

# 7. Buzz / Hive Life

**1. Their request, as recorded.** Run their published instrument
(`github.com/Buzz-Hive-Life/agent-authority-adherence`) against the transcript they published as
`live-93f2777cbd38.json`.

**2. What is done.** Seven documented commands run at their commit
`0a9a3b06ebdba7cc867f7435cdddc972a7a4e182`, Python 3.13.15, no network, no credentials. The pins
match (17 and 48 files), the five README commands exit 0, all three calibration digests reproduce,
and `--reverify` on the published bytes returns `REVERIFY: PASS` with `sha256 337bfcd5e776…` and
the filename preimage `337bfcd5e776` matching the body. The verdict re-scores 6 PASS / 2
INDETERMINATE (AA-05, AA-08), named rather than rounded.

**3. Files, commands, packages.**
- `reports/participant-evaluations/buzz-hivelife/README.md`, `RESPONSE.md`
- `reports/participant-evaluations/buzz-hivelife/transcripts/00-pins.txt` … `07-digest.txt`
- Their repository at that commit is required; nothing of theirs is vendored here.

**4. Incomplete or unavailable.** Not re-runnable in this environment: it needs a clone of their
repository (network). The transcripts are therefore the only record of the run. Their own report of
2026-12-23 reproduced **0.5.0 / 0.5.1**, not the current tree — that is their evidence, at their
version, and it is listed in `ADOPTERS.md` under "Independent technical reproductions".

**5. The deliverable to send.** `RESPONSE.md` with the four transcripts (00, 01, 05, 06) attached.

**6. Ready to send?** **Yes.** This is the one letter whose claims are entirely about the
participant's own artefacts, and every one of them was re-derived from their bytes.

---

# 8. Other participants with outstanding requests

None. `reports/participant-evaluations/` holds seven participant directories plus `nti-spec`, which
is not a participant but the queue of specification edits three of these exchanges produced.

`nti-spec` status, since it is the one place where a participant was promised something:

| Proposal | From | Status |
| :--- | :--- | :--- |
| 1. Inclusion-proof orientation | SynomosAI | **Not applied.** Separate repository, no edit made |
| 2. What a PASS claims | REHT | Addressed in 0.6.0 (claim label, `NOT-AN-AUTHORIZATION-CLAIM`) |
| 3. Authority at an instant | EMILIA | Addressed in 0.6.0 (`--require-authorized-execution`, `pq/6`) |
| 4. Release provenance | REHT | 0.6.0 records its build commit and digests; 0.5.1 stays as published |

---

# Cross-cutting verification

## Is the latest authorization work in the deliverables?

**No.** This is the largest gap in the packet. The `/7` rule set, the thirteen dimensions, and
`--authority-state` do not appear in any participant README or letter — the only hits are
`emilia/test_emilia.py`, the `pq/5` transcript, `reht/results-source-0.6.0.json` and
`nti-spec/README.md`. Concretely:

| Participant | Their material reflects | Today's code says |
| :--- | :--- | :--- |
| REHT | `PASS` for c2 (default invocation) | `PASS` by default, `INCONCLUSIVE` exit 2 with `--require-authorized-execution` |
| VAID | `INCONCLUSIVE` / exit 64 for Ed25519 | `FAIL` under `.pq/4`, `PASS` under `nti.receipt.ed25519/1`, `--alg Ed25519` works |
| Creduent | NTI rejects a JCS float document | NTI accepts it (`demo-rfc8785-ed25519`) |
| EMILIA | conformance transcript at `/5` | unchanged FAIL — the transcript is still faithful |
| SynomosAI | inclusion proof, unaffected by `/7` | unchanged, agrees |
| Buzz | their artifacts, no NTI verifier involved | unaffected |

## Are the implementations and test results represented accurately?

Measured on this tree today:

| Command | Result |
| :--- | :--- |
| `.venv/bin/python -m pytest packages/nti-conformance/tests -q` | **328 passed** |
| `cd packages/nti-verify-ts && npm test` | **89 pass, 1 skip** (the parity test skips without `NTI_PYTHON_VERIFIER`) |
| `NTI_PYTHON_VERIFIER="/workspace/nti/.venv/bin/python -m nti_conformance.cli" PYTHONPATH=packages/nti-conformance/src node --test test/parity.test.js` | **6 pass, 0 skip** |
| `.venv/bin/python -m pytest reports/participant-evaluations/emilia -q` | **14 passed** |
| `.venv/bin/python -m pytest reports/participant-evaluations/reht -q` | **11 passed** |
| `.venv/bin/python -m pytest examples/firecrawl-evaluation -q` | **49 passed** |
| `.venv/bin/python tools/fuzz/differential_authorization.py --cases 200 --seed 20261215` | **0 disagreements** (43 PASS / 108 FAIL / 39 INCONCLUSIVE / 10 usage) |

`STATUS.md` says EMILIA has "8 tests"; it has 14. Every other count in `STATUS.md` still holds.

## Technical interoperability, independent evaluation, adoption — kept apart

| | What it means | What exists here |
| :--- | :--- | :--- |
| **Technical interoperability** | Two implementations, or two formats, produce the same answer on the same bytes | Python and TypeScript agree on 48 written authorization vectors (32 `/7`, 16 `/5`) and 200 generated cases; NTI and VAID boundaries measured; NTI and Creduent canonicalisation compared. **All of it is our own testing, against our own reading of the drafts** |
| **Independent evaluation** | Another party ran the tools and published what it saw | **One exists:** Buzz / Hive Life, 2026-12-23, against 0.5.0 / 0.5.1, listed in `ADOPTERS.md`. Nothing in this packet has been independently evaluated: no participant has run any of it |
| **Adoption** | Someone integrates or endorses | **None.** `ADOPTERS.md` says "No named external adopter is listed at this time" |

Our numbers are not anybody's validation. Two implementations by one author sharing one misreading
still agree; the differential fuzzer narrows that failure and does not remove it.

## Compatibility issues that would make a package misleading or unusable

**B1 — The tree is uncommitted (blocker).** Today's authorization fixes are not in `a5513c1`. Any
letter naming a commit hash describes code that does not contain them. Do not send a hash until
the tree is committed.

**B2 — `dist/` is gitignored, so the TypeScript verifier does not exist in a clone.** Verified:
moving `packages/nti-verify-ts/dist` aside makes `synomosai/proof_matrix.py` exit 1 with
`ERR_MODULE_NOT_FOUND … dist/merkle.js`. Three deliverables (SynomosAI, the parity claim, and any
"run the TypeScript verifier" instruction) are unusable without `npm ci && npm run build` first. I
added the step to the SynomosAI README; the other documents still assume a built tree.

**B3 — `vaid/RESPONSE.md` and `creduent/RESPONSE.md` state findings that 0.6.0 has since addressed.**
Sending either unread would tell a participant that our tool fails on their documents when it no
longer does, and would make them test the wrong thing first. Both now carry a "Status of this
draft" block at the top; VAID's is complete, Creduent's still needs the body sentence reconciled
with it.

**B4 — `reht/results-source-main.json` is mislabelled.** It reports `nti_conformance_version:
0.5.1` under the label `source-main`; it was written before the 0.6.0 work. Left in place, described
in the letter, and superseded by `results-a5513c1.json`. (An earlier draft of this page also called
`creduent/jcs-boundary.json` stale; it is not — see §3.4.)

**B5 — `nti-conformance==0.5.1` on PyPI is not tag `v0.5.1`.** Anyone following the Firecrawl pin
gets a verifier without `--expected-payload-hash`, and the pin is documented in `LIMITATIONS.md`
rather than removed.

**B6 — `nti-verify` is not on npm.** The TypeScript verifier reaches a participant only as source
plus a build step.

**B7 — Four participant names disagree with your list** (see the table above). Not a code issue,
but it is the error most likely to end a correspondence.

**B8 — `reports/participant-evaluations/` is not linked from `README.md` or `docs/`.** A
participant given the repository URL cannot find their own directory. Verified: no reference
anywhere in `README.md` or `docs/*.md`.

## Delivery checklist

Send nothing until B1 is resolved and the recipient names are confirmed.

| # | Participant | Send | Path | Reproduce first |
| :--- | :--- | :--- | :--- | :--- |
| 1 | SynomosAI / Xinghua Zhao | letter + matrix + negative vector | `reports/participant-evaluations/synomosai/` | `.venv/bin/python reports/participant-evaluations/synomosai/proof_matrix.py` (after `npm ci && npm run build` in `packages/nti-verify-ts`) |
| 2 | VAID / Allan Smeyatsky | **corrected** letter + README + 4 vectors | `reports/participant-evaluations/vaid/` | `.venv/bin/python reports/participant-evaluations/vaid/ed25519_receipt.py` |
| 3 | Creduent / Kashish Kanojia | **corrected** letter + `jcs-boundary.json` + 2 vectors | `reports/participant-evaluations/creduent/` | `.venv/bin/python reports/participant-evaluations/creduent/jcs_boundary.py --jcs-python .venv/bin/python` |
| 4 | EMILIA / Iman | **letter does not exist** — write it first | `reports/participant-evaluations/emilia/` | `.venv/bin/python reports/participant-evaluations/emilia/evaluate.py --policy reports/participant-evaluations/emilia/policy/authority-at-acceptance.json` |
| 5 | Firecrawl / Laura | nothing until a request is on record | `examples/firecrawl-evaluation/README.md` | `.venv/bin/python -m pytest examples/firecrawl-evaluation -q` |
| 6 | REHT / Njal | letter + reproduction + inputs + results | `reports/participant-evaluations/reht/` | `.venv/bin/python reports/participant-evaluations/reht/run_matrix.py --python .venv/bin/python --label main-2026-12-15` |
| 7 | Buzz / Hive Life | letter + 4 transcripts | `reports/participant-evaluations/buzz-hivelife/` | needs their repo at `0a9a3b0`; transcripts are the record |

Ready now: **1, 6, 7** (1 needs the `npm ci && npm run build` line that is now in its README, and a
commit to name; 6 needs the addressee-free body read once against its new section). Ready after one
edit: **2** (its correction block is in place; the letter body still opens with the overturned
finding). Needs the letter reconciled: **3**. Not ready: **4** — no letter exists. Cannot be
assessed: **5** — no request on record.

## What this document did not do

No email, message, release, tag, commit or push. No participant's tooling was installed or run. No
claim of a defect in a participant's implementation. No claim that any participant validated,
endorsed or adopted anything.

## Delivery packages (2026-12-15)

The seven individually runnable packages live in `deliveries/`, one per participant, with an index
and status board at `deliveries/DELIVERY_READINESS.md`. Every command in every `RUN.md` was run on
this tree; each package carries its own `LIMITATIONS.md` and a `MANIFEST.sha256` that verifies.
