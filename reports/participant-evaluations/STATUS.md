# Participant deliverables — status

> **Superseded for delivery decisions by [`FINAL_DELIVERY_STATUS.md`](FINAL_DELIVERY_STATUS.md)**
> (checked 2026-12-15). This page is the state on 2026-12-24 and is kept as the record of that
> review; the delivery page says what is sendable now, what is stale, and what blocks a send.

Assembled 2026-12-24 from `main` at `9fb9f98`. Six participants have material in
`reports/participant-evaluations/`. Five replies are drafted and **none has been sent**; no
participant has agreed to anything, and nothing here is an endorsement or an adoption by either
side.

| Participant | What they asked for, or what was owed | What is in the directory | Ran here? | Sent? |
| --- | --- | --- | --- | --- |
| EMILIA (Laura) | "same order, evaluated twice: authority at signing vs at acceptance" | Two policy files over one set of signed artefacts: PASS and FAIL, plus an INCONCLUSIVE when the withdrawal time is unknown. 14 tests (8 when written). | Yes — 14/14 pass on 2026-12-15, transcripts stored | No |
| REHT Research Group (Njål) | reciprocal test of their #161 finding | Reproduction on their bytes, an 11-case matrix on `main` and on PyPI `0.5.1`, source-vs-tag measurement, classification, proposed normative wording, options with compatibility costs | Yes — 11/11 agree on `main`; the wheel refuses 5 of them with exit 64 | No |
| Buzz / Hive Life | run their instrument against `live-93f2777cbd38.json` | Seven documented commands, exact published transcript, 6 PASS / 2 INDETERMINATE, `REVERIFY: PASS` | Yes — all seven exit 0, digest reproduces | No |
| SynomosAI (Xinghua Zhao) | inclusion-proof ordering ambiguity | Ten-case matrix on one real anchor through Python and TypeScript, a lenient reading written out to show the cost, a portable negative vector, proposed spec text | Yes — both implementations agree on all ten; no divergence found | No |
| Solara & Associates (Dmitry) | VAID mapping and reciprocal tests | Ed25519/ML-DSA-87 boundary measured across three NTI entry points; mapping table; two integration options with costs; attenuation and revocation questions | Partly — the boundary script runs; VAID's own tooling was **not** installed and no VAID badge was produced | No |
| IDevSec / Creduent (Kanishka) | mapping and reciprocal tests | RFC 8785 vs NTI canonicalisation measured with a real JCS implementation; two neutral-matrix vectors, one of which fails today; the float divergence shown from both verifiers | Partly — `jcs` installed in a throwaway venv; Creduent's SDK **not** installed | No |
| Firecrawl | evaluation package, wording that does not exceed what was verified | Two edits to `LIMITATIONS.md`: a "where the receipt and the run disagree" rule, and which `0.5.1` the pin installs | Yes — 49 tests pass, live bundle `PASS (exit 0)` | No |
| nti-spec | where the above lands in the specification | Three proposed edits, queued, **not applied** | n/a | n/a |

## Things this session did not do, stated so they are not assumed

- **No reply was sent.** All five `RESPONSE.md` files are drafts.
- **No participant's tooling was run**, except where noted above: VAID's `vaid-mint`, Creduent's
  SDK and CLI were not installed; SynomosAI's implementation was not found and not tested.
- **No claim of a defect in a participant's implementation.** Where the material did not allow a
  test, the document says so in its first section rather than implying agreement.
- **Nothing was published** to PyPI, npm, crates.io or any registry.
- **No specification edit was made.** `nti-spec/README.md` holds proposals only.
- **The EMILIA bundle is not reproducible byte for byte**: keys are generated per build and never
  written. It is verifiable byte for byte, which is what a third party needs.

## Findings that affect this project, in order of how expensive they are to ignore

1. **`pip install nti-conformance==0.5.1` is not the code under tag `v0.5.1`.** The wheel carries
   the layered-verdict rewrite from a commit ten days after the tag, and predates
   `--expected-payload-hash`. Three states, not two. `reht/REPRODUCTION.md` section 3.
2. **A bare PASS does not mean the effect was authorised**, and nothing in the verifier says so.
   Reproduced on REHT's receipts; the fix is a claim label plus, later, a profile where the
   reference is required. `reht/REPRODUCTION.md` sections 5 to 8.
3. **The verifier never compares the status it carries with the decision it carries.** A signed
   receipt saying `revoked` at 10:15 and `Allow` PASSes. `emilia/transcripts/conformance-acceptance.txt`.
4. **There is no evaluation-instant input**, so "was this authority in force when it mattered" is
   not a question the verifier can be asked. `emilia/README.md`.
5. **NTI's canonicaliser is not RFC 8785 once a float is present**, while the neutral adapter is
   named `demo-jcs-ed25519`. Measured against a real JCS implementation; NTI's own matrix rejects
   a JCS-signed document. `creduent/README.md`.
6. **An Ed25519-signed NTI receipt is INCONCLUSIVE to NTI's own verifier** while the library
   verifies it cleanly. That is the whole interoperability surface for VAID and Creduent.
   `vaid/README.md`.
7. **The inclusion proof carries no orientation**, which is a specification gap and not an
   implementation bug; both NTI verifiers derive orientation correctly.
   `synomosai/README.md`.

## Reproducing any of it

Each directory states its own commands. The two that need an extra interpreter say so:

- `creduent/jcs_boundary.py --jcs-python <interpreter with pip install jcs>`
- `reht/run_matrix.py --python <interpreter with the verifier you want to test>`

Everything else runs with the project virtual environment from the repository root.
