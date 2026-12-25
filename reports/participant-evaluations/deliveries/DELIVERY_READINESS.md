> **Superseded 2026-12-24.** The authoritative readiness report is
> [`../DELIVERY_READINESS.md`](../DELIVERY_READINESS.md). This 2026-12-15 board is retained as
> history. Its participant names, "runnable here" column, test counts and
> `recompute.py` transcript no longer describe the tree; do not use it as delivery
> instructions.

# Delivery readiness

Prepared 2026-12-15. Seven packages, one per participant, each independently runnable from a clean
checkout. Nothing has been sent to anyone.

This file is the index and the honest status board. Each package has its own `LIMITATIONS.md`; this
page does not repeat those, it links them.

## 1. Status board

| # | Participant | Package | Runnable here | Ready to send | What blocks it |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Xinghua Zhao (SynomosAI) | `synomosai/` | yes | **yes** | letter not written |
| 2 | Allan Smeyatsky (VAID) | `vaid/` | yes | **yes, with a stated reduction** | replay is not addressed anywhere; the hybrid is a sketch |
| 3 | Kashish Kanojia (Creduent) | `creduent/` | yes | **yes** | the RFC 8785 profile still has one verifier, and the package says so |
| 4 | Iman (EMILIA) | `emilia/` | yes | **yes** | none — this is the most complete package |
| 5 | Laura (Firecrawl) | `firecrawl/` | yes | **yes, as material for her team** | there is no request from Firecrawl on record |
| 6 | Njal Gaute Soll (REHT) | `reht/` | yes | **yes** | nothing; the digest question is closed |
| 7 | Buzz (Hive Life) | `hive-life/` | partly | **yes** | half of it needs their repository and network |

"Runnable here" means every command in the package's `RUN.md` was executed on this tree on
2026-12-15 and produced the output in its `EXPECTED_RESULTS.md`.

## 2. What each package delivers

The seven asked-for items, mapped. ✔ = present and measured, ~ = present as documentation only,
— = explicitly not answered.

| Item | synomosai | vaid | creduent | emilia | firecrawl | reht | hive-life |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Technical evaluation | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| Interop mapping | ~ reciprocal | ✔ both directions | ✔ + RFC 9421 | n/a | ~ | n/a | ~ |
| Reproducible fixtures | ✔ 10 variants | ✔ 5 vectors | ✔ 2 vectors | ✔ 14 files | ✔ live + sample | ✔ 11 inputs | ✔ 8 transcripts |
| Runnable commands | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | half |
| Expected results | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| Machine-readable output | ✔ JSON | — | ✔ JSON | ✔ `--json` | ✔ verdicts | ✔ JSON | — |
| Known limitations | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| Trust setup / receiving guide | n/a | ~ | §3.1–3.2 | ✔ | ✔ | n/a | n/a |
| Digest question answered | — | — | ✔ | — | — | **✔ closed** | n/a |

## 3. The shared blockers, stated once

1. **No letter has been sent.** Every package is material, not correspondence.
2. **Two participants' tooling is absent.** No `vaid-mint`, no Creduent SDK. Their packages say so
   in their own `LIMITATIONS.md` rather than implying a test that did not happen.
3. **One verifier for the RFC 8785 profile.** The neutral matrix reports it as a gap:
   `demo-rfc8785-ed25519: one verifier and no second opinion`. Only an independent implementation
   closes it.
4. **The PyPI wheel is not the tagged code.** `nti-conformance==0.5.1` on PyPI does not match tag
   `v0.5.1`. Anyone following the Firecrawl or REHT steps from PyPI gets a different verifier. A
   published artefact cannot be rewritten; a new release is the only fix.
5. **Replay is unspecified.** No nonce, no counter, no freshness field. Listed in VAID and Creduent
   limitations; it is the largest gap either of them names.

## 4. Verification run, 2026-12-15

Every command below was executed on this tree. Exit codes in brackets.

| Command | Result |
| :--- | :--- |
| `proof_matrix.py` (synomosai) | python and typescript disagree on: nothing [0] |
| `vaid/ed25519_receipt.py` | 4 measurements, FAIL/1 on the mixed document, PASS/0 elsewhere [0] |
| `jcs_boundary.py` (creduent) | integral equal, one float differs [0] |
| `nti_neutral --vectors creduent/vectors` | `verdict: gaps`, `gap: 1` [0] |
| `emilia/evaluate.py` A | FINAL: PASS [0] |
| `emilia/evaluate.py` B | FINAL: FAIL [1] |
| `emilia/evaluate.py` C (`bundles-missing-when`) | INCONCLUSIVE [2] |
| `sha256sum -c` on the emilia bundle before/after A and B | 7 of 7 OK |
| `pytest examples/firecrawl-evaluation` | 49 passed [0] |
| `verify_bundle.py` live-run | PASS [0] |
| `verify_bundle.py` sample-bundle | PASS [0] |
| `reht/run_matrix.py` | 11 agree, 0 disagree [0] |
| `nti_conformance.cli --require-authorized-execution` on c2 | INCONCLUSIVE [2] |
| `reht/recompute.py` | rule B matches in 2 of 2 cases [0] |
| `pytest reports/participant-evaluations/reht` | 12 passed [0] |
| `sha256sum -c MANIFEST.sha256` in all seven packages | 103 files, all OK |

## 5. Cold-start instructions

```console
$ git clone <repo> && cd Neutral-Trust-Infrastructure
$ python3 -m venv .venv && .venv/bin/pip install -e packages/nti-conformance
$ .venv/bin/pip install jcs                      # oracle for the Creduent package only
$ (cd packages/nti-verify-ts && npm ci && npm run build)   # needed by synomosai only
$ for p in reports/participant-evaluations/deliveries/*/; do (cd $p && sha256sum -c MANIFEST.sha256); done
```

Then open any package's `README.md`. Each one starts with what was asked, and each `RUN.md` is
self-contained.

## 6. What is deliberately not here

- No participant names in commit messages or branch names.
- No endorsement language, no "adopted by", no "approved". None of the seven has said either.
- No synthetic bundle presented as a live one. The Firecrawl package has both, and labels them.
