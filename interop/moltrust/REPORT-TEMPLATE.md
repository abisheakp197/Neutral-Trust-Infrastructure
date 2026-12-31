# Comparison report: NTI × MolTrust revocation ordering

**Status: unrun.** No section below may be filled in from an NTI-side reading of MolTrust's
material. Sections 2 and 3 are filled in by the party that ran the material, with the output
they obtained. Until that happens this file is a form, not a report.

Fill in one copy per run. Keep the four sections apart: a reader must be able to tell what NTI
established, what MolTrust established, where the two agreed, and what nobody established.

---

## 0. Run identity

| Field | Value |
|---|---|
| Report id | |
| Date (UTC) | |
| Run by (organisation, person) | |
| NTI commit run | |
| NTI `interop/moltrust/MANIFEST.sha256` verified before the run? | yes / no |
| MolTrust repository commit run | |
| MolTrust fixture class and case ids | |
| AAE draft revision used | |
| Runtime (python / node versions, package versions) | |
| Commands executed (verbatim) | |

If `MANIFEST.sha256` was not verified, say so and stop: the run cannot be compared with
anything else.

---

## 1. NTI local verification

What NTI's own verifiers answered, on the material in this package. Reproduce with:

```bash
.venv/bin/python interop/moltrust/verify_cases.py --verifier both
```

| Case | Python verdict / exit | TypeScript verdict / exit | Matches the pinned answer? |
|---|---|---|---|
| `scenario-a-revocation-applied-before-the-decision` | | | |
| `scenario-b-revocation-applied-after-the-decision` | | | |
| `scenario-c-no-verifier-record` | | | |
| `scenario-d-record-not-bound-to-the-statement-in-hand` | | | |
| `revocation-before-decision` (upstream) | | | |
| `decision-before-revocation` (upstream) | | | |
| `no-verifier-evidence` (upstream) | | | |

Runner summary line, verbatim:

```
( paste )
```

Anything unexpected, including a case that failed to run at all:

```
( paste, or "none" )
```

---

## 2. MolTrust independent verification

What the MolTrust verifier answered, run by the MolTrust side. This section is empty until they
run it.

| Case | Input shown | MolTrust result | Step | Reason | Agrees with `crosswalk.json`? |
|---|---|---|---|---|---|
| `R01` | | | | | |
| `R02` | | | | | |
| `R03` | | | | | |
| `C01` | | | | | |
| `C02` | | | | | |
| `C03` | | | | | |
| `C04` | | | | | |

Commands and versions used, verbatim:

```
( paste )
```

Two questions worth answering explicitly, because they are where the mapping is most likely to
be wrong:

1. **R03.** Does MolTrust's verifier still reject with `revoked` for a report of revoked that
   carries no recorded lookup? NTI reports `not_established` for the same input and does not
   conclude that the grant is revoked. `crosswalk.json` marks this row `nti_agrees: "no"`; if
   MolTrust's behaviour differs from the published table, that is a finding and should be
   recorded here.
2. **C04.** Is an HTTP 503 recorded as `revocation_status_indeterminate`, or does the fixture
   class treat transport failure separately from a missing answer?

---

## 3. Cross-implementation agreement

Only fill this in for questions both sides actually ran. A row where one side did not run is
`not compared`, not `agreed`.

| Question | NTI answer | MolTrust answer | Same disposition? | Same proposition? | Note |
|---|---|---|---|---|---|
| grant stands, recorded lookup, not revoked | `PASS` (`scenario-b`) | | | | |
| grant revoked, recorded lookup | `FAIL` (`scenario-a`) | | | | |
| no status answer at all | `INCONCLUSIVE` (`scenario-c`) | | | | |
| report with nothing behind it, not revoked | `INCONCLUSIVE` (`scenario-d`) | | | | |
| report with nothing behind it, revoked | `INCONCLUSIVE` (`scenario-d`) | | | | |
| status could not be obtained | no NTI analogue | | | | |

Summary in one paragraph: what the two implementations agreed on, and what they did not.

```
( write )
```

---

## 4. Unresolved and unavailable evidence

Everything that was not established, by either side, with the reason. This section is required
even when it is short, and it is not a failure list.

| Item | Why it is unresolved | What would settle it |
|---|---|---|
| | | |

Standing items that are unresolved by construction, and should be copied into every report:

- Neither side establishes that the authority's statement is true. A valid signature proves the
  signer said it.
- Neither side establishes that the verifier or its replicas are honest. A quorum can commit a
  lie.
- NTI establishes order in one verifier's log; it establishes nothing about a second verifier's.
- AAE's step 8 establishes the relying party's answer at verification time; it establishes
  nothing about what that party knew earlier.
- Both sides run on synthetic material. Nothing in this report is production evidence.

---

## 5. Follow-up

| Item | Owner | Where it is tracked |
|---|---|---|
| | | |

If a semantic disagreement was found: state the exact input, both outputs, and which published
rule each side applied. Do not adjust either verifier to make the row green. A disagreement
that is documented is worth more than an agreement that was engineered.
