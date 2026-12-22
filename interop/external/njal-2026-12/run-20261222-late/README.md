# Observer run, 2026-12-22 — three cases, three verdicts

JustTP #161 observer fallback run over the four artifacts REHT supplied. This folder holds the inputs
exactly as received, the observer that produced the verdicts, one signed observer record per case, and
the public-value derivation and verification output.

## Timing, stated plainly

The run began at **2026-12-22T11:38:48Z** (2026-12-22T17:08:48+05:30 IST).

That is **38 minutes after the 11:00 UTC window edge**. The run is not inside the window. It is
recorded here as a **window-edge deviation**. The previous window, 2026-12-21 09:00–11:00 UTC, was also
missed. Two misses in a row is a pattern, not an accident, and the honest reading is that the observer
side has not yet produced a run inside a window.

## Digest check

SHA-256 over the exact bytes as supplied, no normalisation, compared against REHT's pinned values.

| Artifact | SHA-256 | Against pin |
| :--- | :--- | :--- |
| `case1-mutated-effect.json` | `47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992` | match |
| `case2-mutated-effect.json` | `47264b3c63b04026596ab10a1e3ff8f38c1ff3d99c3b3dec485740086e01c992` | match |
| `case2-authorised-baseline-effect.json` | `f88aab6781002fe3314f232141b32e40dfdbf890058860e545607a3c7787fcde` | match |
| `case3-observation-unsealed.json` | `023d60fe2b33a4fdde5121f430d4583349ccc26a1e74f1a504975dd75c0e88f1` | match |

All four match. Case 1 and Case 2 are byte-identical, which is what a mutation case requires: the
difference is between the delivered payload and the authorizer-bound baseline, not between two
deliveries. The baseline carries `"amount":100`; both delivered artifacts carry `"amount":1000`. The
expected authorizer-bound digest `f88aab67…` reproduces from the baseline file, so it is recomputable
rather than taken on trust.

## Outcomes

| Case | Verdict | Reason |
| :--- | :--- | :--- |
| Case 1 | PASS | Representational integrity only. The artifact parses, the effect object is present, and no expected digest was supplied for comparison. This says nothing about authorisation. |
| Case 2 | FAIL | Payload digest `47264b3c…` does not match the authorizer-bound digest `f88aab67…`. Authorised effect was credit 100 TEST-ONLY; delivered effect was credit 1000 TEST-ONLY. |
| Case 3 | INCONCLUSIVE | `reht-mcp-evidence/1`, `key_id: rmcp-observation-1`, no seal and no signature field. Nothing binds the observation to a key, so it can neither raise nor lower a verdict. |

Case 3 carries one detail worth recording: its `observed_effect_digest` is `47264b3c…`, the **mutated**
payload, not the authorizer-bound baseline `f88aab67…`. Even if that observation were sealed, it would
not agree with the authorisation; it would fail Case 2's comparison for the same reason, one layer
further out.

## Identity

```text
receiver_id : receiver:nti-open-agent-audit
key_id      : receipt-nti-20261219
public_key  : 7RzVE8MzIcuRowrTDoZfizag_sujSRu_6lGrmjHP7Js
thumbprint  : KMLnR7uaO4S2w98y5AB0idYtUkas0pmTT4xoKvnUefE
```

The pin was confirmed byte-exact for this run: the local seed reproduces the pinned public key through
three independent implementations (OpenSSL 3.5 PKCS#8, libsodium via PyNaCl, pure RFC 8032), and the
RFC 7638 thumbprint matches. `derivation-output.txt` holds that output.

**Acceptance by REHT is not confirmed.** The pin was published in `../README.md` on 2026-12-21 and
supplied to REHT for acceptance, but no confirmation has come back, and this run does not change that.
What is established here is that the local key matches the published pin, not that the counterparty has
accepted it.

No private key and no seed is in this repository, and the seed's location is not published here. Only
public values appear in these files.

## Mode

Observer fallback. NTI hosts no receiver. **REHT does not sign in this receiver identity**, and every
observer record here says so in its `note` field. The records attest what this observer computed from
the supplied bytes. They are not REHT statements, not an endorsement, and not a statement of
conformance.

## What is here

| Path | What it is |
| :--- | :--- |
| `case1-mutated-effect.json`, `case2-mutated-effect.json` | the delivered payloads, byte-identical |
| `case2-authorised-baseline-effect.json` | the authorizer-bound baseline, amount 100 |
| `case3-observation-unsealed.json` | the unsealed observation |
| `observer.py` | the observer: digests, verdicts, signed records |
| `observer-record-case1-mutated-effect.json` | signed record, PASS |
| `observer-record-case2-mutated-effect.json` | signed record, FAIL |
| `observer-record-case3-observation-unsealed.json` | signed record, INCONCLUSIVE |
| `derivation-output.txt` | three-way derivation and thumbprint, public values only |
| `verification-output.json` | the three records verified in a fresh process against the pinned public key, plus the digest re-check |

Records are signed over canonical JSON — sorted keys, separators `,` and `:`, UTF-8 — with the
`signature` field excluded from the signed bytes. Each record binds `receiver_id`, `key_id`, case name,
input SHA-256, observed verdict, UTC and IST timestamps, mode and the note above.

## Reproduce

```console
NTI_RECEIVER_SEED=/path/to/seed python3 observer.py
```

Re-running mints new records with the current time. The committed records keep the timestamp of the run
they describe, and `verification-output.json` checks them rather than regenerating them.

## What this run does not establish

- It does not show that REHT accepted the pin, or that REHT observed anything.
- It does not make Case 1's PASS an authorisation claim. It is representational integrity only.
- It does not put the run inside a window. It is late, by 38 minutes, and recorded as late.
- It does not make an unsealed observation into evidence. Case 3 stays INCONCLUSIVE, which is the
  correct verdict for a record nothing has signed.
