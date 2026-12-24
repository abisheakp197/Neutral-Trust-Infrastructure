# What was requested

Restated from the participant-evaluations notes of 2026-12-24 on 2026-12-15. If Allan's words
differ from this, his words govern.

| # | Asked for | Status | Where |
| :--- | :--- | :--- | :--- |
| 1 | Identity evidence exchange | **Partly**: badge-by-digest inside an authority object is specified and rendered; no VAID-issued badge was used | `MAPPING.md` §1 |
| 2 | Delegation evidence exchange | **Partly**: NTI's chain model and its narrowing rule are shown against VAID's; no VAID chain was produced | `MAPPING.md` §3 |
| 3 | Valid and modified evidence | **Yes**, for NTI-owned vectors | `RUN.md` steps 2–4 |
| 4 | Signature verification | **Yes** — three entry points measured | `EXPECTED_RESULTS.md` |
| 5 | Delegation boundaries | **Documented, not tested**: narrowing is enforced by NTI's verifier; VAID's equivalent was not run | `MAPPING.md` §3 |
| 6 | Replay | **Not built.** No nonce or counter is in the NTI receipt; see `LIMITATIONS.md` | — |
| 7 | Authorization boundaries | **Yes**, as a boundary description plus two integration options | `MAPPING.md` §2, §4 |
| 8 | ML-DSA-87 vs Ed25519, and a hybrid | **Boundary measured; hybrid specified only** | `EXPECTED_RESULTS.md` §3, `MAPPING.md` §5 |

## The original short form

> What NTI can carry of a VAID badge, where the two stop agreeing, a mapping, reciprocal tests, and
> answers on scope attenuation, revocation and mixed-signature records.

## What has not been done

`vaid-mint` was never installed and no badge in this package was produced by VAID tooling. The
attestation here is written to the shape VAID's documentation describes and says so in the file
itself. Nothing in this package is a test of VAID's implementation.
