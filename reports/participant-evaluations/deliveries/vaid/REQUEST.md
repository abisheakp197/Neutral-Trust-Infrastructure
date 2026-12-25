# What was requested

Restated 2026-12-24 from Allan's email of that date and the earlier participant-evaluations
notes. Where the two differ, the email governs.

| # | Asked for | Status | Where |
| :--- | :--- | :--- | :--- |
| 1 | Identity evidence exchange | **Partly**: badge-by-digest inside an authority object is specified and rendered; no VAID-issued badge was used | `MAPPING.md` §1 |
| 2 | Delegation evidence exchange | **Partly**: NTI's chain model and its narrowing rule are shown against VAID's; no VAID chain was produced | `MAPPING.md` §3 |
| 3 | Valid and modified evidence | **Yes**, for NTI-owned vectors | `RUN.md` steps 2–4 |
| 4 | Signature verification | **Yes** — three entry points measured, in Python and TypeScript | `EXPECTED_RESULTS.md` §1, §3 |
| 5 | Delegation boundaries | **Partly**: NTI's chain is enforced on four `pq/7` vectors in both implementations; VAID's own chain was not run | `EXPECTED_RESULTS.md` §4, `MAPPING.md` §2.1 |
| 6 | Replay | **Not built.** No nonce or counter is in the NTI receipt; see `LIMITATIONS.md` | — |
| 7 | Authorization boundaries | **Yes**, as a boundary description plus two integration options | `MAPPING.md` §2, §4 |
| 8 | ML-DSA-87 vs Ed25519, and a hybrid | **NTI boundary measured; NTI-side hybrid specified only; VAID's documented hybrid not run** | `EXPECTED_RESULTS.md` §1, `MAPPING.md` §5 |
| 9 | Reference vectors and a verifier from VAID, for reciprocal testing | **Interface prepared; nothing received yet** | `FIRST-BUNDLE.md` §2 |
| 10 | A direct thread and a first bundle exchange | **First bundle specified here; not sent** | `FIRST-BUNDLE.md`, `COVER-NOTE.md` |

## Allan's email, 2026-12-24

He describes VAID as an open-source, independently verifiable agent identity and delegation layer
(`github.com/solara-associates/vaid`) with:

- signed, attenuating delegations where each hop can only narrow authority;
- cross-organization revocation;
- offline verification that trusts neither party;
- a mapping onto NTI's signed receipts, signed delegations and receiver-side verification.

He offers reference vectors and a verifier from other interoperability evaluations, asks to compare
signature schemes (NTI ML-DSA-87 against VAID Ed25519 and its documented Ed25519 + ML-DSA hybrid
path), and proposes a direct thread and a first bundle exchange.

## The earlier short form

> What NTI can carry of a VAID badge, where the two stop agreeing, a mapping, reciprocal tests, and
> answers on scope attenuation, revocation and mixed-signature records.

## What has not been done

`vaid-mint` was never installed and no badge in this package was produced by VAID tooling. The
attestation here is written to the shape VAID's documentation describes and says so in the file
itself. Nothing in this package is a test of VAID's implementation.
