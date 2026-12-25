# SynomosAI reciprocal test package — VATE recovery receipt

Prepared 2026-12-24 for Xinghua Zhao. This is the NTI side of the proposed
reciprocal exchange. It does not contain, run, or claim any result from
`uibc-core`; Xinghua is preparing that bundle independently.

The package pins one NTI recovery receipt and seven proof variants. It shows
which variants the shipped verifier accepts, which it rejects, and where the
known proof-order disagreement with Xinghua's verifier lies.

## Short answer

For the pinned VATE recovery receipt, the proof layer accepts three
byte-distinct proof encodings for the same root and index:

- the published `[promoted, left]` proof;
- the standard RFC 6962 `[left]` proof;
- the `[promoted, promoted, left]` proof.

The verifier rejects the reversed `[left, promoted]` proof. A verifier that
skips a `promoted` entry wherever it appears accepts that reversal. That is the
proof-order disagreement. It is a property of the proof format and the reader's
rule, not a signature failure.

This is a finding about the VATE recovery shape. It is not a claim that the
WIMSE `inclusion_path` shape has the same behaviour; the WIMSE shape is in the
separate WIMSE package.

## Quick start

From this directory:

```bash
PYTHON=$(git rev-parse --show-toplevel)/.venv/bin/python
$PYTHON run_variants.py
$PYTHON fixtures/verify_receipt.py fixtures/nti_receipt.json
$PYTHON fixtures/verify_signature_cryptography.py fixtures/nti_receipt.json
sha256sum -c MANIFEST.sha256
```

`run_variants.py` regenerates the seven variants, runs the pinned verifier on
each, writes `results/variants.json`, and exits `0` when every variant matches
its expected verdict.

Expected variant table:

```text
variant                      sha256     fold  exit expected result
honest                       670e91fe26 True  0    PASS     MATCH
standard-proof               1a2b8c74ef True  0    PASS     MATCH
promoted-repeated            def4fc2db7 True  0    PASS     MATCH
siblings-reversed            e19e2ad81d False 1    FAIL     MATCH
promoted-as-ordinary-left    6cca4035ad False 1    FAIL     MATCH
left-dropped                 3bb986df38 False 1    FAIL     MATCH
promoted-value-forged        0ff5df6ccc False 1    FAIL     MATCH
```

The `honest` variant is a normalized reserialization of the same proof as the
pinned receipt. The pinned receipt itself is `fixtures/nti_receipt.json`; its
hash is below. The proof bytes and root are the same; the file bytes differ
because the runner writes the JSON with `indent=1` and a trailing newline.

## Pin

| Item | Value |
| :--- | :--- |
| Repository | `https://github.com/abisheakp197/Neutral-Trust-Infrastructure` |
| Commit used | `6ef2155d59ed1d96e917b869b897fb171b67c89e` |
| Receipt | `fixtures/nti_receipt.json`, 22,164 bytes |
| Receipt SHA-256 | `e0e385b84e5cace66ec63c55377e18b989e79cddc850ab168cc017072a2b5aef` |
| Verifier | `fixtures/verify_receipt.py` |
| Verifier SHA-256 | `602c83710d45cb6f90d2f9121e9363f288027aa72f455340cd0965183be1e4b8` |
| Verifier version | repository commit above; the VATE fixture is not a PyPI release |
| Python used | CPython 3.13.15 |
| OpenSSL used | 3.5.10 |

## What the receipt itself establishes

The shipped verifier reports:

```text
RESULT: receipt is internally consistent and signed, but NOT bound to any operation.
```

That is deliberate. Without `--expect-payload-sha256`, `--expect-attempt-id` or
`--expect-operation`, a validly signed receipt for a different attempt or
operation passes the same way. The VATE package is about proof encodings, not
about claiming the receipt is bound to Xinghua's attempt. The receipt can be
bound to the attempt with the verifier's `--expect-*` options.

The same 4,627-byte ML-DSA-87 signature verifies through the Python
`cryptography` library:

```text
PASS: ML-DSA-87 signature verifies with MLDSA87PublicKey over 421 bytes
```

That does not make the shipped verifier independent of OpenSSL. The full
`verify_receipt.py` still calls the `openssl` CLI for signature verification;
the `cryptography` helper is a separate check. See `LIMITATIONS.md`.

## Files

| File | Purpose |
| :--- | :--- |
| `REQUEST.md` | Xinghua's request and what this package does and does not answer. |
| `FIXTURES.md` | The pinned receipt, variants and hashes. |
| `RUN.md` | Prerequisites and exact commands. |
| `EXPECTED_RESULTS.md` | Expected/actual table and the proof-order comparison. |
| `LIMITATIONS.md` | OpenSSL dependency, nonclaims, and the unrun `uibc-core` side. |
| `HANDOFF.md` | What to run against `uibc-core` and what to send back. |
| `run_variants.py` | Generates the variants and runs the pinned verifier. |
| `variants/` | The seven generated proof-variant files. |
| `results/` | Verifier output and machine-readable variant results. |
| `MANIFEST.sha256` | Checksums for every package file except itself. |
