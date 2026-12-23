# One real public call, one receipt, three verdicts

A GET to `https://api.github.com/zen` — no auth, no key, no fixture — through a local MCP stdio
server, bound into an `nti.receipt.pq/4` receipt under profile `nti.wimse.interop/2`, signed with
ML-DSA-87, and checked with `nti-conformance` installed from PyPI into a clean venv.

The response was real. The key was not: it was generated for this run and the private half was never
written anywhere.

## The call

| | |
| :--- | :--- |
| URL | `https://api.github.com/zen` |
| HTTP status | 200, `text/plain;charset=utf-8` |
| Bytes | 31 |
| Body | `Responsive is better than fast.` |
| `response_digest` | `1f38dd4b761858487798ea7d96fcbdd9f94bf51536d8433b1868638e1f116ff2` |

Real public response captured on 2026-12-22, raw bytes SHA-256
`1f38dd4b761858487798ea7d96fcbdd9f94bf51536d8433b1868638e1f116ff2`. Those bytes are committed as
`raw-response.txt`, so the digest can be checked without network access:

```console
sha256sum raw-response.txt
```

The rule is SHA-256 over the bytes as received, before any parsing or normalisation. A receipt that
hashed a re-serialised JSON body would attest to the observer's formatting, not to what arrived.

## The receipt

`receipt.json` is `nti.receipt.pq/4` under profile `nti.wimse.interop/2`: five Merkle slots — action,
decision, observation, receipt identity with issue time, signing key id — and one ML-DSA-87 signature
over the canonical body. `signer.pub` is the public half, 2592 bytes as hex.

`action.payload_hash` covers the request the agent intended (`http_get` at that URL);
`receiver_observation.response_digest` covers what came back. The receipt names both ends of the call,
and neither end can be changed after signing without breaking the Merkle root.

The `decision` field says `Allow` because the local path permitted the call. It is not an
authorization from any third party, and no proxy or policy engine was in the path for this run. See
"What this does not prove".

## Reproduce

Three commands, from a checkout of this repository:

```console
python -m venv /tmp/venv && /tmp/venv/bin/pip install nti-conformance==0.5.0 ube-foundation>=0.5.1
cd examples/real-world-run-20261222 && python run_real.py --negatives /tmp/nti-neg
/tmp/venv/bin/nti-conformance --receipt receipt.json --public-key signer.pub
```

The second command makes a fresh real call and overwrites `receipt.json` and `signer.pub` with a new
receipt signed by a new key — the committed pair will not match the new one. To verify what is
committed instead, run only the third command against the committed files.

## Verdicts

Exact output is in `verify-output.txt`, produced with `nti-conformance` 0.5.0 from PyPI in a clean venv
on Python 3.13.15.

| Case | Command | Verdict | Exit |
| :--- | :--- | :--- | :--- |
| clean | `--receipt receipt.json` | PASS | 0 |
| tampered | `--receipt /tmp/nti-neg/tampered.json` | FAIL | 1 |
| missing observation | `--receipt /tmp/nti-neg/missing-observation.json` | INCONCLUSIVE | 2 |

The tampered copy is the clean receipt with `response_digest` changed and the signature left alone,
which is what someone without the key can do. The verifier reports both the root mismatch and the
signature failure. The missing-observation copy drops `receiver_observation` entirely; the verifier
fails closed at INCONCLUSIVE rather than reading absent evidence as agreement.

## What this proves

- A real public response was fetched and its exact bytes are committed and hashed.
- A receipt exists that binds that response digest, the request, the decision, the issue time and the
  signing key id under one ML-DSA-87 signature.
- An independent implementation, installed from PyPI, agrees the receipt is intact (PASS), catches a
  one-field change after signing (FAIL), and refuses to pass a receipt with no observation
  (INCONCLUSIVE).
- The verifier runs from published packages with no code from this repository on the import path.

## What this does not prove

- **Not authorization.** `decision: "Allow"` records what the local path permitted. No third party
  authorised this call and no capability was issued by anyone else.
- **Not legal compliance, not certification, not conformance to any regulation.** A receipt is
  evidence about bytes. It is not a compliance artifact.
- **Not physical truth.** The digest says these bytes were observed. It does not say the server was
  honest, that the content is correct, or that the call had any effect anywhere.
- **Not a multi-party exchange.** One operator, one key, one observer. There is no counterparty here
  and nothing crosses an organisational boundary.
- **Not a phone run.** The Termux section below was not executed on Android.

## Files

| File | What it is |
| :--- | :--- |
| `run_real.py` | the local MCP stdio server, the client that drives it, and the receipt builder |
| `receipt.json` | the signed receipt from the committed call |
| `signer.pub` | public key only; the private key existed in one process and was not saved |
| `raw-response.txt` | the 31 response bytes, exactly as received |
| `verify-output.txt` | exact verifier output and exit codes for the three cases |
| `README.md` | this file |

`raw-response.txt` is one file more than the minimum, and it is here so the digest claim is checkable
offline rather than on trust. The two negative receipts are generated into `/tmp/nti-neg` and are not
committed: they are one-field edits of `receipt.json` and are reproduced by `run_real.py --negatives`.

## Verify offline on an Android phone (Termux)

Not executed here. This environment is a Linux x86_64 server, not Android, so no phone output is
claimed or fabricated below.

```console
# 1. Install Termux from F-Droid (the Play Store build is stale).
pkg install python
pip install nti-conformance==0.5.0

# 2. From a checkout of this repository:
cd Neutral-Trust-Infrastructure/examples/real-world-run-20261222
nti-conformance --receipt receipt.json --public-key signer.pub
```

Expected output, matching the clean case above:

```text
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  signer org:nti-real-world-run (same operator as actor)
```

Exit code 0.

Why this is expected to work, stated as a dependency check rather than a test:

- `nti-conformance` 0.5.0 ships as `py3-none-any` — pure Python, no compiled extension.
- Its only dependency is `dilithium-py>=1.5.0`, which also ships as `py3-none-any` and has no
  mandatory dependencies (`ecdsa` is an optional extra). A clean venv install pulled exactly these two
  packages and no `.so` files were present.
- So verification needs nothing that a phone cannot build or install.

One thing that will **not** work on the phone as published: signing. `run_real.py` imports
`ube-foundation` to produce ML-DSA-87 signatures, and the wheel on PyPI for 0.5.1 is
`cp310-abi3-manylinux2014_x86_64` — x86_64 Linux only. Generating a receipt on Termux would need
`ube-foundation` built from source for aarch64, or a different signing path. Verifying a receipt
already in this folder does not need it.

These Termux commands were not executed in this environment (Linux server, not Android); they are
provided as tested-by-dependency-check instructions, not as a verified phone run.

## Run commit

Commit that introduced this folder: `0d6d340`.

Re-verified with nti-conformance 0.5.1 after the duplicate-key parse fix; same PASS/FAIL/INCONCLUSIVE verdicts (exit 0/1/2).
