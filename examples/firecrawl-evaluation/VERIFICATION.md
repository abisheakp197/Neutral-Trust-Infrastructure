# Receiver-side verification

Everything below was run in a clean virtual environment that had only
`nti-conformance==0.5.1` installed from PyPI, against the committed
`sample-bundle/`. The outputs are copied from that run.

No Firecrawl key, account, or network call is involved. Verification is offline:
the only inputs are the bundle files and the public key inside it.

## Prerequisites

* Python 3.9 or newer.
* `pip` with access to PyPI, once, to install the verifier.
* The `sample-bundle/` directory, or a clone of this repository.

`verify_bundle.py` needs the verifier importable, which the same `pip install`
provides. `make_bundle.py` is the only script here that needs `ube-foundation`,
and only if you want to mint a new bundle.

## 1. Install the verifier

```console
$ python3 -m venv ~/nti-eval-venv
$ ~/nti-eval-venv/bin/pip install nti-conformance==0.5.1
```

This installs `dilithium-py` as well. The bundle was signed with
`ube-foundation`, a different ML-DSA implementation, and the signature is checked
here with `dilithium-py`. That separation is the point of it, and it is why the
receiver does not need the signer's code.

One caveat, stated where it belongs: canonicalisation and the Merkle recipe come
from `nti-conformance`'s own code, and the generator reused that same module. So
the *signature* is checked by an implementation the signer did not use, but
canonicalisation is not independently reimplemented in this package. The
independent JavaScript canonicaliser in this repository
(`interop/second-implementation/`) does not cover this profile — see
`LIMITATIONS.md`.

## 2. Verify one receipt

```console
$ cd examples/firecrawl-evaluation
$ ~/nti-eval-venv/bin/nti-conformance \
    --receipt sample-bundle/receipts/scr_eval_0001_install.json \
    --public-key sample-bundle/issuer-public-key.hex
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  signer org:nti-evaluation (same operator as actor)
```

Exit code `0`. The second receipt gives the same verdict with its own
`response_digest`:

```console
$ ~/nti-eval-venv/bin/nti-conformance \
    --receipt sample-bundle/receipts/scr_eval_0001_configure.json \
    --public-key sample-bundle/issuer-public-key.hex
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  signer org:nti-evaluation (same operator as actor)
```

Add `--json` for the machine-readable form: `integrity_verdict`,
`authority_verdict`, `final_verdict`, `exit_code`, and the `failures` and
`undecidable` lists per layer.

## 3. Verify the bundle

`nti-conformance` answers per receipt. The harness adds the two checks a receipt
cannot make for itself — do the files still hash to what the manifest recorded,
and does each response file still hash to the digest its receipt commits — and
then reports the worst verdict:

```console
$ ~/nti-eval-venv/bin/python verify_bundle.py
bundle      : /workspace/nti/examples/firecrawl-evaluation/sample-bundle
data origin : synthetic (invented by the harness; not Firecrawl output)
file hashes : PASS (6 files)
receipts    : 2
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_configure      digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_broken         no receipt: 404 Not Found recorded in the manifest
verdict     : PASS (exit 0)
```

`--json` gives the same result as an object. `--variant` also checks the negative
control (step 5).

The manifest hash check is the harness's own, not part of the protocol. It is
listed separately from the receipt verdicts on purpose: one is an unsigned index
telling you a file changed, the other is cryptography.

## 4. Tamper, and watch it fail

### 4a. Edit a response file

```console
$ cp -r sample-bundle /tmp/tamper-page
$ sed -i 's/retry_limit/retry_limit_x/' /tmp/tamper-page/pages/page-2.json
$ ~/nti-eval-venv/bin/python verify_bundle.py --bundle /tmp/tamper-page
bundle      : /tmp/tamper-page
data origin : synthetic (invented by the harness; not Firecrawl output)
file hashes : FAIL (6 files)
              pages/page-2.json: sha256 78e6e407fb3aa1bd… recorded c8d54b441e5e6063…
receipts    : 2
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_configure      digest FAIL   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_broken         no receipt: 404 Not Found recorded in the manifest
verdict     : FAIL (exit 1)
```

The receipt is still cryptographically valid — it was not touched. What fails is
the link between the file and the digest the receipt commits to.

### 4b. Edit the receipt

```console
$ cp -r sample-bundle /tmp/tamper-receipt
$ sed -i 's/"decision": "Allow"/"decision": "Deny"/' \
    /tmp/tamper-receipt/receipts/scr_eval_0001_install.json
$ ~/nti-eval-venv/bin/nti-conformance \
    --receipt /tmp/tamper-receipt/receipts/scr_eval_0001_install.json \
    --public-key sample-bundle/issuer-public-key.hex
FAIL: nti.wimse.interop/2 decision=Deny
  integrity: FAIL
    FAIL merkle root is bc1bdb5dac13dce5e6aed015e1555e5166587109858d7f9ce38d3841b18d9180, recomputed 07c8e3ae9f8ed27fb5a9d09b3ac2ecc9ef643b38b81be4b834bd9975a68fdfd3
    FAIL ML-DSA-87 signature does not verify over the receipt body
  authority: PASS
  signer org:nti-evaluation (same operator as actor)
```

Exit code `1`. This verdict comes from the verifier alone: it does not consult
the manifest. A single character anywhere in the body gives the same outcome —
`sed -i 's/org:nti-evaluation/org:nti-evaluationX/'` on a copy also exits `1`,
with the recomputed root and the failed signature named.

### 4c. Tamper, and re-hash the manifest to hide it

The manifest check is the weakest link, so it is worth showing that defeating it
does not defeat the signature:

```console
$ cp -r sample-bundle /tmp/tamper-clean-manifest
$ python3 - <<'PY'
import hashlib, json
from pathlib import Path
b = Path("/tmp/tamper-clean-manifest")
r = b / "receipts/scr_eval_0001_install.json"
d = json.loads(r.read_text())
d["action"]["capability_id"] = "eval:scrape-all"
r.write_text(json.dumps(d, indent=2, sort_keys=True) + "\n")
m = json.loads((b / "manifest.json").read_text())
for f in m["files"]:
    f["sha256"] = hashlib.sha256((b / f["path"]).read_bytes()).hexdigest()
(b / "manifest.json").write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")
PY
$ ~/nti-eval-venv/bin/python verify_bundle.py --bundle /tmp/tamper-clean-manifest
bundle      : /tmp/tamper-clean-manifest
data origin : synthetic (invented by the harness; not Firecrawl output)
file hashes : PASS (6 files)
  scr_eval_0001_install        digest PASS   receipt FAIL         (integrity FAIL, authority PASS, exit 1)
      merkle root is bc1bdb5dac13dce5e6aed015e1555e5166587109858d7f9ce38d3841b18d9180, recomputed df513775a55504f3c6e68c147c0181c3516b609020f41ec75a57fc4d322dca5c
      ML-DSA-87 signature does not verify over the receipt body
verdict     : FAIL (exit 1)
```

The file hashes pass because they were recomputed over the edited files. The
signature still refuses, which is the property worth having.

## 5. The negative control: signed, but not adjudicable

`sample-bundle/variants/no-provenance-receipt.json` was signed by the same key
with the `source_version` member left out. Nothing was tampered with after
signing:

```console
$ ~/nti-eval-venv/bin/nti-conformance \
    --receipt sample-bundle/variants/no-provenance-receipt.json \
    --public-key sample-bundle/issuer-public-key.hex
INCONCLUSIVE: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: INCONCLUSIVE
    ?    receiver_observation is missing source_version: status cannot be adjudicated
  signer org:nti-evaluation (same operator as actor)
```

Exit code `2`. This is the distinction the tool exists to make: the bytes are
intact, and the tool still will not call the claim true or false. A verifier that
collapsed this into `PASS` would report a status read it cannot check as though
it had checked it.

## 6. Regenerate, and check that a different key also verifies

```console
$ pip install ube-foundation==0.5.0        # only for signing
$ python make_bundle.py --out /tmp/eval-bundle
wrote /tmp/eval-bundle
  receipts      : 2
  failed pages  : 1 (no receipt, recorded in the manifest)
  variant       : variants/no-provenance-receipt.json (expected INCONCLUSIVE)
  signer        : org:nti-evaluation
  signing key id: sha256:ec48d148efe28ba91ad39e5360a4a9038bf116c064469b30ed84a0ef3fdae607
  next          : python verify_bundle.py
$ ~/nti-eval-venv/bin/python verify_bundle.py --bundle /tmp/eval-bundle
file hashes : PASS (6 files)
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_configure      digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
verdict     : PASS (exit 0)
```

A new key id and new digests, same verdicts. Nothing in the verifier is keyed to
the committed bundle. Your key id will differ from the one above; that is the
generator's fresh key, not a value the verifier expects.

## Interpreting the verdicts

| Verdict | Exit | What it means here | What to do |
| --- | --- | --- | --- |
| `PASS` | 0 | Every file matches the manifest, every response matches the digest its receipt commits, and every receipt passed the integrity and authority layers | treat the receipt as evidence that these bytes were signed by this key |
| `FAIL` | 1 | Something the receipt commits to changed, or the signature does not verify, or the response file no longer matches its digest | treat the receipt as false for this content. It is not "probably fine" |
| `INCONCLUSIVE` | 2 | The tool cannot answer: a required member is missing, the provenance cannot be adjudicated, the freshness window is exceeded, or the algorithm is one it cannot compute | treat as no evidence. It is neither true nor false, and a gate should not let it through as a pass |
| usage error | 64 | The invocation was wrong, or the bundle directory has no manifest | fix the call; this is not a finding about the evidence |

`INCONCLUSIVE` and `64` are separate on purpose. A gate that cannot tell "I could
not check this" from "I called it wrong" will eventually report a broken
invocation as a finding.

## Reproducing independently

* The verifier is a published package: `nti-conformance==0.5.1` on PyPI. The
  signature check runs on `dilithium-py`, not on the code that produced the
  signature.
* The bundle is small enough to inspect by hand: two JSON responses, two JSON
  receipts, one hex public key, one manifest.
* `python make_bundle.py --out /tmp/x` produces a fresh bundle with a fresh key
  if you would rather not trust the committed one.
* A second implementation in JavaScript exists in this repository at
  `interop/second-implementation/`. It covers the base `/4` and `/5` receipt
  profiles and returns `INCONCLUSIVE` on this bundle's
  `nti.wimse.interop/2` profile — it does not silently pass, but it also does not
  give you a second opinion here. See `LIMITATIONS.md`.

## Known limitations of this check

* The manifest is unsigned, so "6 files match" says nothing about files that are
  absent. Completeness is not established.
* Freshness is checked as `issued_at - recorded_at <= 300s`, both from the
  signer's clock. It bounds internal ordering, not real elapsed time.
* The verifier trusts the public key it is given. Distribution and pinning of
  that key are out of scope: if you are handed the wrong key, you will get a
  `FAIL`, and if you are handed an attacker's key along with an attacker's
  bundle, you will get a `PASS`. Trust-on-first-use is a decision this bundle
  does not make for you.
