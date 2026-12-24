# Receiver-side verification

Everything below was run in a clean virtual environment that had only
`nti-conformance==0.5.1` and `ube-foundation==0.5.0` installed from PyPI, against
the committed `sample-bundle/`. The outputs are copied from that run.

No Firecrawl key, account, or network call is involved in steps 1–7 except where
step 7 says so. Verification is offline: the only inputs are the bundle files and
the public key inside it.

## Prerequisites

* Python 3.9 or newer.
* `pip` with access to PyPI, once, to install the verifier.
* The `sample-bundle/` directory, or a clone of this repository.
* Optional, for step 5: Node 23 or newer.

`verify_bundle.py` needs the verifier importable, which the same `pip install`
provides. `make_bundle.py` and `record_firecrawl.py` need `ube-foundation`,
because they sign.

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
canonicalisation is not independently reimplemented by `nti-conformance`. Step 5
is the answer to that: a second implementation, written separately in TypeScript,
which does reimplement the canonicaliser and agrees on every receipt here.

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

Exit code `0`. Add `--json` for the machine-readable form: `integrity_verdict`,
`authority_verdict`, `final_verdict`, `exit_code`, and the `failures` and
`undecidable` lists per layer.

The commitment receipt verifies the same way, and it is the one that carries the
request set:

```console
$ ~/nti-eval-venv/bin/nti-conformance \
    --receipt sample-bundle/receipts/crawl-commitment.json \
    --public-key sample-bundle/issuer-public-key.hex
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  signer org:nti-evaluation (same operator as actor)
```

## 3. Verify the bundle

`nti-conformance` answers per receipt. The harness adds the checks a receipt
cannot make for itself — do the files still hash to what the manifest recorded,
does each response still hash to the digest its receipt commits, and does the
signed commitment account for every URL — and then reports the worst verdict:

```console
$ ~/nti-eval-venv/bin/python verify_bundle.py
bundle      : /workspace/nti/examples/firecrawl-evaluation/sample-bundle
data origin : synthetic (invented by the harness; not Firecrawl output)
file hashes : PASS (8 files)
receipts    : 2
  scr_eval_0001_configure      digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: PASS (3 requested, 2 returned, 1 failed; commitment receipt PASS)
  scr_eval_0001_broken         no receipt: 404 Not Found committed as failed
verdict     : PASS (exit 0)
```

`--json` gives the same result as an object. `--variant` also checks the negative
control (step 6).

The manifest hash check is the harness's own, not part of the protocol. It is
listed separately from the receipt verdicts on purpose: one is an unsigned index
telling you a file changed, the other is cryptography. Completeness is listed
separately for the same reason: it is answered by the signed commitment, not by
the index.

## 4. Tamper, and watch it fail

### 4a. Edit a response file

```console
$ cp -r sample-bundle /tmp/tamper-page
$ sed -i 's/retry_limit/retry_limit_x/' /tmp/tamper-page/pages/page-2.json
$ ~/nti-eval-venv/bin/python verify_bundle.py --bundle /tmp/tamper-page
bundle      : /tmp/tamper-page
data origin : synthetic (invented by the harness; not Firecrawl output)
file hashes : FAIL (8 files)
              pages/page-2.json: sha256 78e6e407fb3aa1bd… recorded c8d54b441e5e6063…
receipts    : 2
  scr_eval_0001_configure      digest FAIL   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: PASS (3 requested, 2 returned, 1 failed; commitment receipt PASS)
  scr_eval_0001_broken         no receipt: 404 Not Found committed as failed
verdict     : FAIL (exit 1)
```

The receipt is still cryptographically valid — it was not touched. What fails is
the link between the file and the digest the receipt commits.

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
    FAIL merkle root is d21fb76b8ab99a93b3b765169f74cb8c5a4daa5db71c10c04b7b5cd72275420f, recomputed e7edaf7db2c320a6b7d0114e33f1232b83d0b5fcce089d9bf1586bb54548a318
    FAIL ML-DSA-87 signature does not verify over the receipt body
  authority: PASS
  signer org:nti-evaluation (same operator as actor)
```

Exit code `1`. This verdict comes from the verifier alone: it does not consult
the manifest. A single character anywhere in the body gives the same outcome —
`sed -i 's/org:nti-evaluation/org:nti-evaluationX/'` on a copy also exits `1`.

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
file hashes : PASS (8 files)
receipts    : 2
  scr_eval_0001_configure      digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_install        digest PASS   receipt FAIL         (integrity FAIL, authority PASS, exit 1)
      merkle root is d21fb76b8ab99a93b3b765169f74cb8c5a4daa5db71c10c04b7b5cd72275420f, recomputed 87e1a163ad21e1836ce54ea54aa304ed7152f4788b163e095aa1a6d0a450732c
      ML-DSA-87 signature does not verify over the receipt body
completeness: FAIL (3 requested, 2 returned, 1 failed; commitment receipt PASS)
      scr_eval_0001_install: receipt file is not the one the commitment names
  scr_eval_0001_broken         no receipt: 404 Not Found committed as failed
verdict     : FAIL (exit 1)
```

The file hashes pass because they were recomputed over the edited files. Two
signed things still refuse: the signature, and the commitment, which recorded the
hash of the receipt file that was signed.

### 4d. Drop a response, and rewrite the manifest to match

This is the case a per-response receipt cannot see, and the reason the commitment
exists:

```console
$ cp -r sample-bundle /tmp/dropped-page
$ python3 - <<'PY'
import hashlib, json
from pathlib import Path
b = Path("/tmp/dropped-page")
m = json.loads((b / "manifest.json").read_text())
m["receipts"] = [e for e in m["receipts"] if e["scrape_id"] != "scr_eval_0001_configure"]
m["files"] = [f for f in m["files"]
              if "configure" not in f["path"] and f["path"] != "pages/page-2.json"]
(b / "manifest.json").write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")
(b / "pages/page-2.json").unlink()
(b / "receipts/scr_eval_0001_configure.json").unlink()
m = json.loads((b / "manifest.json").read_text())
for f in m["files"]:
    f["sha256"] = hashlib.sha256((b / f["path"]).read_bytes()).hexdigest()
(b / "manifest.json").write_text(json.dumps(m, indent=2, sort_keys=True) + "\n")
PY
$ ~/nti-eval-venv/bin/python verify_bundle.py --bundle /tmp/dropped-page
bundle      : /tmp/dropped-page
data origin : synthetic (invented by the harness; not Firecrawl output)
file hashes : PASS (6 files)
receipts    : 1
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: FAIL (3 requested, 2 returned, 1 failed; commitment receipt PASS)
      scr_eval_0001_configure: committed as returned, but its page is not in the bundle
      pages/page-2.json: listed by the commitment, absent from the bundle
      receipts/scr_eval_0001_configure.json: listed by the commitment, absent from the bundle
  scr_eval_0001_broken         no receipt: 404 Not Found committed as failed
verdict     : FAIL (exit 1)
```

Every remaining file matches the rewritten index, and every remaining receipt
verifies. The bundle still fails, because the signed commitment names a page that
is no longer there. Adding a response the commitment does not list fails the same
way, in the other direction.

## 5. A second implementation, in TypeScript

`packages/nti-verify-ts` is a separate verifier written from the specification in
TypeScript, sharing no code with the Python packages. It covers the
`nti.wimse.interop/2` profile this bundle uses:

```console
$ node packages/nti-verify-ts/src/cli.ts \
    sample-bundle/receipts/scr_eval_0001_install.json \
    --key sample-bundle/issuer-public-key.hex
verdict: PASS
  integrity: PASS
  authority: PASS
```

On the negative control it refuses in the same place the Python verifier does:

```console
$ node packages/nti-verify-ts/src/cli.ts \
    sample-bundle/variants/no-provenance-receipt.json \
    --key sample-bundle/issuer-public-key.hex
verdict: INCONCLUSIVE
  integrity: PASS
  authority: INCONCLUSIVE
  undecidable: receiver_observation is missing source_version: status cannot be adjudicated
```

On a tampered receipt both report the same recomputed root and the same failure,
and both exit `1`. `test_typescript_verifier_agrees_on_the_bundle` and
`test_typescript_verifier_agrees_on_a_tampered_receipt` keep that true: they run
both verifiers over every receipt in the bundle and fail if the verdicts, the
integrity and authority layers, or the exit codes disagree.

The older JavaScript verifier at `interop/second-implementation/` covers the base
`nti.receipt.pq/4` and `/5` profiles only and returns `INCONCLUSIVE` on this one.
That is a fact about that verifier, not about this bundle — see `LIMITATIONS.md`.

## 6. The negative control: signed, but not adjudicable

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
collapsed this into `PASS` would report a status read it cannot check as though it
had checked it.

## 7. Regenerate, and record from a live endpoint

A fresh bundle has a fresh key and new digests:

```console
$ pip install ube-foundation==0.5.0
$ python make_bundle.py --out /tmp/eval-bundle
wrote /tmp/eval-bundle
  receipts      : 2 page receipts + 1 crawl commitment
  failed pages  : 1 (no receipt, committed as failed)
  commitment    : {'requested': 3, 'returned': 2, 'failed': 1}
  variant       : variants/no-provenance-receipt.json (expected INCONCLUSIVE)
  signer        : org:nti-evaluation
  signing key id: sha256:5e9937eedb0e06325c78a99763e2048d8c91fbb5e59b2586a70993818c92a195
  next          : python verify_bundle.py
$ ~/nti-eval-venv/bin/python verify_bundle.py --bundle /tmp/eval-bundle
bundle      : /tmp/eval-bundle
data origin : synthetic (invented by the harness; not Firecrawl output)
file hashes : PASS (8 files)
receipts    : 2
  scr_eval_0001_configure      digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: PASS (3 requested, 2 returned, 1 failed; commitment receipt PASS)
  scr_eval_0001_broken         no receipt: 404 Not Found committed as failed
verdict     : PASS (exit 0)
```

Your key id will differ from the one above; that is the generator's fresh key, not
a value the verifier expects.

The recorder is the same workflow against a real endpoint. With a key:

```console
$ export FIRECRAWL_API_KEY=fc-...
$ python record_firecrawl.py --url https://example.com/docs --out /tmp/run
$ python verify_bundle.py --bundle /tmp/run
```

It has not been run against the live API from this repository: there is no key
here. It has been run against a local server that answers `POST /v2/scrape`, over
real HTTP, with the key header asserted and a failure recorded:

```console
$ python record_firecrawl.py --url https://docs.example.test/guide/install \
    --url https://docs.example.test/guide/broken \
    --base-url http://127.0.0.1:8099 --out /tmp/recorded
  returned https://docs.example.test/guide/install (241 bytes)
  failed  https://docs.example.test/guide/broken: 404 Not Found
wrote /tmp/recorded
  receipts      : 1 page receipts + 1 crawl commitment
  commitment    : {'requested': 2, 'returned': 1, 'failed': 1}
  signer        : org:local-recorder
  verify        : python verify_bundle.py --bundle /tmp/recorded
$ python verify_bundle.py --bundle /tmp/recorded
bundle      : /tmp/recorded
data origin : recorded (recorded from an endpoint; signed by the caller, not the provider)
file hashes : PASS (5 files)
receipts    : 1
  scr_install                  digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: PASS (2 requested, 1 returned, 1 failed; commitment receipt PASS)
  scr_cec10236ed8a09e5         no receipt: 404 Not Found committed as failed
verdict     : PASS (exit 0)
```

The receipt commits the whole response body as it arrived, not a subset the
script chose: `test_recorder_commits_the_body_it_received` asserts that the page
file hashes to the digest inside the receipt.

## Interpreting the verdicts

| Verdict | Exit | What it means here | What to do |
| --- | --- | --- | --- |
| `PASS` | 0 | Every file matches the manifest, every response matches the digest its receipt commits, the signed commitment accounts for every URL, and every receipt passed the integrity and authority layers | treat the receipt as evidence that these bytes were signed by this key |
| `FAIL` | 1 | Something a receipt or the commitment covers changed, a signature does not verify, a response no longer matches its digest, or a page the commitment names is missing or unlisted | treat the evidence as false for this content. It is not "probably fine" |
| `INCONCLUSIVE` | 2 | The tool cannot answer: a required member is missing, provenance cannot be adjudicated, the freshness window is exceeded, the algorithm is one it cannot compute, or the bundle carries no commitment | treat as no evidence. It is neither true nor false, and a gate should not let it through as a pass |
| usage error | 64 | The invocation was wrong, or the bundle directory has no manifest | fix the call; this is not a finding about the evidence |

`INCONCLUSIVE` and `64` are separate on purpose. A gate that cannot tell "I could
not check this" from "I called it wrong" will eventually report a broken
invocation as a finding.

## Reproducing independently

* The verifier is a published package: `nti-conformance==0.5.1` on PyPI. The
  signature check runs on `dilithium-py`, not on the code that produced the
  signature.
* A second verifier, in TypeScript, reimplements the canonicaliser and the Merkle
  recipe and reaches the same verdicts on every receipt here.
* The bundle is small enough to inspect by hand: two JSON responses, three JSON
  receipts, one commitment document, one hex public key, one manifest.
* `python make_bundle.py --out /tmp/x` produces a fresh bundle with a fresh key if
  you would rather not trust the committed one.

## Known limitations of this check

* Completeness is relative to the signed request set. The signer chose which URLs
  to commit to; nothing inside the bundle checks that choice against what a user
  asked for.
* Freshness is checked as `issued_at - recorded_at <= 300s` (the default window;
  `--max-status-age` changes it), both from the signer's clock. Beyond the window,
  or with the two out of order, the authority layer answers `INCONCLUSIVE`, not
  `FAIL`. It bounds internal ordering, not real elapsed time.
* The verifier trusts the public key it is given. Distribution and pinning of that
  key are out of scope: if you are handed the wrong key you will get a `FAIL`, and
  if you are handed an attacker's key along with an attacker's bundle you will get
  a `PASS`. Trust-on-first-use is a decision this bundle does not make for you.
* Nothing here is provider-signed, so nothing here establishes what Firecrawl
  served — only what a client received.
