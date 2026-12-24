# Verification walkthrough

Every command below was run against the bundles in this directory, and every
output block is copied from that run. Nine steps, about twelve minutes end to
end; steps 1–4 need no Node and no key, steps 5 and 8 need Node 20 or newer.

Nothing here needs code from this repository to *verify*: a receiver installs one
package from PyPI and uses the bundle files. Signing is a different matter and
needs `ube-foundation`.

| Exit | Meaning |
| --- | --- |
| 0 | every check that the bundle claims passed |
| 1 | something failed: a digest, a signature, the request set, or the key manifest |
| 2 | undecidable: the evidence is intact but a layer could not reach a verdict |
| 64 | usage error |

A bundle can also report `NOT CLAIMED` or `SELF-DECLARED` for the request set.
Neither is a failure and neither moves the verdict; both are printed so that a
reader can see what the bundle declines to assert.

## 1. Setup

```console
$ python3 -m venv .venv && . .venv/bin/activate
$ pip install nti-conformance==0.5.1
$ nti-conformance --help | head -3
usage: nti-conformance [-h] [--alg ALG] --public-key PUBLIC_KEY
                       [--signature SIGNATURE] [--message MESSAGE]
                       [--receipt RECEIPT] [--pair A B] [--profile PROFILE]
```

That is the whole dependency list for verification. `ube-foundation` is needed
only to *produce* receipts, and `dilithium-py` only if you want a third
implementation of ML-DSA in the same process.

## 2. Verify one receipt

The signer used `ube-foundation`; this checks the signature with
`nti-conformance`, which is a different implementation of the same algorithm and
of the receipt rules.

```console
$ nti-conformance --receipt sample-bundle/receipts/scr_eval_0001_install.json \
    --public-key sample-bundle/issuer-public-key.hex
PASS: nti.wimse.interop/2 decision=Allow
  integrity: PASS
  authority: PASS
  signer org:nti-evaluation (same operator as actor)
exit 0
```

"Same operator as actor" is the authority layer noting that the party that
signed and the party that acted are the same organization. That is expected here
and is exactly what a provider-signed receipt would *not* say.

## 3. Verify the recorded bundle

This is the bundle whose pages came from `https://api.firecrawl.dev/v2/scrape` on
2026-12-24, not from the harness.

```console
$ python verify_bundle.py --bundle live-run-20261224
bundle      : live-run-20261224
data origin : recorded (recorded from an endpoint; signed by the identity in the manifest)
file hashes : PASS (13 files)
receipts    : 2
  01a2a66f-4b84-75f3-8a95-bf42ac89a0fe digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  01a2a66f-4c29-719f-9059-c21f82477ab1 digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: PASS (2 requested, 2 returned, 0 failed; commitment receipt PASS)
request set : PASS (2 URLs signed by org:requester-evaluation, request receipt PASS)
key manifest: PASS (3 keys from org:nti-evaluation-root, manifest receipt PASS, trust anchor bundle-local)
              the root key travels with the bundle; pin it out of band for real use
  non-2xx but returned: https://example.com/nti-live-check-missing-page
verdict     : PASS (exit 0)
```

Five checks ran, and each is a separate line so that a reader can disagree with
one without having to distrust the whole verdict:

* **file hashes** — every file the index lists hashes to what the index says.
* **receipts** — each response file hashes to the `response_digest` inside its
  receipt, and each receipt verifies under `issuer-public-key.hex`.
* **completeness** — the signed commitment names every requested URL, and every
  URL it calls `returned` has a page and a receipt that match the digests it
  recorded.
* **request set** — the URLs in the signed request list are the URLs in the
  commitment, so the recorder cannot quietly drop one.
* **key manifest** — every signing key is published, still live at issue time,
  and bound to the identity the receipt names.

The `non-2xx` line is the one observation worth reading twice, and it is a single
observation: in the run recorded here, one body carried `success: true` together
with `metadata.statusCode: 404`. The recorder commits `metadata.statusCode` and the
verifier never reads `success`, so the bundle reports the 404. It is not a claim
about how the service reports failures in general, and the transport-level HTTP
status of that call is not in the bundle either.

## 4. Break things

All four edits are made on copies, and each is the smallest version of an attack
that a log file cannot stop.

### 4a. Change a page

```console
$ cp -r sample-bundle /tmp/tampered
$ python - <<'PY'
import pathlib
p = pathlib.Path("/tmp/tampered/pages/page-1.json")
p.write_text(p.read_text().replace("# Install", "# Install quickly"))
PY
$ python verify_bundle.py --bundle /tmp/tampered | sed -n '3,8p'
file hashes : FAIL (14 files)
              pages/page-1.json: sha256 48f3f8467069196f… recorded 90a33135619c1298…
receipts    : 2
  scr_eval_0001_configure      digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_install        digest FAIL   receipt PASS         (integrity PASS, authority PASS, exit 0)
```

Two independent failures: the file no longer hashes to the value the index
recorded, and the page no longer canonicalises to the `response_digest` inside the
receipt. The receipt is untouched, so it still verifies — which is the point: the
evidence that a page changed lives in two places, and an attacker has to forge
both.

A whitespace-only edit is caught by the file hash but not by the digest, because
the receipt commits the canonical form of the JSON rather than its bytes. Reformat
a page and the digest still matches; change a value and it does not.

### 4b. Change a receipt

```console
$ cp -r sample-bundle /tmp/receipt-edit
$ python - <<'PY'
import json, pathlib
p = pathlib.Path("/tmp/receipt-edit/receipts/scr_eval_0001_install.json")
body = json.loads(p.read_text()); body["decision"] = "Allow"
body["action"]["capability_id"] = "eval:scrape-everything"
p.write_text(json.dumps(body, indent=2, sort_keys=True))
PY
$ python verify_bundle.py --bundle /tmp/receipt-edit | sed -n '3,9p'
file hashes : FAIL (14 files)
              receipts/scr_eval_0001_install.json: sha256 aab5f8cffd7772b3… recorded 744d7d6574729247…
receipts    : 2
  scr_eval_0001_configure      digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_install        digest PASS   receipt FAIL         (integrity FAIL, authority PASS, exit 1)
      merkle root is bef6451055442c8ed855533850d67291f3e97264954d8012b505c7d51fedc2af, recomputed d1a69ff9b850812ca70366e1247fd105c9231fc810c599629ade2ab5be856695
      ML-DSA-87 signature does not verify over the receipt body
```

The signature covers a Merkle root over the receipt's components, so editing one
component changes the recomputed root and the signature stops verifying. The
verifier prints both roots rather than only "bad receipt", which makes the failure
diagnosable instead of mysterious.

### 4c. Rewrite the index

```console
$ cp -r /tmp/receipt-edit /tmp/index-edit
$ python - <<'PY'
import hashlib, json, pathlib
b = pathlib.Path("/tmp/index-edit")
m = json.loads((b / "manifest.json").read_text())
for f in m["files"]:
    f["sha256"] = hashlib.sha256((b / f["path"]).read_bytes()).hexdigest()
(b / "manifest.json").write_text(json.dumps(m, indent=2, sort_keys=True))
PY
$ python verify_bundle.py --bundle /tmp/index-edit | sed -n '3,6p'
file hashes : PASS (14 files)
receipts    : 2
  scr_eval_0001_configure      digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_install        digest PASS   receipt FAIL         (integrity FAIL, authority PASS, exit 1)
```

The file hashes now pass, because the index was rewritten to match the edit. The
receipt still fails, and `completeness` fails with it, because the commitment names
the receipt file by hash. An index is a convenience; it is never the evidence.

### 4d. Drop a page and rewrite the index

```console
$ cp -r sample-bundle /tmp/drop
$ rm /tmp/drop/pages/page-2.json /tmp/drop/receipts/scr_eval_0001_configure.json
$ python - <<'PY'
import hashlib, json, pathlib
b = pathlib.Path("/tmp/drop")
m = json.loads((b / "manifest.json").read_text())
m["files"] = [f for f in m["files"] if f["path"] not in
              ("pages/page-2.json", "receipts/scr_eval_0001_configure.json")]
for f in m["files"]:
    f["sha256"] = hashlib.sha256((b / f["path"]).read_bytes()).hexdigest()
(b / "manifest.json").write_text(json.dumps(m, indent=2, sort_keys=True))
PY
$ python verify_bundle.py --bundle /tmp/drop | sed -n '3,14p'
file hashes : PASS (12 files)
receipts    : 2
  scr_eval_0001_configure      digest FAIL   receipt FAIL         (integrity -, authority -, exit -)
      the receipt the index lists is missing
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: FAIL (3 requested, 2 returned, 1 failed; commitment receipt PASS)
      scr_eval_0001_configure: committed as returned, but its page is not in the bundle
      pages/page-2.json: listed by the commitment, absent from the bundle
      receipts/scr_eval_0001_configure.json: listed by the commitment, absent from the bundle
verdict     : FAIL (exit 1)
```

This is the case the signed commitment exists for. Every file that remains is
internally consistent; what fails is the claim that the crawl returned what it
returned.

## 5. Ask a second implementation

`packages/nti-verify-ts` reimplements the canonicaliser, the Merkle root and the
profile rules in TypeScript, so the verdicts do not depend on this repository's
Python.

```console
$ cd packages/nti-verify-ts && npm install && cd -
$ node packages/nti-verify-ts/src/cli.ts \
    live-run-20261224/receipts/crawl-commitment.json \
    --key live-run-20261224/issuer-public-key.hex
verdict: PASS
  integrity: PASS
  authority: PASS
```

Both implementations are run over every receipt in both bundles by
`test_typescript_verifier_agrees_*`, which fails if a verdict, a layer or an exit
code differs. The tampered receipt from 4b produces the same recomputed root and
the same failure in both.

## 6. Request set, provider signature, key manifest

### 6a. A URL the requester asked for, dropped by the recorder

The realistic version of this attack is a recorder that edits its own account and
then signs the edit with its own key. Every check that reads only the recorder's
documents agrees with the forgery; the request list does not.

```console
$ # fixture: a bundle whose recorder key the caller holds, its commitment edited
$ # to drop one requested URL and re-signed with that key, index rehashed
$ python verify_bundle.py --bundle /tmp/resigned | sed -n '3,9p'
file hashes : PASS (13 files)
receipts    : 2
  scr_eval_0001_configure      digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
  scr_eval_0001_install        digest PASS   receipt PASS         (integrity PASS, authority PASS, exit 0)
completeness: PASS (2 requested, 2 returned, 0 failed; commitment receipt PASS)
request set : FAIL (3 URLs signed by org:requester-evaluation, request receipt PASS)
      https://docs.example.test/guide/broken: requested, but the commitment does not account for it
```

Everything the recorder signed is self-consistent: the commitment verifies, the
counts agree with it, every returned page and receipt is present, every key is
published. The only document that disagrees is the one a different party signed.
That is the whole argument for a separate requester, and
`test_a_recorder_that_resigns_its_own_account_is_caught_by_the_request_list`
keeps it true.

When one party signs both documents, the check reports `SELF-DECLARED` and says
why; when there is no request list at all it reports `NOT CLAIMED`. Neither is
silent:

```console
$ python verify_bundle.py --bundle /tmp/self-declared | sed -n '6,7p'
request set : SELF-DECLARED (3 URLs signed by org:nti-evaluation, request receipt PASS)
      the request list and the commitment were signed by the same identity, so the two documents agree by construction and a dropped URL stays undetectable
```

### 6b. A caller using somebody else's name

```console
$ python verify_bundle.py --bundle /tmp/t5 | sed -n '8,10p'
key manifest: FAIL (3 keys from org:nti-evaluation-root, manifest receipt PASS, trust anchor bundle-local)
      scr_renamed.json: signer_id 'org:firecrawl' is not the identity bound to sha256:ce83358974c4e061… ('org:nti-evaluation')
```

This is the check that makes provider-signed evidence meaningful. The signature
is valid — the recorder's own key signed it — but the manifest says that key
belongs to `org:nti-evaluation`, so the receipt cannot claim to be Firecrawl's.

The provider-signed shape itself works end to end: `record_firecrawl.py` accepts
`--signer-key` and `--signer-id`, and a bundle recorded by a provider-side
operator verifies as that operator:

```console
$ python record_firecrawl.py --url https://example.test/alpha \
    --base-url http://127.0.0.1:8099 --out /tmp/provider-bundle \
    --signer-key provider.json --signer-id org:provider-standin \
    --root-key root.json --root-id org:provider-keys \
    --requester-key requester.json --requester-id org:requester-standin
$ python verify_bundle.py --bundle /tmp/provider-bundle | tail -3
request set : PASS (1 URLs signed by org:requester-standin, request receipt PASS)
key manifest: PASS (3 keys from org:provider-keys, manifest receipt PASS, trust anchor bundle-local)
verdict     : PASS (exit 0)
```

What this does not establish is that Firecrawl will ever hold that key. Nothing
in a client can.

### 6c. A key that was retired before the receipt was issued

```console
$ python verify_bundle.py --bundle /tmp/t4 | sed -n '8,11p'
key manifest: FAIL (3 keys from org:nti-evaluation-root, manifest receipt PASS, trust anchor bundle-local)
      crawl-commitment.json: receipt was issued at 2026-12-24T05:08:07Z, after the key retired at 2026-12-23T05:08:06Z
      scr_eval_0001_configure.json: receipt was issued at 2026-12-24T05:08:07Z, after the key retired at 2026-12-23T05:08:06Z
```

A `retired` key still validates what it signed while it was live — retirement
stops new use, it does not rewrite history. `revoked` is different and fails
every receipt that names the key. Both are covered by tests.

To pin the root out of band rather than accepting the copy in the bundle:

```console
$ python verify_bundle.py --bundle sample-bundle --root-key /path/to/root-public-key.hex | sed -n '9p'
key manifest: PASS (3 keys from org:nti-evaluation-root, manifest receipt PASS, trust anchor pinned)
```

`trust anchor pinned` versus `trust anchor bundle-local` is the difference between
"this key came from somewhere I already trust" and "this key came with the
evidence". Only one of those is a distribution story.

## 7. Record a run

### 7a. Against a local server

```console
$ python3 - <<'PY' &
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        url = body["url"]
        if url.endswith("/broken"):
            payload = {"success": False, "error": "404 Not Found"}
        else:
            payload = {"success": True, "data": {"markdown": "# hello\n",
                       "metadata": {"scrapeId": "scr_" + url.rsplit("/", 1)[-1],
                                    "statusCode": 200, "sourceURL": url}}}
        raw = json.dumps(payload).encode()
        self.send_response(200); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", 8099), H).serve_forever()
PY
$ python record_firecrawl.py --url https://example.test/alpha --url https://example.test/broken \
    --base-url http://127.0.0.1:8099 --out /tmp/run
  returned https://example.test/alpha (194 bytes)
  failed  https://example.test/broken: 404 Not Found
wrote /tmp/run
  receipts      : 1 page receipts + 1 crawl commitment
  commitment    : {'requested': 2, 'returned': 1, 'failed': 1, 'non_2xx': 0}
$ python verify_bundle.py --bundle /tmp/run | tail -2
request set : NOT CLAIMED (recorder's request set is its own account: no separate party signed a list of URLs…)
verdict     : PASS (exit 0)
```

A failure is committed as a failure, not dropped: the URL that errored has no
receipt, and the commitment says why, so its absence from `receipts/` is
explainable rather than suspicious.

### 7b. Against Firecrawl

This is the run behind `live-run-20261224/`:

```console
$ python record_firecrawl.py --url https://example.com \
    --url https://example.com/nti-live-check-missing-page \
    --allow-unauthenticated --out live-run-20261224 \
    --root-key root.json --root-id org:nti-evaluation-root \
    --requester-key requester.json --requester-id org:requester-evaluation
  returned https://example.com (3197 bytes)
  returned https://example.com/nti-live-check-missing-page (3267 bytes)
wrote live-run-20261224
  receipts      : 2 page receipts + 1 crawl commitment
  commitment    : {'requested': 2, 'returned': 2, 'failed': 0, 'non_2xx': 1}
```

`--allow-unauthenticated` exists because the endpoint answered without a key on
that day. The recorder refuses a remote endpoint without one unless the operator
says so explicitly, and the bundle then records `authenticated: false`
permanently. With a key, drop the flag and the same bundle records
`authenticated: true`.

Re-running it now will produce different `scrapeId` values and a different
signature; that is expected. The committed bundle is the record of that run.

## 8. Install the verifier as a package

`packages/nti-verify-ts` builds to JavaScript and packs into a tarball that works
from `node_modules` — it has to, because Node refuses to strip types under
`node_modules`, which is why the entry points are compiled files rather than the
`.ts` sources.

```console
$ cd packages/nti-verify-ts && npm pack --silent && cd -
nti-verify-0.1.0.tgz
$ mkdir /tmp/consumer && cd /tmp/consumer && npm init -y >/dev/null
$ npm install /path/to/nti-verify-0.1.0.tgz
$ ./node_modules/.bin/nti-verify \
    /workspace/nti/examples/firecrawl-evaluation/live-run-20261224/receipts/crawl-commitment.json \
    --key /workspace/nti/examples/firecrawl-evaluation/live-run-20261224/issuer-public-key.hex
verdict: PASS
  integrity: PASS
  authority: PASS
```

And from a program:

```console
$ node check.mjs
{"verdict":"PASS","integrity":"PASS","authority":"PASS","profile":"nti.wimse.interop/2"}
```

It is not on the npm registry: that needs an account and a token this repository
does not have. `test/package.test.ts` keeps the tarball honest in the meantime by
asserting that the compiled files it advertises are the files it ships.

## 9. Run the tests

```console
$ cd /workspace/nti && .venv/bin/python -m pytest examples/firecrawl-evaluation -q
49 passed

$ cd packages/nti-verify-ts && npm test
pass 63, fail 0, skipped 1
```

The Python tests include the negative cases above, the TypeScript parity check,
the provider-signed bundle, the key-manifest attacks, the sensitivity audit of the
live bundle, the flag-versus-status checks, and an offline verification
of the recorded live bundle so that the real evidence keeps being checked even
when nobody has a key.

## What each verdict cannot see

`LIMITATIONS.md` is the list. The short version: a receipt binds bytes, so it
cannot tell you the bytes were true; completeness is relative to a request set
somebody signed; revocation exists in the manifest but no verifier state is
consulted at verification time; and no provider signature exists in either
bundle, because no provider signed one.
