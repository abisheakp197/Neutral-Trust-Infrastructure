# Firecrawl — evaluation package: wording audit and what changed

Firecrawl has not adopted, integrated, evaluated or endorsed NTI, and nothing in this directory
suggests otherwise. This is an audit of the package that already exists at
`examples/firecrawl-evaluation/`, plus two wording changes and the evidence that they did not
break anything.

Entry point for an engineer: `examples/firecrawl-evaluation/README.md`. It answers one question in
about five minutes — does an NTI receipt add anything to the logs a crawl already produces.

## What the package already said, and what was missing

The package is careful by construction. `README.md` opens with the non-adoption statement;
`LIMITATIONS.md` has a per-property table that stops each claim where the evidence stops
(`SELF-DECLARED` when one party signs both documents, `NOT CLAIMED` when there is no request list,
"implemented and verified; no provider produces it" for provider-signed receipts). All 49 tests
pass and the live bundle verifies `PASS (exit 0)`.

Two things were missing, both about claims rather than code:

1. **Disagreements between the receipt and the run were described in prose, in the middle of a
   verification step, rather than stated as a rule.** The 404 case (`success: true` with
   `metadata.statusCode: 404`) appeared in `VERIFICATION.md` step 3 and nowhere a reader would
   look for "what does this package do when the record and the run disagree".
2. **The pin `nti-conformance==0.5.1` was stated without saying which code that is.** The wheel on
   PyPI does not match the repository tag `v0.5.1` and predates `--expected-payload-hash`; a
   reader following the pin gets a weaker verifier than the repository advertises.

## What changed

`LIMITATIONS.md` gains one section, "Where the receipt and the run disagree", and one paragraph
in the assumptions list. Nothing else in the repository was edited for this.

The new section states three things and then the rule:

- a body that says both `success: true` and `metadata.statusCode: 404` is recorded as the 404 —
  the recorder commits `metadata.statusCode`, the verifier never reads `success`, and this is one
  observation on one day, not a claim about how the service reports failures;
- the transport-level HTTP status is not in the bundle, so a bundle can neither confirm nor refute
  a statement about it;
- a receipt binds bytes, so it cannot disagree with a provider about truth, and the only party
  positioned to contradict a recorder is a different party who signed the request list.

and the rule the assignment asks for: **where a written account and `verify_bundle.py` disagree,
the evaluator's output is what the package stands behind — a prose summary is not evidence and is
not the verdict.**

The assumptions paragraph now says which `0.5.1` the pin installs, and points at the source-vs-tag
measurement in `reports/participant-evaluations/reht/REPRODUCTION.md` §3.

## Guard and citation cases, after the edit

```console
$ .venv/bin/python -m pytest examples/firecrawl-evaluation/test_firecrawl_evaluation.py -q
49 passed in 20.42s

$ .venv/bin/python examples/firecrawl-evaluation/verify_bundle.py --bundle examples/firecrawl-evaluation/live-run-20261224
…
completeness: PASS (2 requested, 2 returned, 0 failed; commitment receipt PASS)
request set : PASS (2 URLs signed by org:requester-evaluation, request receipt PASS)
key manifest: PASS (3 keys from org:nti-evaluation-root, manifest receipt PASS, trust anchor bundle-local)
  non-2xx but returned: https://example.com/nti-live-check-missing-page
verdict     : PASS (exit 0)
```

The tests that carry the guards are unchanged and pass: `SELF-DECLARED` and `NOT CLAIMED`
labelling, the dropped-page test that rewrites the manifest, the separate-requester signature
test, the borrowing-another-party's-identity test, the revocation test, and the TypeScript
agreement tests. The citation structure — every claim in `README.md` pointing at a step number or
a test name — is untouched, and every step number still resolves.

## What the package still does not claim

Unchanged, and repeated here so this document cannot be read as an upgrade:

- Firecrawl has not signed anything. Every receipt in both bundles is signed by this repository's
  recorder, `org:local-recorder`, and the provider-standing-in test uses a local key.
- No provider produces provider-signed execution evidence today.
- Content truth is out of scope: a receipt binds bytes, and a wrong page binds just as well.
- Completeness is completeness against one signer's request set, and says nothing across crawls.
- `nti-verify` is not on the npm registry; the tarball path is tested, the upload is not done.

## Draft note to Firecrawl, if it is ever sent

Not sent, and not addressed to anyone in particular: there is no open thread with Firecrawl in
this repository, and the honest framing is that the package exists so that their engineers can
form their own view, not that they have been asked for one.

> This is a self-contained evaluation package, not a request. It records two real responses from
> `POST /v2/scrape`, keeps them unmodified behind digests, and lets a verifier say whether the
> record of the crawl survived. It was written by this project's harness, with this project's
> keys — no Firecrawl key signs anything in it, and none of it claims you have seen it.
>
> The question it answers is narrow: does a signed receipt add anything to the logs a crawl
> already produces? The honest answer in the package is "it adds integrity of capture, and nothing
> else". If that is not worth a provider's key, the package says so too.

## Files

| Path | What it is |
| --- | --- |
| `examples/firecrawl-evaluation/LIMITATIONS.md` | the edited file: new "Where the receipt and the run disagree" section, and the pin clarification |
| `examples/firecrawl-evaluation/` | the package itself, unchanged otherwise |
| `reports/participant-evaluations/reht/REPRODUCTION.md` §3 | the source-vs-tag measurement the pin note points at |

## The pin, and what 0.6.0 does about it (2026-12-15)

The finding was that `nti-conformance==0.5.1` on PyPI is not the code under tag
`v0.5.1`, so a pin named a version without naming a build. 0.6.0 records the
commit it was built from, with the wheel and sdist digests, in
`../../releases/0.6.0.json`. A pin can now be accompanied by a digest, which is
what makes it a pin rather than a hope.

The 0.5.1 artefacts are not rewritten. A published wheel that does not match its
tag is a fact about the past; the correction is that the next release does not
repeat it.
