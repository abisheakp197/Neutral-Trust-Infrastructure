# Limitations and known gaps

## 1. No provider signature

The single largest gap. Every receipt is signed by `org:local-recorder`. A provider signature would
be needed to establish that Firecrawl asserts the response, and none exists. `EVIDENCE-KINDS.md` §2
explains what it would take and why it is not a code problem on our side.

## 2. The pin installs an older verifier than the repository

`LIMITATIONS.md` in `examples/firecrawl-evaluation/` already says this, and it is repeated here
because it is the first thing to trip over: `nti-conformance==0.5.1` is on PyPI, and the wheel does
not match the repository tag `v0.5.1` — the tag carries the layered-verdict rewrite, the wheel does
not. The wheel also lacks `--expected-payload-hash`. If you install from PyPI to follow these
steps, you are testing an older verifier than the one this repository builds.

## 3. The TypeScript verifier is not on npm

`nti-verify` is not published. The tarball path is tested; the upload is not done. A JavaScript
consumer has to build from source (`npm ci && npm run build` in `packages/nti-verify-ts`).

## 4. Content truth is out of scope

A receipt binds bytes. A wrong page binds just as well as a right one. Nothing here says the
markdown is accurate, current, or about the URL it claims.

## 5. Completeness is one signer's completeness

"2 requested, 2 returned" means complete against the request list one signer signed. It says nothing
across crawls, across signers, or about URLs nobody asked for.

## 6. No production integration, no endorsement

Firecrawl has not integrated NTI, has not signed evidence with its own key, and has not been asked
for an endorsement. The bundle proves a recorder worked on 2026-12-24; it does not prove a product
works.

## 7. The 404 finding is about a client-visible behaviour, not a defect claim

`success: true` with `metadata.statusCode: 404` is recorded, not adjudicated. Whether that is a bug
in Firecrawl, a documented choice, or something else is theirs to say. We have not characterised it
beyond the observation.
