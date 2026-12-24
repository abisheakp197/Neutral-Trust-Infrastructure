# The workflow being proposed

Three actors, one bundle. The point of separating them is that each check needs
someone who could be wrong, and a check where one party grades its own work is not
a check.

```
  requester                recorder                   provider
  ─────────                ────────                   ────────
  signs the URL list  ──►  calls the API  ──────────►  serves the response
                           stores the bytes            (would sign, if it ran
                           signs a receipt per page     the recorder itself)
                           signs a crawl commitment
                                    │
                                    ▼
                             ┌──────────────┐
                             │    bundle    │  pages, receipts, request list,
                             │              │  commitment, key manifest
                             └──────────────┘
                                    │
                                    ▼
                               verifier
                    (checks five things, none of them
                     by asking the recorder's opinion)
```

## Step by step

1. **The requester writes down what it wants.** `request-list.json` names the
   URLs, and a receipt signed with the *requester's* key commits it. This is the
   only document that can disagree with the recorder's account of the same set.

2. **The recorder fetches and records.** For each URL: the response body verbatim,
   a receipt committing the canonical form of that body, and the scrape identifier
   the endpoint returned. For each failure: an entry with its error and no receipt.

3. **The recorder commits the request set.** `crawl-commitment.json` lists every
   URL with its outcome, the digest of each response and the hash of each receipt
   file. One ordinary receipt commits the whole document, which is why no new
   protocol surface was needed.

4. **A key distributor publishes the keys.** `keys.json` binds each key identifier
   to an identity, a status and a validity window, signed by a root key. This is
   what stops `signer_id` from being a string anyone can type.

5. **The verifier checks five things.** File hashes (convenience), receipt
   signatures and digests (cryptography), completeness (the signed commitment),
   the request set (the requester's signature), and the keys (the manifest).

The verifier trusts exactly one thing it did not check: the root key. If it comes
from the bundle, the verdict says `trust anchor bundle-local` and prints a warning;
if it comes from `--root-key`, the verdict says `pinned`.

## Why the caller records, rather than the provider

Because it needs nothing from the provider. A caller-side receipt answers "this is
what I received, and here is a signature proving I received it", which is the
question in most disputes: *the page your crawler gave me does not say what the
page said*. It does not answer *prove what you served*, and the package does not
pretend it does.

The provider-signed variant is implemented — `record_firecrawl.py --signer-key
provider.json --signer-id org:provider` — and verified: the manifest binds the
identity to the key, so a caller cannot sign with its own key and claim the
provider's name. What is missing is a provider willing to hold a key. That is an
organisational step, not a code one.

## What adoption would look like, in stages

**Stage 0 — today.** A client records its own retrievals and can prove them later
to a third party, offline. No provider involvement, no key from anyone else.

**Stage 1 — a provider publishes a key manifest.** Nothing is signed by the
provider yet; the manifest exists so that when it does sign, a reader can tell
which key speaks for it. This is the cheapest useful step, and it is the one that
makes the next one possible.

**Stage 2 — the provider runs the recorder.** Same code, `--signer-key` instead of
a fresh key. Every receipt now says "the service observed this", and the
`signer_id` in it is checkable against the manifest rather than self-declared.

**Stage 3 — the provider commits its own request set.** The commitment becomes the
provider's account of what it was asked for, countersigned by the requester.
Completeness then survives the provider being the party under suspicion.

None of these stages needs a standards body, and none of them changes what the
provider serves. That is deliberate: the barrier to entry is a key and a script.

## Where the evidence stops

* A receipt binds bytes. It cannot make them true.
* Completeness is relative to a request set somebody signed. Without a requester
  signature it is the recorder's word — reported as `NOT CLAIMED` or
  `SELF-DECLARED`, never as established.
* Revocation lives in the manifest, and a verifier with no network reads the
  manifest it was given. A revoked key fails when the manifest says so, not when
  the world says so.
* Neither bundle here is provider-signed. `live-run-20261224` is a real recording
  of real responses, signed by this repository, and its `manifest.json` says
  exactly that.

`LIMITATIONS.md` is the full list. `VERIFICATION.md` is how to check every claim
above in about twelve minutes.
