# Run it

Prerequisites: Python 3.9+ and the repository virtual environment. No Firecrawl account, no API key,
no network for the verification steps. The recorded run is committed, so nothing needs re-fetching.

```console
$ cd /path/to/Neutral-Trust-Infrastructure
$ FC=examples/firecrawl-evaluation

# 1. The tests that carry the guards
$ .venv/bin/python -m pytest $FC -q
# expected: 49 passed

# 2. Verify the recorded live bundle
$ .venv/bin/python $FC/verify_bundle.py --bundle $FC/live-run-20261224
# expected: verdict PASS (exit 0)

# 3. Verify the synthetic bundle, which includes a committed failure
$ .venv/bin/python $FC/verify_bundle.py --bundle $FC/sample-bundle
# expected: verdict PASS (exit 0); one URL has no receipt because it 404'd

# 4. Break something and watch it fail
#    Follow examples/firecrawl-evaluation/VERIFICATION.md §4 — it rewrites the manifest,
#    tampers with a page, borrows another party's identity, and revokes a key.
```

## Optional: recording a fresh run

`record_firecrawl.py` will call `https://api.firecrawl.dev/v2/scrape` for real. That needs network.
It works without an API key for the reserved domains used here, and it writes a new bundle. Do this
only if you want a fresh observation; the committed bundle already contains the observation this
package refers to.

## What each command answers

| Command | Question it answers |
| :--- | :--- |
| `pytest` | do the guards that must fail still fail? |
| `verify_bundle` on the live bundle | is the record of the 2026-12-24 run intact, complete and attributable? |
| `verify_bundle` on the sample bundle | does the same hold for a deliberately awkward synthetic bundle? |
| `VERIFICATION.md` §4 | does the verifier refuse what it should refuse? |
