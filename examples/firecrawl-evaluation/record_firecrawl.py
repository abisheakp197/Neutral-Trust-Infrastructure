#!/usr/bin/env python3
"""Record a Firecrawl scrape call as an NTI bundle.

    export FIRECRAWL_API_KEY=fc-...
    python record_firecrawl.py --url https://example.com/docs --out /tmp/run

    # against a local server that speaks the same routes, no key needed:
    python record_firecrawl.py --url https://example.com/docs \\
        --base-url http://127.0.0.1:8099 --out /tmp/run

One `POST /v2/scrape` per URL. The receipt commits the response body exactly as
it arrived, so the evidence covers the endpoint's bytes rather than a subset this
script chose. URLs that fail are committed as failures in the crawl commitment,
which is what makes a missing page visible.

The signer is this recorder, running on the caller's side. It is not Firecrawl
and the receipts do not speak for Firecrawl: a provider-signed receipt would need
Firecrawl to sign, and nothing here does that.

Running this against the live API has not been done in this repository; there is
no key here. The route shape is exercised against a local server in
`test_firecrawl_evaluation.py`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from ube_foundation import PqcKeyPair

import make_bundle

HERE = Path(__file__).resolve().parent
DEFAULT_BASE_URL = "https://api.firecrawl.dev"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
SIGNER_ID = "org:local-recorder"
SOURCE_ID = "caller:firecrawl-recorder"
SOURCE_VERSION = "firecrawl-recorder/1"
CAPABILITY_ID = "firecrawl:scrape"
TOOL = "firecrawl_scrape"


def is_local(base_url: str) -> bool:
    return (urlparse(base_url).hostname or "") in LOCAL_HOSTS


def scrape(*, base_url: str, url: str, api_key: str | None, formats: list[str], timeout: float) -> tuple[dict | None, str | None]:
    """One scrape call. Returns (response body, None) or (None, error)."""
    payload = json.dumps({"url": url, "formats": formats}).encode()
    headers = {"content-type": "application/json", "accept": "application/json"}
    if api_key:
        headers["authorization"] = f"Bearer {api_key}"
    request = Request(f"{base_url.rstrip('/')}/v2/scrape", data=payload, headers=headers, method="POST")
    try:
        with urlopen(request, timeout=timeout) as answer:
            raw = answer.read()
            status = answer.status
    except HTTPError as error:
        raw = error.read()
        status = error.code
    except URLError as error:
        return None, f"transport error: {error.reason}"

    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, f"HTTP {status}, body was not JSON ({len(raw)} bytes)"

    if not isinstance(body, dict):
        return None, f"HTTP {status}, body was not a JSON object"
    if body.get("success") is False:
        return None, str(body.get("error") or f"HTTP {status}")
    if status >= 400:
        return None, str(body.get("error") or f"HTTP {status}")
    return body, None


def scrape_id_of(body: dict, url: str) -> str:
    """The endpoint's own identifier if it gives one, otherwise a digest of the URL.

    A synthesised identifier is labelled as such in the commitment so a reader is
    not left thinking it came from the service.
    """
    data = body.get("data") if isinstance(body.get("data"), dict) else body
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    for candidate in (metadata.get("scrapeId"), data.get("scrapeId"), data.get("id")):
        if isinstance(candidate, str) and candidate:
            return candidate
    return "scr_" + hashlib.sha256(url.encode()).hexdigest()[:16]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", action="append", required=True, help="repeat for several pages")
    parser.add_argument("--out", required=True)
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--format", action="append", default=None, help="default: markdown")
    parser.add_argument("--signer-id", default=SIGNER_ID)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--force", action="store_true", help="overwrite the output directory")
    args = parser.parse_args(argv)

    out = Path(args.out).resolve()
    if out.exists() and any(out.iterdir()):
        if not args.force:
            print(f"{out} is not empty; pass --force to replace it", file=sys.stderr)
            return 64

    api_key = os.environ.get("FIRECRAWL_API_KEY")
    if not api_key and not is_local(args.base_url):
        print(
            f"no FIRECRAWL_API_KEY set, and {args.base_url} is not a local server. "
            "Refusing to call a remote endpoint without a key.",
            file=sys.stderr,
        )
        return 64

    formats = args.format or ["markdown"]
    crawl_id = "crawl_" + uuid.uuid4().hex[:12]
    pages: list[dict] = []
    failed: list[dict] = []

    for url in args.url:
        body, error = scrape(
            base_url=args.base_url, url=url, api_key=api_key, formats=formats, timeout=args.timeout
        )
        if error is not None:
            failed.append({"url": url, "scrape_id": scrape_id_of({}, url), "error": error})
            print(f"  failed  {url}: {error}")
            continue
        pages.append({"url": url, "scrape_id": scrape_id_of(body, url), "response": body})
        print(f"  returned {url} ({len(json.dumps(body))} bytes)")

    if not pages:
        print("no page was returned; nothing to sign", file=sys.stderr)
        return 1

    manifest = make_bundle.write_bundle(
        out,
        crawl_id=crawl_id,
        pages=pages,
        failed=failed,
        key=PqcKeyPair(),
        now=datetime.now(timezone.utc).replace(microsecond=0),
        signer_id=args.signer_id,
        actor=f"agent:firecrawl-recorder@{args.signer_id}",
        source_id=SOURCE_ID,
        source_version=SOURCE_VERSION,
        log_id=f"log:firecrawl-recorder:{crawl_id}",
        capability_id=CAPABILITY_ID,
        tool=TOOL,
        upstream={"service": "firecrawl", "api": "v2/scrape", "base_url": args.base_url},
        variant=False,
    )
    print(f"wrote {out}")
    print(f"  receipts      : {len(manifest['receipts'])} page receipts + 1 crawl commitment")
    print(f"  commitment    : {manifest['commitment']['counts']}")
    print(f"  signer        : {manifest['signer']['signer_id']}")
    print(f"  verify        : python verify_bundle.py --bundle {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
