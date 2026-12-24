#!/usr/bin/env python3
"""Generate the synthetic evaluation bundle, and the writer the recorder reuses.

    python make_bundle.py                    # writes ./sample-bundle
    python make_bundle.py --out /tmp/b       # writes somewhere else
    python make_bundle.py --force            # overwrite an existing directory

Signing needs `ube-foundation` (ML-DSA-87) and `nti-conformance`. Verification
does not: the receiving side needs `nti-conformance` alone, which is the point
of VERIFICATION.md.

The bundle is synthetic. The pages, the URLs and the failure are invented; no
part of it came from Firecrawl. Every identifier in the receipts names the
harness in this directory, never Firecrawl, so that a reader cannot mistake a
caller-signed receipt for a provider-attested one.

`write_bundle` is shared with `record_firecrawl.py`, so a bundle recorded from a
real endpoint has exactly the layout the verifier already checks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from nti_conformance.canonical import canonical_bytes, key_id, merkle_root, sha256_hex
from ube_foundation import PqcKeyPair

HERE = Path(__file__).resolve().parent

SCHEMA = "nti.receipt.pq/4"
PROFILE = "nti.wimse.interop/2"
COMMITMENT_DOCUMENT = "nti.crawl-commitment/1"
SIGNER_ID = "org:nti-evaluation"
ACTOR = "agent:evaluation-harness@org:nti-evaluation"
SOURCE_ID = "caller:nti-evaluation-harness"
SOURCE_VERSION = "nti-evaluation-harness/1"
LOG_ID = "log:nti-evaluation:synthetic"
CAPABILITY_ID = "eval:scrape"
TOOL = "scrape"
CRAWL_ID = "crawl_eval_0001"

PAGES = [
    {
        "scrape_id": "scr_eval_0001_install",
        "url": "https://docs.example.test/guide/install",
        "status": 200,
        "markdown": "# Install\n\nRun `pip install example-sdk`, then set `EXAMPLE_TOKEN`.\n",
    },
    {
        "scrape_id": "scr_eval_0001_configure",
        "url": "https://docs.example.test/guide/configure",
        "status": 200,
        "markdown": "# Configure\n\nSet `retry_limit` to 3 in `config.toml`.\n",
    },
]

FAILED = [
    {
        "scrape_id": "scr_eval_0001_broken",
        "url": "https://docs.example.test/guide/broken",
        "error": "404 Not Found",
    },
]

WHAT_THIS_IS = (
    "Two caller-signed receipts over two synthetic scrape responses, a signed "
    "crawl commitment covering every requested URL, the responses they commit "
    "to, and the public key that verifies them."
)
WHAT_THIS_IS_NOT = (
    "Not Firecrawl output. Not a statement that Firecrawl produces, supports or "
    "has evaluated these receipts. The signature proves the harness signed this "
    "content; it does not prove the content is true, nor that any crawler "
    "retrieved it."
)
RECORDED_WHAT_THIS_IS = (
    "Caller-signed receipts over responses this recorder received from an "
    "endpoint, plus a signed crawl commitment naming every URL it asked for."
)
RECORDED_WHAT_THIS_IS_NOT = (
    "Not provider-signed. The recorder on the caller's side signed these "
    "receipts, not the service that answered, so they establish what this client "
    "received and nothing about what the service attests. They do not prove the "
    "content is true or that the endpoint serves the same bytes to anyone else."
)


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_receipt(
    *,
    response: dict,
    receipt_id: str,
    attempt_id: str,
    url: str,
    key: PqcKeyPair,
    now: datetime,
    signer_id: str = SIGNER_ID,
    actor: str = ACTOR,
    source_id: str = SOURCE_ID,
    source_version: str | None = SOURCE_VERSION,
    log_id: str = LOG_ID,
    capability_id: str = CAPABILITY_ID,
    tool: str = TOOL,
) -> dict:
    """One nti.receipt.pq/4 body under profile nti.wimse.interop/2.

    `source_version=None` omits the provenance member on purpose: the authority
    layer then cannot adjudicate the status read, which is the INCONCLUSIVE case
    in VERIFICATION.md. It is a validly signed receipt with missing provenance,
    not a tampered one.
    """
    payload_hash = sha256_hex(canonical_bytes({"tool": tool, "url": url}))
    response_digest = sha256_hex(canonical_bytes(response))

    action = {
        "actor": actor,
        "capability_id": capability_id,
        "capability_token_ref": f"grant:{capability_id}",
        "payload_hash": payload_hash,
    }
    observation = {
        "arrivals": 1,
        "attempt_id": attempt_id,
        "log_id": log_id,
        "observation_id": f"obs-{attempt_id}",
        "observed_through": iso(now),
        "reason_code": "executed",
        "receipt_id": receipt_id,
        "recorded_at": iso(now),
        "response_digest": response_digest,
        "revoked_at": None,
        "source_id": source_id,
        "submission_sealed": True,
    }
    if source_version is not None:
        observation["source_version"] = source_version

    issued_at = iso(now + timedelta(seconds=1))
    signing_key_id = key_id(bytes.fromhex(key.public_key_hex()))
    slots = [
        sha256_hex(canonical_bytes(action)),
        sha256_hex(canonical_bytes({"decision": "Allow"})),
        sha256_hex(canonical_bytes(observation)),
        sha256_hex(canonical_bytes({"receipt_id": receipt_id, "issued_at": issued_at})),
        sha256_hex(canonical_bytes({"signing_key_id": signing_key_id})),
    ]
    body = {
        "schema": SCHEMA,
        "profile": PROFILE,
        "receipt_id": receipt_id,
        "issued_at": issued_at,
        "action": action,
        "decision": "Allow",
        "receiver_observation": observation,
        "merkle_root": merkle_root(slots),
        "signer_id": signer_id,
        "signing_key_id": signing_key_id,
    }
    body["signature"] = {"alg": "ML-DSA-87", "value": key.sign(canonical_bytes(body))}
    return body


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def build_commitment(
    *, crawl_id: str, entries: list[dict], now: datetime, upstream: dict | None
) -> dict:
    """The document one receipt commits to: every requested URL and its outcome.

    A receipt on its own says what came back, never what was asked for, so a
    missing page leaves no trace. This document is the request set, and the
    receipt over it makes the set impossible to shrink after the fact.
    """
    document = {
        "document": COMMITMENT_DOCUMENT,
        "crawl_id": crawl_id,
        "created_at": iso(now),
        "requested": entries,
        "counts": {
            "requested": len(entries),
            "returned": sum(1 for entry in entries if entry["outcome"] == "returned"),
            "failed": sum(1 for entry in entries if entry["outcome"] == "failed"),
        },
    }
    if upstream is not None:
        document["upstream"] = upstream
    return document


def write_bundle(
    out: Path,
    *,
    crawl_id: str,
    pages: list[dict],
    failed: list[dict],
    key: PqcKeyPair,
    now: datetime | None = None,
    signer_id: str = SIGNER_ID,
    actor: str = ACTOR,
    source_id: str = SOURCE_ID,
    source_version: str | None = SOURCE_VERSION,
    log_id: str = LOG_ID,
    capability_id: str = CAPABILITY_ID,
    tool: str = TOOL,
    upstream: dict | None = None,
    variant: bool = True,
) -> dict:
    """Write pages, per-page receipts, a signed commitment and a manifest."""
    now = now or datetime.now(timezone.utc).replace(microsecond=0)
    (out / "pages").mkdir(parents=True, exist_ok=True)
    (out / "receipts").mkdir(parents=True, exist_ok=True)
    (out / "issuer-public-key.hex").write_text(key.public_key_hex() + "\n")

    identity = {
        "signer_id": signer_id,
        "actor": actor,
        "source_id": source_id,
        "source_version": source_version,
        "log_id": log_id,
        "capability_id": capability_id,
        "tool": tool,
    }

    entries: list[dict] = []
    for index, page in enumerate(pages, start=1):
        # `response` lets a recorder commit the endpoint's bytes verbatim instead
        # of a subset this file picked.
        response = page.get("response") or {
            "url": page["url"],
            "status": page.get("status", 200),
            "markdown": page.get("markdown", ""),
            "scrape_id": page["scrape_id"],
        }
        page_path = out / "pages" / f"page-{index}.json"
        write_json(page_path, response)

        receipt = build_receipt(
            response=response,
            receipt_id=page["scrape_id"],
            attempt_id=page["scrape_id"],
            url=page["url"],
            key=key,
            now=now,
            **identity,
        )
        receipt_path = out / "receipts" / f"{page['scrape_id']}.json"
        write_json(receipt_path, receipt)
        entries.append(
            {
                "url": page["url"],
                "scrape_id": page["scrape_id"],
                "outcome": "returned",
                "response_digest": receipt["receiver_observation"]["response_digest"],
                "receipt_id": receipt["receipt_id"],
                "receipt_sha256": sha256_file(receipt_path),
                "page": str(page_path.relative_to(out)),
                "receipt": str(receipt_path.relative_to(out)),
            }
        )

    for item in failed:
        entries.append(
            {
                "url": item["url"],
                "scrape_id": item["scrape_id"],
                "outcome": "failed",
                "error": item.get("error", "unknown"),
            }
        )

    entries.sort(key=lambda entry: entry["url"])

    commitment = build_commitment(crawl_id=crawl_id, entries=entries, now=now, upstream=upstream)
    commitment_path = out / "crawl-commitment.json"
    write_json(commitment_path, commitment)
    commitment_receipt = build_receipt(
        response=commitment,
        receipt_id=crawl_id,
        attempt_id=crawl_id,
        url=f"crawl:{crawl_id}",
        key=key,
        now=now,
        **identity,
    )
    commitment_receipt_path = out / "receipts" / "crawl-commitment.json"
    write_json(commitment_receipt_path, commitment_receipt)

    if variant:
        variant_receipt = build_receipt(
            response={
                "url": pages[0]["url"],
                "status": pages[0].get("status", 200),
                "markdown": pages[0].get("markdown", ""),
                "scrape_id": pages[0]["scrape_id"],
            },
            receipt_id="scr_eval_0001_no_provenance",
            attempt_id="scr_eval_0001_no_provenance",
            url=pages[0]["url"],
            key=key,
            now=now,
            **{**identity, "source_version": None},
        )
        write_json(out / "variants" / "no-provenance-receipt.json", variant_receipt)

    files = [
        {
            "path": str(path.relative_to(out)),
            "sha256": sha256_file(path),
            "role": _role(path.relative_to(out)),
        }
        for path in sorted(out.rglob("*"))
        if path.is_file() and path.name != "manifest.json"
    ]

    manifest = {
        "bundle_format": "nti.firecrawl-evaluation-bundle/2",
        "data_origin": "synthetic" if upstream is None else "recorded",
        "generated_by": "examples/firecrawl-evaluation/make_bundle.py",
        "created_at": iso(now),
        "signer": {
            "signer_id": signer_id,
            "signing_key_id": key_id(bytes.fromhex(key.public_key_hex())),
        },
        "receipt_schema": SCHEMA,
        "receipt_profile": PROFILE,
        "crawl": {"crawl_id": crawl_id, "requested": len(entries)},
        "upstream": upstream,
        "commitment": {
            "document": str(commitment_path.relative_to(out)),
            "document_sha256": sha256_file(commitment_path),
            "receipt": str(commitment_receipt_path.relative_to(out)),
            "receipt_id": crawl_id,
            "counts": commitment["counts"],
        },
        "receipts": [
            {
                "path": entry["receipt"],
                "scrape_id": entry["scrape_id"],
                "url": entry["url"],
                "receipt_id": entry["receipt_id"],
                "page": entry["page"],
                "response_digest": entry["response_digest"],
            }
            for entry in entries
            if entry["outcome"] == "returned"
        ],
        "failed_pages": [entry for entry in entries if entry["outcome"] == "failed"],
        "files": files,
        "what_this_is": WHAT_THIS_IS if upstream is None else RECORDED_WHAT_THIS_IS,
        "what_this_is_not": WHAT_THIS_IS_NOT if upstream is None else RECORDED_WHAT_THIS_IS_NOT,
    }
    write_json(out / "manifest.json", manifest)
    return manifest


def _role(relative: Path) -> str:
    if relative.name == "crawl-commitment.json":
        return "commitment" if len(relative.parts) == 1 else "commitment-receipt"
    head = relative.parts[0]
    return {
        "pages": "response",
        "receipts": "receipt",
        "variants": "variant-receipt",
    }.get(head, "public-key")


def generate(out: Path) -> dict:
    return write_bundle(
        out,
        crawl_id=CRAWL_ID,
        pages=PAGES,
        failed=FAILED,
        key=PqcKeyPair(),
        now=datetime.now(timezone.utc).replace(microsecond=0),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(HERE / "sample-bundle"))
    parser.add_argument("--force", action="store_true", help="overwrite the output directory")
    args = parser.parse_args(argv)

    out = Path(args.out).resolve()
    if out.exists():
        if not args.force:
            print(f"{out} exists; pass --force to replace it", file=sys.stderr)
            return 64
        shutil.rmtree(out)

    manifest = generate(out)
    print(f"wrote {out}")
    print(f"  receipts      : {len(manifest['receipts'])} page receipts + 1 crawl commitment")
    print(f"  failed pages  : {len(manifest['failed_pages'])} (no receipt, committed as failed)")
    print(f"  commitment    : {manifest['commitment']['counts']}")
    print("  variant       : variants/no-provenance-receipt.json (expected INCONCLUSIVE)")
    print(f"  signer        : {manifest['signer']['signer_id']}")
    print(f"  signing key id: {manifest['signer']['signing_key_id']}")
    print("  next          : python verify_bundle.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
