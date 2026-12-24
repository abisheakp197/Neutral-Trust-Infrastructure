#!/usr/bin/env python3
"""Generate the synthetic evaluation bundle.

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
    "Two caller-signed receipts over two synthetic scrape responses, plus the "
    "responses they commit to and the public key that verifies them."
)
WHAT_THIS_IS_NOT = (
    "Not Firecrawl output. Not a statement that Firecrawl produces, supports or "
    "has evaluated these receipts. The signature proves the harness signed this "
    "content; it does not prove the content is true or complete, nor that any "
    "crawler retrieved it."
)


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_receipt(
    *,
    response: dict,
    scrape_id: str,
    url: str,
    key: PqcKeyPair,
    now: datetime,
    source_version: str | None = SOURCE_VERSION,
) -> dict:
    """One nti.receipt.pq/4 body under profile nti.wimse.interop/2.

    `source_version=None` omits the provenance member on purpose: the authority
    layer then cannot adjudicate the status read, which is the INCONCLUSIVE case
    in VERIFICATION.md. It is a validly signed receipt with missing provenance,
    not a tampered one.
    """
    payload_hash = sha256_hex(canonical_bytes({"tool": TOOL, "url": url}))
    response_digest = sha256_hex(canonical_bytes(response))

    action = {
        "actor": ACTOR,
        "capability_id": CAPABILITY_ID,
        "capability_token_ref": f"grant:{CAPABILITY_ID}",
        "payload_hash": payload_hash,
    }
    observation = {
        "arrivals": 1,
        "attempt_id": scrape_id,
        "log_id": LOG_ID,
        "observation_id": f"obs-{scrape_id}",
        "observed_through": iso(now),
        "reason_code": "executed",
        "receipt_id": scrape_id,
        "recorded_at": iso(now),
        "response_digest": response_digest,
        "revoked_at": None,
        "source_id": SOURCE_ID,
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
        sha256_hex(canonical_bytes({"receipt_id": scrape_id, "issued_at": issued_at})),
        sha256_hex(canonical_bytes({"signing_key_id": signing_key_id})),
    ]
    body = {
        "schema": SCHEMA,
        "profile": PROFILE,
        "receipt_id": scrape_id,
        "issued_at": issued_at,
        "action": action,
        "decision": "Allow",
        "receiver_observation": observation,
        "merkle_root": merkle_root(slots),
        "signer_id": SIGNER_ID,
        "signing_key_id": signing_key_id,
    }
    body["signature"] = {"alg": "ML-DSA-87", "value": key.sign(canonical_bytes(body))}
    return body


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _role(relative: Path) -> str:
    head = relative.parts[0]
    return {
        "pages": "response",
        "receipts": "receipt",
        "variants": "variant-receipt",
    }.get(head, "public-key")


def generate(out: Path) -> dict:
    key = PqcKeyPair()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    (out / "pages").mkdir(parents=True, exist_ok=True)
    (out / "receipts").mkdir(parents=True, exist_ok=True)
    (out / "issuer-public-key.hex").write_text(key.public_key_hex() + "\n")

    receipts = []
    for index, page in enumerate(PAGES, start=1):
        response = {
            "url": page["url"],
            "status": page["status"],
            "markdown": page["markdown"],
            "scrape_id": page["scrape_id"],
        }
        page_path = out / "pages" / f"page-{index}.json"
        write_json(page_path, response)

        receipt = build_receipt(
            response=response,
            scrape_id=page["scrape_id"],
            url=page["url"],
            key=key,
            now=now,
        )
        receipt_path = out / "receipts" / f"{page['scrape_id']}.json"
        write_json(receipt_path, receipt)
        receipts.append(
            {
                "path": str(receipt_path.relative_to(out)),
                "scrape_id": page["scrape_id"],
                "url": page["url"],
                "receipt_id": receipt["receipt_id"],
                "page": str(page_path.relative_to(out)),
                "response_digest": receipt["receiver_observation"]["response_digest"],
            }
        )

    variant = build_receipt(
        response={
            "url": PAGES[0]["url"],
            "status": PAGES[0]["status"],
            "markdown": PAGES[0]["markdown"],
            "scrape_id": PAGES[0]["scrape_id"],
        },
        scrape_id="scr_eval_0001_no_provenance",
        url=PAGES[0]["url"],
        key=key,
        now=now,
        source_version=None,
    )
    write_json(out / "variants" / "no-provenance-receipt.json", variant)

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
        "bundle_format": "nti.firecrawl-evaluation-bundle/1",
        "data_origin": "synthetic",
        "generated_by": "examples/firecrawl-evaluation/make_bundle.py",
        "created_at": iso(now),
        "signer": {
            "signer_id": SIGNER_ID,
            "signing_key_id": key_id(bytes.fromhex(key.public_key_hex())),
        },
        "receipt_schema": SCHEMA,
        "receipt_profile": PROFILE,
        "crawl": {"crawl_id": CRAWL_ID, "requested": len(PAGES) + len(FAILED)},
        "receipts": receipts,
        "failed_pages": FAILED,
        "files": files,
        "what_this_is": WHAT_THIS_IS,
        "what_this_is_not": WHAT_THIS_IS_NOT,
    }
    write_json(out / "manifest.json", manifest)
    return manifest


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
    print(f"  receipts      : {len(manifest['receipts'])}")
    print(f"  failed pages  : {len(manifest['failed_pages'])} (no receipt, recorded in the manifest)")
    print("  variant       : variants/no-provenance-receipt.json (expected INCONCLUSIVE)")
    print(f"  signer        : {manifest['signer']['signer_id']}")
    print(f"  signing key id: {manifest['signer']['signing_key_id']}")
    print("  next          : python verify_bundle.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
