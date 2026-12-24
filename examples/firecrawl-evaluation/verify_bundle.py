#!/usr/bin/env python3
"""Verify the evaluation bundle from the receiving side.

    python verify_bundle.py                        # sample-bundle in this directory
    python verify_bundle.py --bundle /tmp/b --json

Two questions, answered separately:

1. Do the files still hash to what the manifest recorded? This is the harness's
   own check, not part of the protocol: the manifest is an unsigned index, so it
   can tell you a file changed, not that the set of files is complete.
2. Does each receipt verify? This is delegated to `nti-conformance`, a verifier
   the signer did not write. This script never checks a signature itself.

Exit codes follow the verifier: 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 64 usage.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

from nti_conformance.canonical import canonical_bytes, sha256_hex

HERE = Path(__file__).resolve().parent
PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
SEVERITY = {PASS: 0, INCONCLUSIVE: 1, FAIL: 2}
EXIT = {PASS: 0, FAIL: 1, INCONCLUSIVE: 2}


def verifier_command() -> list[str]:
    found = shutil.which("nti-conformance")
    return [found] if found else [sys.executable, "-m", "nti_conformance.cli"]


def verify_receipt(receipt: Path, public_key: Path) -> tuple[int, dict]:
    try:
        proc = subprocess.run(
            [*verifier_command(), "--receipt", str(receipt), "--public-key", str(public_key), "--json"],
            capture_output=True,
            text=True,
        )
    except OSError as error:
        return 2, {"error": f"could not run the verifier: {error}"}
    try:
        return proc.returncode, json.loads(proc.stdout)
    except json.JSONDecodeError:
        # A verifier that cannot run must not read as a clean verdict.
        return 2, {"error": (proc.stdout + proc.stderr).strip()[-400:] or "the verifier produced no output"}


def check_files(bundle: Path, manifest: dict) -> tuple[str, list[str]]:
    problems = []
    for entry in manifest.get("files", []):
        path = bundle / entry["path"]
        if not path.is_file():
            problems.append(f"{entry['path']}: missing")
            continue
        import hashlib

        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != entry["sha256"]:
            problems.append(f"{entry['path']}: sha256 {actual[:16]}… recorded {entry['sha256'][:16]}…")
    return (FAIL if problems else PASS), problems


def check_page_digest(bundle: Path, entry: dict) -> tuple[str, str]:
    """Does the response file still hash to the digest inside the receipt?

    This is the only link between a receipt and a page. The protocol commits the
    digest; comparing the file to it is this harness's job.
    """
    page = bundle / entry["page"]
    receipt = json.loads((bundle / entry["path"]).read_text())
    if not page.is_file():
        return INCONCLUSIVE, "page file is missing"
    actual = sha256_hex(canonical_bytes(json.loads(page.read_text())))
    recorded = (receipt.get("receiver_observation") or {}).get("response_digest")
    if recorded is None:
        return INCONCLUSIVE, "receipt carries no response_digest"
    if actual != recorded:
        return FAIL, f"page digests to {actual[:16]}…, receipt commits {recorded[:16]}…"
    return PASS, f"digest matches {recorded[:16]}…"


def run(bundle: Path, include_variant: bool) -> tuple[str, dict]:
    manifest = json.loads((bundle / "manifest.json").read_text())
    public_key = bundle / "issuer-public-key.hex"

    file_verdict, file_problems = check_files(bundle, manifest)

    rows = []
    verdict = file_verdict
    for entry in manifest.get("receipts", []):
        digest_verdict, digest_detail = check_page_digest(bundle, entry)
        code, payload = verify_receipt(bundle / entry["path"], public_key)
        receipt_verdict = payload.get("final_verdict") or INCONCLUSIVE
        verdict = max(verdict, digest_verdict, receipt_verdict, key=SEVERITY.get)
        rows.append(
            {
                "scrape_id": entry["scrape_id"],
                "url": entry["url"],
                "file": digest_verdict,
                "digest": digest_detail,
                "receipt": receipt_verdict,
                "integrity": payload.get("integrity_verdict"),
                "authority": payload.get("authority_verdict"),
                "exit_code": code,
                "detail": (
                    [payload["error"]] if payload.get("error")
                    else (payload.get("failures") or payload.get("undecidable") or [])[:2]
                ),
            }
        )

    variant = None
    if include_variant:
        path = bundle / "variants" / "no-provenance-receipt.json"
        if path.is_file():
            code, payload = verify_receipt(path, public_key)
            variant = {
                "receipt": payload.get("final_verdict"),
                "integrity": payload.get("integrity_verdict"),
                "authority": payload.get("authority_verdict"),
                "exit_code": code,
                "detail": (
                    [payload["error"]] if payload.get("error")
                    else (payload.get("undecidable") or [])[:2]
                ),
            }

    result = {
        "bundle": str(bundle),
        "data_origin": manifest.get("data_origin"),
        "files": {"verdict": file_verdict, "checked": len(manifest.get("files", [])), "problems": file_problems},
        "receipts": rows,
        "failed_pages": manifest.get("failed_pages", []),
        "variant": variant,
        "verdict": verdict,
        "exit_code": EXIT[verdict],
        "what_this_is_not": manifest.get("what_this_is_not"),
    }
    return verdict, result


def report(result: dict) -> None:
    print(f"bundle      : {result['bundle']}")
    print(f"data origin : {result['data_origin']} (invented by the harness; not Firecrawl output)")
    files = result["files"]
    print(f"file hashes : {files['verdict']} ({files['checked']} files)")
    for problem in files["problems"]:
        print(f"              {problem}")
    print(f"receipts    : {len(result['receipts'])}")
    for row in result["receipts"]:
        print(f"  {row['scrape_id']:<28} digest {row['file']:<6} receipt {row['receipt']:<12} "
              f"(integrity {row['integrity']}, authority {row['authority']}, exit {row['exit_code']})")
        if row["receipt"] != PASS:
            for line in row["detail"]:
                print(f"      {line}")
    for page in result["failed_pages"]:
        print(f"  {page['scrape_id']:<28} no receipt: {page['error']} recorded in the manifest")
    if result["variant"]:
        variant = result["variant"]
        print(f"negative control (not in the verdict): {variant['receipt']} "
              f"(integrity {variant['integrity']}, authority {variant['authority']}, exit {variant['exit_code']})")
        for line in variant["detail"]:
            print(f"      {line}")
    print(f"verdict     : {result['verdict']} (exit {result['exit_code']})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bundle", default=str(HERE / "sample-bundle"))
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--variant", action="store_true", help="also check the no-provenance control")
    args = parser.parse_args(argv)

    bundle = Path(args.bundle).resolve()
    if not (bundle / "manifest.json").is_file():
        print(f"{bundle} has no manifest.json", file=sys.stderr)
        return 64

    verdict, result = run(bundle, args.variant)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        report(result)
    return result["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
