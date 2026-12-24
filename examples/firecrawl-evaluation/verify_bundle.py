#!/usr/bin/env python3
"""Verify the evaluation bundle from the receiving side.

    python verify_bundle.py                        # sample-bundle in this directory
    python verify_bundle.py --bundle /tmp/b --json

Three questions, answered separately:

1. Do the files still hash to what the manifest recorded? The harness's own
   check: the manifest is an unsigned index, so it can tell you a file changed,
   not that the set of files is complete.
2. Does each receipt verify? Delegated to `nti-conformance`, a verifier the
   signer did not write. This script never checks a signature itself.
3. Is the bundle complete? Answered from the signed crawl commitment, which
   names every requested URL and its outcome. A dropped page fails here even if
   the manifest was rewritten to match, because the commitment is signed.

Exit codes follow the verifier: 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 64 usage.
"""
from __future__ import annotations

import argparse
import hashlib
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
COMMITMENT_DOCUMENT = "nti.crawl-commitment/1"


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


def detail_of(payload: dict) -> list[str]:
    if payload.get("error"):
        return [payload["error"]]
    return (payload.get("failures") or payload.get("undecidable") or [])[:2]


def check_files(bundle: Path, manifest: dict) -> tuple[str, list[str]]:
    problems = []
    for entry in manifest.get("files", []):
        path = bundle / entry["path"]
        if not path.is_file():
            problems.append(f"{entry['path']}: missing")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != entry["sha256"]:
            problems.append(f"{entry['path']}: sha256 {actual[:16]}… recorded {entry['sha256'][:16]}…")
    return (FAIL if problems else PASS), problems


def check_page_digest(bundle: Path, entry: dict) -> tuple[str, str]:
    """Does the response file still hash to the digest inside the receipt?"""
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


def check_completeness(bundle: Path, manifest: dict, public_key: Path) -> tuple[str, list[str], dict]:
    """Is every requested URL accounted for, under a signature?

    The commitment is a document committed through an ordinary receipt: no new
    protocol surface, one more response object. Its `requested` list is the
    request set, so a page that is dropped after signing leaves a hole that a
    reader can see.
    """
    meta = manifest.get("commitment")
    if not meta:
        return INCONCLUSIVE, ["the bundle carries no signed commitment: completeness is not established"], {}

    document_path = bundle / meta["document"]
    receipt_path = bundle / meta["receipt"]
    if not document_path.is_file() or not receipt_path.is_file():
        return INCONCLUSIVE, ["the commitment document or its receipt is missing"], {}

    document = json.loads(document_path.read_text())
    receipt = json.loads(receipt_path.read_text())
    code, payload = verify_receipt(receipt_path, public_key)
    verdict = payload.get("final_verdict") or INCONCLUSIVE
    problems = detail_of(payload) if verdict != PASS else []

    if document.get("document") != COMMITMENT_DOCUMENT:
        problems.append(f"commitment document is {document.get('document')!r}, expected {COMMITMENT_DOCUMENT!r}")
        return FAIL, problems, {}

    actual = sha256_hex(canonical_bytes(document))
    recorded = (receipt.get("receiver_observation") or {}).get("response_digest")
    if recorded is None:
        return INCONCLUSIVE, problems + ["the commitment receipt carries no response_digest"], {}
    if actual != recorded:
        problems.append(
            f"commitment document digests to {actual[:16]}…, its receipt commits {recorded[:16]}…"
        )

    entries = document.get("requested") or []
    urls = [entry.get("url") for entry in entries]
    if len(set(urls)) != len(urls):
        problems.append("the commitment lists a URL more than once")

    counts = document.get("counts") or {}
    returned = [entry for entry in entries if entry.get("outcome") == "returned"]
    failed = [entry for entry in entries if entry.get("outcome") == "failed"]
    unknown = [entry for entry in entries if entry.get("outcome") not in ("returned", "failed")]
    if unknown:
        problems.append(f"{len(unknown)} commitment entries have an outcome that is neither returned nor failed")
    expected_counts = {"requested": len(entries), "returned": len(returned), "failed": len(failed)}
    if counts != expected_counts:
        problems.append(f"counts say {counts}, the entries say {expected_counts}")

    for entry in returned:
        page_path = bundle / entry.get("page", "")
        receipt_file = bundle / entry.get("receipt", "")
        if not entry.get("page") or not page_path.is_file():
            problems.append(f"{entry.get('scrape_id')}: committed as returned, but its page is not in the bundle")
            continue
        if not entry.get("receipt") or not receipt_file.is_file():
            problems.append(f"{entry.get('scrape_id')}: committed as returned, but its receipt is not in the bundle")
            continue
        if hashlib.sha256(receipt_file.read_bytes()).hexdigest() != entry.get("receipt_sha256"):
            problems.append(f"{entry.get('scrape_id')}: receipt file is not the one the commitment names")
        page_receipt = json.loads(receipt_file.read_text())
        page_digest = (page_receipt.get("receiver_observation") or {}).get("response_digest")
        if page_digest != entry.get("response_digest"):
            problems.append(f"{entry.get('scrape_id')}: commitment and receipt disagree on the response digest")

    for entry in failed:
        if not entry.get("error"):
            problems.append(f"{entry.get('scrape_id')}: committed as failed without an error")

    referenced_pages = {entry.get("page") for entry in returned if entry.get("page")}
    referenced_receipts = {entry.get("receipt") for entry in returned if entry.get("receipt")}
    on_disk_pages = {str(path.relative_to(bundle)) for path in (bundle / "pages").glob("*.json")}
    on_disk_receipts = {
        str(path.relative_to(bundle))
        for path in (bundle / "receipts").glob("*.json")
        if path.name != Path(meta["receipt"]).name
    }
    for extra in sorted(on_disk_pages - referenced_pages):
        problems.append(f"{extra}: response in the bundle that the commitment does not list")
    for extra in sorted(on_disk_receipts - referenced_receipts):
        problems.append(f"{extra}: receipt in the bundle that the commitment does not list")
    for missing in sorted(referenced_pages - on_disk_pages):
        problems.append(f"{missing}: listed by the commitment, absent from the bundle")
    for missing in sorted(referenced_receipts - on_disk_receipts):
        problems.append(f"{missing}: listed by the commitment, absent from the bundle")

    summary = {
        "document": meta["document"],
        "receipt": meta["receipt"],
        "receipt_verdict": verdict,
        "counts": expected_counts,
        "crawl_id": document.get("crawl_id"),
        "upstream": document.get("upstream"),
    }
    if problems:
        verdict = FAIL
    return verdict, problems, summary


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
                "detail": detail_of(payload),
            }
        )

    completeness_verdict, completeness_problems, completeness = check_completeness(bundle, manifest, public_key)
    verdict = max(verdict, completeness_verdict, key=SEVERITY.get)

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
                "detail": (payload.get("undecidable") or [])[:2],
            }

    result = {
        "bundle": str(bundle),
        "data_origin": manifest.get("data_origin"),
        "files": {"verdict": file_verdict, "checked": len(manifest.get("files", [])), "problems": file_problems},
        "receipts": rows,
        "completeness": {
            "verdict": completeness_verdict,
            "problems": completeness_problems,
            **completeness,
        },
        "failed_pages": manifest.get("failed_pages", []),
        "variant": variant,
        "verdict": verdict,
        "exit_code": EXIT[verdict],
        "what_this_is_not": manifest.get("what_this_is_not"),
    }
    return verdict, result


def report(result: dict) -> None:
    print(f"bundle      : {result['bundle']}")
    origin = result["data_origin"]
    if origin == "synthetic":
        print(f"data origin : synthetic (invented by the harness; not Firecrawl output)")
    else:
        print(f"data origin : {origin} (recorded from an endpoint; signed by the caller, not the provider)")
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
    completeness = result["completeness"]
    counts = completeness.get("counts") or {}
    if counts:
        print(f"completeness: {completeness['verdict']} ({counts.get('requested')} requested, "
              f"{counts.get('returned')} returned, {counts.get('failed')} failed; "
              f"commitment receipt {completeness.get('receipt_verdict')})")
    else:
        print(f"completeness: {completeness['verdict']}")
    for problem in completeness.get("problems", []):
        print(f"      {problem}")
    for page in result["failed_pages"]:
        print(f"  {page['scrape_id']:<28} no receipt: {page['error']} committed as failed")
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
