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

import keyring
from nti_conformance.canonical import canonical_bytes, sha256_hex

HERE = Path(__file__).resolve().parent
PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
# Labels for checks a bundle can decline to claim. They are reported, but they do
# not move the overall verdict: the bundle asserts nothing about them.
NOT_CLAIMED, SELF_DECLARED = "NOT CLAIMED", "SELF-DECLARED"
SEVERITY = {PASS: 0, NOT_CLAIMED: 0, SELF_DECLARED: 0, INCONCLUSIVE: 1, FAIL: 2}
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
    receipt_path = bundle / entry["path"]
    if not receipt_path.is_file():
        return FAIL, "the receipt the index lists is missing"
    if not page.is_file():
        return INCONCLUSIVE, "page file is missing"
    receipt = json.loads(receipt_path.read_text())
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
    non_2xx = [entry for entry in returned if not 200 <= (entry.get("status_code") or 200) < 300]
    expected_counts = {
        "requested": len(entries),
        "returned": len(returned),
        "failed": len(failed),
        "non_2xx": len(non_2xx),
    }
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
    auxiliary = {Path(meta["receipt"]).name}
    for section in ("request", "keys"):
        extra = manifest.get(section) or {}
        if extra.get("receipt"):
            auxiliary.add(Path(extra["receipt"]).name)
    on_disk_receipts = {
        str(path.relative_to(bundle))
        for path in (bundle / "receipts").glob("*.json")
        if path.name not in auxiliary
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
        "non_2xx": [entry.get("url") for entry in non_2xx],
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


def check_keys(bundle: Path, manifest: dict, root_key: Path | None) -> tuple[str, list[str], dict]:
    """Is every signing key published, live at issue time, and bound to its identity?

    Without this, `signer_id` is a self-declaration: any key holder can write
    `org:firecrawl` in a receipt it signs. The manifest turns the name into a
    claim the distributor made, and the binding is then checkable.
    """
    meta = manifest.get("keys")
    if not meta:
        return NOT_CLAIMED, [
            "the bundle publishes no key manifest: signer_id is self-declared, because nothing binds "
            "a name to the key that signed"
        ], {}

    document_path = bundle / meta["document"]
    receipt_path = bundle / meta["receipt"]
    if not document_path.is_file() or not receipt_path.is_file():
        return INCONCLUSIVE, ["the key manifest or its receipt is missing"], {}

    document = json.loads(document_path.read_text())
    receipt = json.loads(receipt_path.read_text())
    if document.get("document") != keyring.DOCUMENT:
        return FAIL, [f"key manifest is {document.get('document')!r}, expected {keyring.DOCUMENT!r}"], {}

    problems = []
    actual = sha256_hex(canonical_bytes(document))
    recorded = (receipt.get("receiver_observation") or {}).get("response_digest")
    if recorded is None:
        return INCONCLUSIVE, ["the key manifest receipt carries no response_digest"], {}
    if actual != recorded:
        problems.append(f"key manifest digests to {actual[:16]}…, its receipt commits {recorded[:16]}…")

    anchor_path = root_key if root_key is not None else bundle / meta.get("root_key_file", "root-public-key.hex")
    if not Path(anchor_path).is_file():
        return INCONCLUSIVE, problems + [f"no root key at {anchor_path}: the manifest cannot be authenticated"], {}
    code, payload = verify_receipt(receipt_path, Path(anchor_path))
    manifest_verdict = payload.get("final_verdict") or INCONCLUSIVE
    if manifest_verdict != PASS:
        problems.extend(detail_of(payload))

    entries = {entry.get("key_id"): entry for entry in document.get("keys") or []}
    for path in sorted((bundle / "receipts").glob("*.json")):
        if path.name == Path(meta["receipt"]).name:
            continue
        body = json.loads(path.read_text())
        signing_key_id = body.get("signing_key_id")
        signer_id = body.get("signer_id")
        entry = entries.get(signing_key_id)
        if entry is None:
            problems.append(f"{path.name}: signing key {signing_key_id} is not in the published manifest")
            continue
        if entry.get("identity") != signer_id:
            problems.append(
                f"{path.name}: signer_id {signer_id!r} is not the identity bound to {signing_key_id} "
                f"({entry.get('identity')!r})"
            )
        usable, reason = keyring.status_at(entry, body.get("issued_at", ""))
        if not usable:
            problems.append(f"{path.name}: {reason}")

    summary = {
        "issuer": document.get("issuer"),
        "keys": len(entries),
        "manifest_receipt": manifest_verdict,
        "trust_anchor": "pinned" if root_key is not None else "bundle-local",
    }
    if problems:
        return FAIL, problems, summary
    return manifest_verdict, problems, summary


def check_request(bundle: Path, manifest: dict) -> tuple[str, list[str], dict]:
    """Did the recorder fetch what a separate party asked for?

    The commitment is the recorder's account of its own request set. Only a list
    signed by someone else can check that account, so this compares the two and
    refuses to call it established when one party signed both.
    """
    meta = manifest.get("request")
    if not meta:
        return NOT_CLAIMED, [
            "the recorder's request set is its own account: no separate party signed a list of URLs, "
            "so a URL dropped before signing stays invisible"
        ], {}

    document_path = bundle / meta["document"]
    receipt_path = bundle / meta["receipt"]
    if not document_path.is_file() or not receipt_path.is_file():
        return INCONCLUSIVE, ["the request list or its receipt is missing"], {}

    document = json.loads(document_path.read_text())
    receipt = json.loads(receipt_path.read_text())
    if document.get("document") != "nti.crawl-request/1":
        return FAIL, [f"request list is {document.get('document')!r}, expected 'nti.crawl-request/1'"], {}

    requester_key = bundle / "requester-public-key.hex"
    if not requester_key.is_file():
        return INCONCLUSIVE, ["the requester's public key is not in the bundle"], {}
    code, payload = verify_receipt(receipt_path, requester_key)
    verdict = payload.get("final_verdict") or INCONCLUSIVE
    problems = detail_of(payload) if verdict != PASS else []

    actual = sha256_hex(canonical_bytes(document))
    recorded = (receipt.get("receiver_observation") or {}).get("response_digest")
    if recorded is None:
        return INCONCLUSIVE, problems + ["the request receipt carries no response_digest"], {}
    if actual != recorded:
        problems.append(f"request list digests to {actual[:16]}…, its receipt commits {recorded[:16]}…")

    commitment_meta = manifest.get("commitment")
    if not commitment_meta or not (bundle / commitment_meta["document"]).is_file():
        return INCONCLUSIVE, problems + [
            "the bundle carries no commitment, so a request list has nothing to be compared against"
        ], {"requester": receipt.get("signer_id"), "urls": len(document.get("urls") or [])}
    commitment = json.loads((bundle / commitment_meta["document"]).read_text())
    asked = set(document.get("urls") or [])
    fetched = {entry.get("url") for entry in commitment.get("requested") or []}
    for missing in sorted(asked - fetched):
        problems.append(f"{missing}: requested, but the commitment does not account for it")
    for extra in sorted(fetched - asked):
        problems.append(f"{extra}: in the commitment, but not in the signed request list")

    requester = receipt.get("signer_id")
    notes = []
    if requester == manifest.get("signer", {}).get("signer_id"):
        notes.append(
            "the request list and the commitment were signed by the same identity, so the two "
            "documents agree by construction and a dropped URL stays undetectable"
        )
        if not problems and verdict == PASS:
            verdict = SELF_DECLARED

    summary = {
        "requester": requester,
        "urls": len(asked),
        "request_receipt": payload.get("final_verdict"),
        "independent_of_recorder": requester != manifest.get("signer", {}).get("signer_id"),
        "notes": notes,
    }
    if problems:
        verdict = FAIL
    return verdict, problems, summary


def run(bundle: Path, include_variant: bool, root_key: Path | None = None) -> tuple[str, dict]:
    manifest = json.loads((bundle / "manifest.json").read_text())
    public_key = bundle / "issuer-public-key.hex"

    file_verdict, file_problems = check_files(bundle, manifest)

    rows = []
    verdict = file_verdict
    for entry in manifest.get("receipts", []):
        digest_verdict, digest_detail = check_page_digest(bundle, entry)
        row = {
            "scrape_id": entry["scrape_id"],
            "url": entry["url"],
            "path": entry["path"],
            "file": digest_verdict,
            "digest": digest_detail,
            "receipt": FAIL,
            "integrity": "-",
            "authority": "-",
            "exit_code": "-",
            "detail": ["the receipt the index lists is missing"],
        }
        rows.append(row)
        if not (bundle / entry["path"]).is_file():
            verdict = FAIL
            continue
        code, payload = verify_receipt(bundle / entry["path"], public_key)
        receipt_verdict = payload.get("final_verdict") or INCONCLUSIVE
        verdict = max(verdict, digest_verdict, receipt_verdict, key=SEVERITY.get)
        row.update(
            {
                "receipt": receipt_verdict,
                "integrity": payload.get("integrity_verdict"),
                "authority": payload.get("authority_verdict"),
                "exit_code": code,
                "detail": detail_of(payload),
            }
        )

    completeness_verdict, completeness_problems, completeness = check_completeness(bundle, manifest, public_key)
    verdict = max(verdict, completeness_verdict, key=SEVERITY.get)

    request_verdict, request_problems, request = check_request(bundle, manifest)
    verdict = max(verdict, request_verdict, key=SEVERITY.get)

    keys_verdict, keys_problems, keys = check_keys(bundle, manifest, root_key)
    verdict = max(verdict, keys_verdict, key=SEVERITY.get)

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
        "request": {"verdict": request_verdict, "problems": request_problems, **request},
        "keys": {"verdict": keys_verdict, "problems": keys_problems, **keys},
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
        print(f"data origin : {origin} (recorded from an endpoint; signed by the identity in the manifest)")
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
    request = result["request"]
    if request.get("urls"):
        print(f"request set : {request['verdict']} ({request['urls']} URLs signed by {request['requester']}, "
              f"request receipt {request.get('request_receipt')})")
    else:
        print(f"request set : {request['verdict']}")
    for note in request.get("notes", []):
        print(f"      {note}")
    for problem in request.get("problems", []):
        print(f"      {problem}")
    keys = result["keys"]
    if keys.get("keys"):
        print(f"key manifest: {keys['verdict']} ({keys['keys']} keys from {keys['issuer']}, "
              f"manifest receipt {keys['manifest_receipt']}, trust anchor {keys['trust_anchor']})")
        if keys["trust_anchor"] == "bundle-local":
            print("              the root key travels with the bundle; pin it out of band for real use")
    else:
        print(f"key manifest: {keys['verdict']}")
    for problem in keys.get("problems", []):
        print(f"      {problem}")
    for problem in completeness.get("problems", []):
        print(f"      {problem}")
    if completeness.get("non_2xx"):
        print(f"  non-2xx but returned: {', '.join(completeness['non_2xx'])}")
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
    parser.add_argument("--root-key", default=None, help="pin the key-manifest root out of band")
    args = parser.parse_args(argv)

    bundle = Path(args.bundle).resolve()
    if not (bundle / "manifest.json").is_file():
        print(f"{bundle} has no manifest.json", file=sys.stderr)
        return 64

    verdict, result = run(bundle, args.variant, Path(args.root_key).resolve() if args.root_key else None)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        report(result)
    return result["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
