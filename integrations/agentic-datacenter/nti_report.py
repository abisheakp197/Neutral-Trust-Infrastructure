"""Turn a file of receipts into the evidence pack an auditor asks for.

A receipt proves one decision. An auditor asks about a period: how many
decisions were recorded, what the verdicts were, whether any of them were
altered afterwards, and whether the number recorded matches the number of
actions that actually happened.

Usage:

    python nti_report.py receipts.jsonl --key issuer-public-key.hex
    python nti_report.py receipts.jsonl --key issuer-public-key.hex --observed 1200 --out report.json
    python nti_report.py receipts.jsonl --key issuer-public-key.hex --sign-key issuer-key.json

Exit status is 0 only when every receipt verifies. Two things this report does
not do, because it cannot:

- it does not observe the system. `--observed` is the operator's count of
  actions taken in the window, and the report says so rather than implying it
  was measured here;
- receipts carry no timestamp, so the window is supplied by the operator. Until
  receipts record when they were written, the window is a claim about the file,
  not about the events in it.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import nti_receipt
import ube_foundation as nti

SCHEMA = "nti.report/1"
VERDICT_KEYS = ("verdict", "decision", "outcome")


def load_receipts(path: str) -> list[dict[str, Any]]:
    """One JSON object per line, or a single JSON array."""
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("["):
        return json.loads(stripped)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def verdict_of(receipt: dict[str, Any]) -> str:
    decision = receipt.get("decision")
    # /4 states the decision as one word; /3 and /2 wrap it in an object.
    if isinstance(decision, str):
        return decision.upper()
    decision = decision or {}
    for key in VERDICT_KEYS:
        value = decision.get(key)
        if isinstance(value, str):
            return value.upper()
    return "UNKNOWN"


def _stamp(receipt: dict[str, Any]) -> str | None:
    """When the receipt was made: top level in /3 and /2, inside the status in /4."""
    for value in (
        receipt.get("recorded_at"),
        receipt.get("issued_at"),
        (receipt.get("observed_status") or {}).get("recorded_at"),
    ):
        if isinstance(value, str):
            return value
    return None


def _window(
    receipts: list[dict[str, Any]], supplied: dict[str, str] | None
) -> tuple[dict[str, Any], list[str], int]:
    stamps = sorted(stamp for stamp in (_stamp(r) for r in receipts) if stamp)
    if supplied:
        start, end = supplied.get("from"), supplied.get("to")
        outside = sum(
            1 for s in stamps if (start and s < start) or (end and s > end)
        )
        return {**supplied, "source": "operator"}, stamps, outside
    if stamps:
        return {"from": stamps[0], "to": stamps[-1], "source": "receipts"}, stamps, 0
    return {"source": "not supplied"}, stamps, 0


def build_report(
    receipts: list[dict[str, Any]],
    public_key_hex: str,
    observed: int | None = None,
    window: dict[str, str] | None = None,
) -> dict[str, Any]:
    verifier = nti.PqcVerifier.from_public_key_hex(public_key_hex)
    failures: list[dict[str, Any]] = []
    verdicts: dict[str, int] = {}

    for index, receipt in enumerate(receipts):
        errors = nti_receipt.verify(receipt, verifier)
        if errors:
            failures.append({"index": index, "errors": errors})
        verdicts[verdict_of(receipt)] = verdicts.get(verdict_of(receipt), 0) + 1

    roots = [receipt.get("merkle_root", "") for receipt in receipts]
    archive_root = nti_receipt.merkle_root(roots) if roots else None

    coverage: dict[str, Any] = {
        "recorded": len(receipts),
        "observed": observed,
        "source": "operator" if observed is not None else "not supplied",
    }
    if observed is not None:
        coverage["ratio"] = round(len(receipts) / observed, 4) if observed else None
        coverage["complete"] = len(receipts) >= observed

    resolved_window, stamps, outside = _window(receipts, window)
    notes = ["the archive root commits to the order and content of the receipt roots in this file"]
    untimed = len(receipts) - len(stamps)
    if untimed:
        notes.append(
            f"{untimed} receipt(s) carry no timestamp; counted, but not placed in time"
        )
    if resolved_window["source"] == "receipts":
        notes.append("the window is the earliest and latest recorded_at in the file")
    if resolved_window["source"] == "operator" and outside:
        notes.append(f"{outside} receipt(s) fall outside the supplied window")

    return {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "window": resolved_window,
        "issuer": {"key_id": verifier.key_id(), "public_key_hex": verifier.public_key_hex()},
        "receipts": {
            "count": len(receipts),
            "verified": len(receipts) - len(failures),
            "failed": len(failures),
        },
        "verdicts": dict(sorted(verdicts.items())),
        "archive_root": archive_root,
        "coverage": coverage,
        "failures": failures,
        "notes": notes,
    }


def sign_report(report: dict[str, Any], key_json: str) -> dict[str, Any]:
    key = nti.PqcKeyPair.from_json(key_json)
    body = {k: v for k, v in report.items() if k != "signature"}
    signed = dict(body)
    signed["signature"] = {
        "alg": nti_receipt.ALGORITHM,
        "key_id": "sha256:" + nti_receipt.sha256_hex(key.get_public_key_bytes()),
        "value": key.sign(nti_receipt.canonical_bytes(body)),
    }
    return signed


def verify_report(report: dict[str, Any], public_key_hex: str) -> list[str]:
    """Check a signed report the same way a receipt is checked."""
    signature = report.get("signature") or {}
    verifier = nti.PqcVerifier.from_public_key_hex(public_key_hex)
    if signature.get("key_id") != verifier.key_id():
        return ["report was signed by a key other than the one supplied"]
    body = {k: v for k, v in report.items() if k != "signature"}
    if not verifier.verify(nti_receipt.canonical_bytes(body), signature.get("value", "")):
        return ["ML-DSA-87 signature does not verify over the report body"]
    return []


def render(report: dict[str, Any]) -> str:
    coverage = report["coverage"]
    lines = [
        f"window     {report['window'].get('from', '-')} .. {report['window'].get('to', '-')}"
        f"  ({report['window']['source']})",
        f"issuer     {report['issuer']['key_id']}",
        f"receipts   {report['receipts']['count']}  verified {report['receipts']['verified']}"
        f"  failed {report['receipts']['failed']}",
        f"verdicts   {', '.join(f'{k}={v}' for k, v in report['verdicts'].items()) or '-'}",
        f"root       {report['archive_root']}",
        f"coverage   {coverage['recorded']} recorded / {coverage['observed'] if coverage['observed'] is not None else '?'} observed"
        f"  ({coverage['source']})",
    ]
    for failure in report["failures"]:
        lines.append(f"  FAILED receipt #{failure['index']}: {'; '.join(failure['errors'])}")
    if report.get("signature"):
        lines.append(f"signature  {report['signature']['key_id']}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipts", help="JSONL of receipts, or - for stdin")
    parser.add_argument("--key", help="issuer public key, hex")
    parser.add_argument("--key-file", help="file holding the issuer public key, hex")
    parser.add_argument("--observed", type=int, help="actions the operator observed in the window")
    parser.add_argument("--from", dest="start", help="window start, ISO 8601")
    parser.add_argument("--to", dest="end", help="window end, ISO 8601")
    parser.add_argument("--out", help="write the report JSON here")
    parser.add_argument("--sign-key", help="key JSON to sign the report with")
    args = parser.parse_args()

    key_hex = args.key or (Path(args.key_file).read_text().strip() if args.key_file else None)
    if not key_hex:
        parser.error("one of --key or --key-file is required")

    receipts = load_receipts(args.receipts)
    report = build_report(
        receipts,
        key_hex,
        observed=args.observed,
        window={k: v for k, v in (("from", args.start), ("to", args.end)) if v},
    )
    if args.sign_key:
        report = sign_report(report, Path(args.sign_key).read_text())

    print(render(report))
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if report["receipts"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
