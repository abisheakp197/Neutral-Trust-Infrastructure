"""Verify an NTI PQ receipt without any secret key.

Usage:

    python verify_pq_receipt.py receipt.json --key issuer-public-key.hex
    python verify_pq_receipt.py receipt.json --key-hex <128 hex chars>
    cat receipt.json | python verify_pq_receipt.py - --key issuer-public-key.hex

Exit status is 0 only when every check passes. What is checked:

1. the receipt names a schema and Merkle domain this code implements;
2. the Merkle root recomputes from the leaves it carries (RFC 6962 shape,
   odd node promoted unchanged, with this project's domain prefixes);
3. the ML-DSA-87 signature verifies over the receipt body, using only the
   public key, and that key is the one named in the receipt's `key_id`.

A pass means the decision the receipt records is the decision that was signed
and that its inputs were not altered afterwards. It does not mean the plant
did what the decision said; that is the outcome record's job.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import nti_receipt
import ube_foundation as nti


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", help="receipt JSON file, or - for standard input")
    parser.add_argument("--key", help="file holding the issuer's ML-DSA-87 public key as hex")
    parser.add_argument("--key-hex", help="the issuer's ML-DSA-87 public key as hex")
    args = parser.parse_args()

    if not args.key and not args.key_hex:
        parser.error("give --key or --key-hex: a receipt is checked against a key you already trust")
    key_hex = args.key_hex or Path(args.key).read_text(encoding="utf-8").strip()

    raw = sys.stdin.read() if args.receipt == "-" else Path(args.receipt).read_text(encoding="utf-8")
    try:
        receipt = json.loads(raw)
        verifier = nti.PqcVerifier.from_public_key_hex(key_hex)
    except ValueError as error:
        print(f"cannot read receipt or key: {error}", file=sys.stderr)
        return 1

    failures = nti_receipt.verify(receipt, verifier)
    decision = receipt.get("decision") or {}
    print(f"schema      {receipt.get('schema')}")
    print(f"key_id      {verifier.key_id()}")
    print(f"merkle_root {receipt.get('merkle_root')}")
    print(f"leaves      {len(receipt.get('leaves') or [])}")
    print(f"verdict     {decision.get('verdict')}  {decision.get('reasons')}")
    if failures:
        for failure in failures:
            print(f"FAIL        {failure}", file=sys.stderr)
        return 1
    print("OK          root recomputed, signature verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
