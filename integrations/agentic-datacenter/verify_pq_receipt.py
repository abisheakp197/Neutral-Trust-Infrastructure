"""Verify an NTI PQ receipt without any secret key.

Usage:

    python verify_pq_receipt.py receipt.json --key issuer-public-key.hex
    python verify_pq_receipt.py receipt.json --key-hex <128 hex chars>
    cat receipt.json | python verify_pq_receipt.py - --key issuer-public-key.hex

Exit status is 0 only when every check passes. What is checked:

1. the receipt names a schema and Merkle domain this code implements;
2. the Merkle root recomputes from the leaves it carries (RFC 6962 shape,
   odd node promoted unchanged, with this project's domain prefixes);
3. the signature verifies over the receipt body, using only the public key,
   and that key is the one named in the receipt's `key_id`. The algorithm is
   read from the receipt; --alg says which algorithm the key you supply is for,
   and a receipt naming an algorithm this build cannot check is refused;
4. if the receipt carries an RFC 3161 anchor, the timestamp covers this body and
   was signed by the TSA certificate given with --tsa-cert. Without that
   certificate an anchored receipt is refused rather than half-checked.

A pass means the decision the receipt records is the decision that was signed
and that its inputs were not altered afterwards. It does not mean the plant
did what the decision said; that is the outcome record's job.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import nti_algorithms
import nti_receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tsa-cert",
        help="PEM certificate of the timestamp authority, required for an anchored receipt",
    )
    parser.add_argument(
        "receipt",
        nargs="?",
        default="-",
        help="receipt JSON file, or - for standard input (default: -)",
    )
    parser.add_argument("--key", help="file holding the issuer's public key as hex")
    parser.add_argument("--key-hex", help="the issuer's public key as hex")
    parser.add_argument(
        "--alg",
        default=nti_algorithms.DEFAULT,
        help="algorithm the supplied key is for (default: %(default)s); "
        + "the receipt must name the same one",
    )
    args = parser.parse_args()

    # A key you already trust: given here, or named in the environment so this
    # script can be a bare --verifier command, which is handed one line on stdin
    # and no arguments.
    env_key = os.environ.get("ADC_NTI_RECEIPT_KEY_FILE")
    if not args.key and not args.key_hex and not env_key:
        parser.error(
            "give --key, --key-hex or ADC_NTI_RECEIPT_KEY_FILE: "
            "a receipt is checked against a key you already trust"
        )
    key_hex = args.key_hex or Path(args.key or env_key).read_text(encoding="utf-8").strip()

    raw = sys.stdin.read() if args.receipt == "-" else Path(args.receipt).read_text(encoding="utf-8")
    try:
        receipt = json.loads(raw)
        verifier = nti_algorithms.verifier(args.alg, key_hex)
    except ValueError as error:
        print(f"cannot read receipt or key: {error}", file=sys.stderr)
        return 1

    certificate = None
    if args.tsa_cert:
        certificate = Path(args.tsa_cert).read_bytes()
    failures = nti_receipt.verify(receipt, verifier, tsa_certificate_pem=certificate)
    decision = receipt.get("decision") or {}
    print(f"schema      {receipt.get('schema')}")
    print(f"alg         {verifier.algorithm}")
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
