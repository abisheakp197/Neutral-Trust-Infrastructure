#!/usr/bin/env python3
"""Verify a VATE recovery receipt's ML-DSA-87 signature without the openssl CLI.

This is a delivery helper, not a replacement for conformance/vate-recovery/verify_receipt.py.
It exists to show that the same signature can be checked by a Python library when the openssl
binary is absent. It reconstructs the signing payload from the receipt's own `signing` fields.
"""
import argparse
import json
import pathlib
import struct
import sys

from cryptography.hazmat.primitives.serialization import load_pem_public_key

DOMAIN_SIGN = b"nti-vate-receipt-v2:"


def resolve(obj, dotted):
    cur = obj
    for key in dotted.split("."):
        cur = cur[key]
    if not isinstance(cur, str) or not cur:
        raise KeyError(dotted)
    return cur


def length_prefixed(value):
    raw = value.encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def signing_payload(receipt):
    fields = receipt["signing"]["signed_fields"]
    return DOMAIN_SIGN + b"".join(length_prefixed(resolve(receipt, f)) for f in fields)


def parse_tag(tag):
    algorithm, length, hexsig = tag.split(":")
    if algorithm != "ml-dsa-87":
        raise ValueError(f"unexpected algorithm {algorithm!r}")
    signature = bytes.fromhex(hexsig)
    if int(length) != len(signature):
        raise ValueError(f"tagged length {length} != {len(signature)} bytes")
    return signature


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("receipt")
    parser.add_argument("--public-key", help="PEM path; defaults to the receipt's embedded key")
    args = parser.parse_args()

    receipt = json.loads(pathlib.Path(args.receipt).read_text())
    pem = (pathlib.Path(args.public_key).read_text() if args.public_key
           else receipt["public_key"]["public_key_pem"])
    key = load_pem_public_key(pem.encode())
    signature = parse_tag(receipt["ml_dsa_87_signature"])
    message = signing_payload(receipt)

    try:
        key.verify(signature, message)
    except Exception as exc:
        print(f"FAIL: ML-DSA-87 signature did not verify: {exc}")
        return 1

    print(f"PASS: ML-DSA-87 signature verifies with {type(key).__name__} "
          f"over {len(message)} bytes")
    if not args.public_key:
        print("NOTE: the embedded public key is self-asserted; pin it out of band for a decision.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
