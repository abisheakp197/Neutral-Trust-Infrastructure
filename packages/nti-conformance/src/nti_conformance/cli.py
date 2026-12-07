"""Command line entry point: verify a signature with an independent implementation."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

# name -> (implementation, public key bytes, signature bytes) per FIPS 204
ALGS = {
    "ML-DSA-87": (ML_DSA_87, 2592, 4627),
    "ML-DSA-65": (ML_DSA_65, 1952, 3309),
    "ML-DSA-44": (ML_DSA_44, 1312, 2420),
}

EXIT_VERIFIED = 0
EXIT_REJECTED = 1
EXIT_USAGE = 2


def _read(value: str, what: str) -> bytes:
    """Accept a path, a hex string, or '-' for stdin."""
    if value == "-":
        return sys.stdin.buffer.read()
    path = Path(value)
    if path.exists() and path.is_file():
        return path.read_bytes()
    try:
        return bytes.fromhex(value.strip())
    except ValueError:
        raise SystemExit(f"{what}: neither a readable file nor a hex string")


def _read_key(value: str) -> bytes:
    """A public key is usually a file of hex text; decode that, keep binary as is."""
    path = Path(value)
    if value != "-" and path.exists() and path.is_file():
        raw = path.read_bytes()
        text = raw.strip()
        try:
            decoded = bytes.fromhex(text.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            return raw
        # A hex-looking file is a key written as text; a binary key that happens
        # to be all hex digits is not a thing anyone ships deliberately.
        return decoded
    return _read(value, "public key")


def _canonical_body(receipt: dict) -> bytes:
    """The signed body: the receipt without `signature`, canonicalised."""
    body = {k: v for k, v in receipt.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _diagnose(alg: str, pk: bytes, sig: bytes, ok: bool) -> str:
    _, pk_len, sig_len = ALGS[alg]
    if ok:
        return f"verified by an independent {alg} implementation"
    if len(pk) == pk_len and len(sig) == sig_len:
        return (
            f"rejected: sizes match {alg} ({len(pk)}/{len(sig)}) but the signature does not "
            "verify. Either the message was altered, or the signer used a pre-standardisation "
            "Dilithium implementation that produces identical sizes. A name is not an algorithm."
        )
    return (
        f"rejected: key {len(pk)} B / signature {len(sig)} B do not match {alg} "
        f"({pk_len}/{sig_len})"
    )


def verify(alg: str, pk: bytes, sig: bytes, message: bytes, as_json: bool) -> int:
    if alg not in ALGS:
        print(f"unknown algorithm {alg!r}; known: {', '.join(ALGS)}", file=sys.stderr)
        return EXIT_USAGE

    impl = ALGS[alg][0]
    try:
        ok = bool(impl.verify(pk, message, sig))
    except Exception as exc:  # malformed key or signature
        ok = False

    detail = _diagnose(alg, pk, sig, ok)
    if as_json:
        print(json.dumps({
            "algorithm": alg,
            "verified": ok,
            "public_key_bytes": len(pk),
            "signature_bytes": len(sig),
            "message_bytes": len(message),
            "detail": detail,
        }))
    else:
        print(("PASS " if ok else "FAIL ") + detail)
    return EXIT_VERIFIED if ok else EXIT_REJECTED


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nti-conformance",
        description="Verify an ML-DSA signature with an implementation the signer did not write.",
    )
    parser.add_argument("--alg", default="ML-DSA-87", help="ML-DSA-87 (default), ML-DSA-65, ML-DSA-44")
    parser.add_argument("--public-key", required=True, help="public key: file path, hex, or -")
    parser.add_argument("--signature", help="signature: file path, hex, or -")
    parser.add_argument("--message", help="message: file path, hex, or -")
    parser.add_argument("--receipt", help="an NTI receipt JSON file; the signature is taken from it")
    parser.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    args = parser.parse_args(argv)

    if args.receipt:
        if args.message or args.signature:
            parser.error("--receipt takes the signature from the file; drop --signature and --message")
    else:
        if not args.signature:
            parser.error("--signature is required unless --receipt is given")
        if not args.message:
            parser.error("--message is required with --signature")

    pk = _read_key(args.public_key)

    if args.receipt:
        receipt = json.loads(Path(args.receipt).read_text())
        sig_block = receipt.get("signature") or {}
        declared = sig_block.get("alg") or args.alg
        if declared != args.alg and args.alg != "ML-DSA-87":
            print(f"note: receipt declares {declared}, verifying as {args.alg}", file=sys.stderr)
        sig_hex = sig_block.get("value", "")
        if not sig_hex:
            print("receipt has no signature.value", file=sys.stderr)
            return EXIT_USAGE
        sig = bytes.fromhex(sig_hex)
        message = _canonical_body(receipt)
        return verify(declared, pk, sig, message, args.as_json)

    sig = _read(args.signature, "signature")
    message = _read(args.message, "message")
    return verify(args.alg, pk, sig, message, args.as_json)


if __name__ == "__main__":
    raise SystemExit(main())
