"""`nti-promptness`: measure how long a verifier held a revocation.

    nti-promptness --receipt received.json --application applied.json \\
                   --profile profile.json --verifier-key verifier.pub \\
                   --membership membership.json \\
                   --received-commit commit-received.json \\
                   --applied-commit commit-applied.json

Exit codes match the four answers this tool can give, in the same spirit as the
receipt verifier's 0/1/2:

    0  within         the bound was met
    1  exceeded       the bound was missed, and the interval says so on both ends
    2  not_evaluable  some required evidence is missing, invalid or incomparable
    3  bound_unset    no maximum delay was defined, so nothing was met or missed
   64  usage
   65  unreadable input

A different answer from `1` is not a failure of the tool: `2` and `3` are what a
receiver must see when the evidence cannot support a claim, and neither may be
read as promptness.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import ordering, revocation_applied, revocation_promptness as promptness
from .cli import ALGS, _read_key

EXIT_WITHIN = 0
EXIT_EXCEEDED = 1
EXIT_NOT_EVALUABLE = 2
EXIT_BOUND_UNSET = 3
EXIT_USAGE = 64
EXIT_IO = 65

EXIT_CODES = {
    promptness.WITHIN: EXIT_WITHIN,
    promptness.EXCEEDED: EXIT_EXCEEDED,
    promptness.NOT_EVALUABLE: EXIT_NOT_EVALUABLE,
    promptness.BOUND_UNSET: EXIT_BOUND_UNSET,
}


def _signature_ok(alg: str, pk: bytes, sig_hex: str, body: bytes) -> bool:
    if alg not in ALGS:
        return False
    try:
        return bool(ALGS[alg][0].verify(pk, body, bytes.fromhex(sig_hex)))
    except Exception:
        return False


def _read_json(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _keyring(path: str | None) -> dict[str, bytes]:
    if path is None:
        return {}
    document = _read_json(path)
    return {
        entry["key_id"]: bytes.fromhex(entry["public_key"])
        for entry in document.get("keys") or []
        if entry.get("key_id") and entry.get("public_key")
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nti-promptness",
        description="Measure the interval between a verifier receiving a revocation and applying it.",
    )
    parser.add_argument(
        "--receipt",
        action="append",
        default=[],
        metavar="PATH",
        help="nti.revocation.receipt/1: the verifier accepted the revocation here (repeatable)",
    )
    parser.add_argument(
        "--application",
        action="append",
        default=[],
        metavar="PATH",
        help="nti.revocation.application/{1,2,3}: the verifier applied it here (repeatable)",
    )
    parser.add_argument("--profile", metavar="PATH", help="nti.promptness.profile/1: the maximum delay")
    parser.add_argument(
        "--verifier-key",
        metavar="PATH",
        help="public key of the verifier that signed the receipt and the application",
    )
    parser.add_argument("--keyring", metavar="PATH", help="nti.keyring/1 for replica and verifier keys")
    parser.add_argument("--membership", metavar="PATH", help="nti.verifier.membership/1 the receiver accepts")
    parser.add_argument("--received-commit", metavar="PATH", help="commit proof for the receipt event")
    parser.add_argument("--applied-commit", metavar="PATH", help="commit proof for the application event")
    parser.add_argument(
        "--authority-state",
        metavar="PATH",
        help="the status statement the revocation names, so a receipt for another withdrawal is refused",
    )
    parser.add_argument("--expected-verifier-id", metavar="ID")
    parser.add_argument("--expected-logical-verifier-id", metavar="ID")
    parser.add_argument("--json", action="store_true", help="machine-readable report")
    args = parser.parse_args(argv)

    if not args.receipt and not args.application:
        print("error: give at least one --receipt or --application", file=sys.stderr)
        return EXIT_USAGE

    try:
        status_record = _read_json(args.authority_state) if args.authority_state else None
        keys = _keyring(args.keyring)
        public_key = _read_key(args.verifier_key) if args.verifier_key else None
        profile_document = _read_json(args.profile) if args.profile else None
        membership_document = _read_json(args.membership) if args.membership else None
        received_commit = _read_json(args.received_commit) if args.received_commit else None
        applied_commit = _read_json(args.applied_commit) if args.applied_commit else None
        receipt_documents = [_read_json(path) for path in args.receipt]
        application_documents = [_read_json(path) for path in args.application]
    except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_IO

    profile = promptness.load_profile(profile_document)
    membership = None
    if membership_document is not None:
        membership = ordering.load_membership(membership_document)

    receipt = promptness.load_receipts(
        receipt_documents,
        _signature_ok,
        keys,
        public_key=public_key,
        expected_verifier_id=args.expected_verifier_id,
        expected_logical_verifier_id=args.expected_logical_verifier_id,
        status_record=status_record,
    )
    application = revocation_applied.load(
        application_documents,
        _signature_ok,
        keys,
        public_key=public_key,
        expected_verifier_id=args.expected_verifier_id,
        status_record=status_record,
    )

    if membership is not None:
        for record, commit, kind in (
            (receipt, received_commit, ordering.KIND_REVOCATION_RECEIVED),
            (application, applied_commit, ordering.KIND_REVOCATION_APPLIED),
        ):
            if commit is None or not getattr(record, "verified", False):
                continue
            checked, problem = promptness.bind_commit(
                record.document, kind, commit, membership, _signature_ok, keys=keys
            )
            record.commit, record.commit_ok = checked, problem is None
            record.commit_why = problem or "the commit verifies against the receiver's membership"

    answer = promptness.evaluate(
        receipt,
        application,
        profile,
        received_commit=receipt.commit,
        applied_commit=application.commit,
        membership=membership,
        verify=_signature_ok,
        keys=keys,
    )

    if args.json:
        print(json.dumps(answer.as_dict(), indent=1, sort_keys=True))
    else:
        _print_text(answer)
    return EXIT_CODES.get(answer.result, EXIT_NOT_EVALUABLE)


def _print_text(answer) -> None:
    bound = answer.maximum_seconds
    print(f"promptness: {answer.result}")
    if answer.elapsed_seconds is not None:
        print(
            f"  interval: {answer.elapsed_lower}s .. {answer.elapsed_upper}s "
            f"(measured {answer.elapsed_seconds}s)"
        )
    print(f"  maximum:  {'none defined' if bound is None else f'{bound}s'}")
    for name in promptness.DIMENSIONS:
        claim = answer.claims.get(name)
        if claim is None:
            continue
        print(f"  {name}: {claim.state}")
        print(f"    {claim.basis}")
    for reason in answer.reasons:
        print(f"  reason: {reason}")


if __name__ == "__main__":
    raise SystemExit(main())
