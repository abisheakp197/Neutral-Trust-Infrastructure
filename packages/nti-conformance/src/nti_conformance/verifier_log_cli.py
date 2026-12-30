"""Operate the reference replicated log from a shell.

    nti-verifier-log init --dir state/log --id verifier:org:a --replicas 3 --quorum 2
    nti-verifier-log submit --dir state/log --kind revocation.applied \
        --event-id urn:nti:event:1 --record file.json --out commit.json
    nti-verifier-log checkpoint --dir state/log --out checkpoint.json
    nti-verifier-log anchor --dir state/log --sequence 1 --checkpoint checkpoint.json
    nti-verifier-log status --dir state/log
    nti-verifier-log recover --dir state/log
    nti-verifier-log verify-commit --membership membership.json --commit commit.json \
        --keys keys.json

`--keys` names a JSON object mapping `sha256:<hex>` key ids to hex public keys,
which is how a receiver ships the replica keys it trusts. `status` exits 0 when
the log can order events, 2 when it is live but cannot (quorum lost or replica
histories conflict), so a readiness probe has one number to read.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import ordering
from .canonical import canonical_bytes, sha256_hex, loads_strict
from .verifier_log import LogError, ReplicatedLog

EXIT_OK = 0
EXIT_NOT_READY = 2
EXIT_USAGE = 64


def _emit(document) -> None:
    print(json.dumps(document, indent=1, sort_keys=True))


def _load_json(path: str):
    return loads_strict(Path(path).read_text(encoding="utf-8"))


def _record_digest(path: str) -> str:
    return "sha256:" + sha256_hex(canonical_bytes(_load_json(path)))


def _verifier(alg: str, key: bytes, signature_hex: str, body: bytes) -> bool:
    from dilithium_py.ml_dsa import ML_DSA_87

    if alg != ordering.ALG:
        return False
    try:
        return bool(ML_DSA_87.verify(key, body, bytes.fromhex(signature_hex)))
    except Exception:
        return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nti-verifier-log", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create a replica set and its membership")
    init.add_argument("--dir", required=True)
    init.add_argument("--id", required=True, help="logical verifier identifier")
    init.add_argument("--replicas", type=int, default=3)
    init.add_argument("--quorum", type=int, default=2)
    init.add_argument("--epoch", type=int, default=1)

    submit = sub.add_parser("submit", help="commit one event and print its commit proof")
    submit.add_argument("--dir", required=True)
    submit.add_argument("--kind", required=True, choices=list(ordering.KINDS))
    submit.add_argument("--event-id", required=True)
    submit.add_argument("--record", required=True, help="the signed record this event commits")
    submit.add_argument("--subject", help="the record this event is about (defaults to --record)")
    submit.add_argument("--recorded-at", default=None)
    submit.add_argument("--out", default=None)
    submit.add_argument("--json", action="store_true")

    checkpoint = sub.add_parser("checkpoint", help="sign the current committed head")
    checkpoint.add_argument("--dir", required=True)
    checkpoint.add_argument("--out", default=None)

    anchor = sub.add_parser("anchor", help="inclusion proof for one position into a checkpoint")
    anchor.add_argument("--dir", required=True)
    anchor.add_argument("--sequence", type=int, required=True)
    anchor.add_argument("--checkpoint", required=True)

    for name, help_text in (
        ("status", "quorum, epoch and committed position"),
        ("recover", "check every replica and repair the ones that fell behind"),
    ):
        sub.add_parser(name, help=help_text).add_argument("--dir", required=True)

    epoch = sub.add_parser("advance-epoch", help="close an epoch and start the next")
    epoch.add_argument("--dir", required=True)
    epoch.add_argument("--epoch", type=int, required=True)

    verify = sub.add_parser("verify-commit", help="verify a commit proof against a membership")
    verify.add_argument("--membership", required=True)
    verify.add_argument("--keys", required=True)
    verify.add_argument("--commit", required=True)
    verify.add_argument("--checkpoint", default=None)
    verify.add_argument("--second-commit", default=None, help="also order the two commits")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "init":
        try:
            log = ReplicatedLog.initialise(
                Path(args.dir),
                args.id,
                [f"replica-{index}" for index in range(1, args.replicas + 1)],
                args.quorum,
                epoch=args.epoch,
            )
        except (ValueError, LogError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE
        _emit(log.membership_document())
        return EXIT_OK

    if args.command == "verify-commit":
        membership = ordering.load_membership(_load_json(args.membership))
        keys = {
            key_id: bytes.fromhex(value) for key_id, value in _load_json(args.keys).items()
        }
        commit = _load_json(args.commit)
        checkpoint = _load_json(args.checkpoint) if args.checkpoint else None
        checked = ordering.check_commit(commit, membership, _verifier, keys=keys)
        out: dict = {
            "ok": checked.ok,
            "why": checked.why(),
            "reasons": checked.reasons,
            "signers": checked.signers,
            "epoch": checked.epoch,
            "sequence": checked.sequence,
            "entry_digest": checked.entry_digest,
        }
        if checkpoint is not None:
            cp = ordering.check_checkpoint(checkpoint, membership, _verifier, keys=keys)
            out["checkpoint_ok"] = cp.ok
            out["anchor"] = ordering.check_anchor(commit, checkpoint, cp) if cp.ok else [
                "the checkpoint does not verify"
            ]
        if args.second_commit:
            second = _load_json(args.second_commit)
            result = ordering.order(
                commit, second, membership, _verifier, keys=keys, checkpoint=checkpoint
            )
            out["order"] = {
                "state": result.state,
                "reason": result.reason,
                "basis": result.basis,
                "evidence": result.evidence,
            }
        _emit(out)
        return EXIT_OK if checked.ok else 1

    log = ReplicatedLog.load(Path(args.dir))

    if args.command == "submit":
        subject = args.subject or args.record
        try:
            commit = log.submit(
                kind=args.kind,
                event_id=args.event_id,
                record_digest=_record_digest(args.record),
                subject_digest=_record_digest(subject),
                recorded_at=args.recorded_at,
            )
        except LogError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE
        if args.out:
            Path(args.out).write_text(json.dumps(commit, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        if args.json or not args.out:
            _emit(commit)
        return EXIT_OK

    if args.command == "checkpoint":
        try:
            document = log.checkpoint()
        except LogError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_NOT_READY
        if args.out:
            Path(args.out).write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        else:
            _emit(document)
        return EXIT_OK

    if args.command == "anchor":
        try:
            _emit(log.inclusion_anchor(args.sequence, _load_json(args.checkpoint)))
        except LogError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE
        return EXIT_OK

    if args.command == "status":
        health = log.health()
        _emit(health)
        return EXIT_OK if health["ordering_ready"] else EXIT_NOT_READY

    if args.command == "recover":
        report = log.recover()
        _emit(report)
        return EXIT_OK if report["ok"] else EXIT_NOT_READY

    if args.command == "advance-epoch":
        try:
            _emit(log.advance_epoch(args.epoch))
        except LogError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_USAGE
        return EXIT_OK

    print(f"error: unknown command {args.command!r}", file=sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover - console entry point
    raise SystemExit(main())
