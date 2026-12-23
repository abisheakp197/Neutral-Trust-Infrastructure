"""Prove that nothing bypassed the log.

A hash chain proves that no entry among the entries it holds was edited or
deleted. It says nothing about a call that never reached the proxy: an agent with
a direct route to the server, a second gateway, a retry that skipped the gate.
The chain is complete about itself and silent about everything else.

Completeness needs a second, independent record: the tool server's own log. This
module reconciles the two and names the three ways they can disagree:

    call without a receipt    the server ran something the gate never authorised
    receipt without a call    the gate allowed something the server never saw
    execution after a denial  the server ran a call the gate refused

The first and third are what a bypass looks like from the outside. The second is
what a mis-routed or fabricated receipt looks like. A refusal that never reached
the server is not a disagreement, so denied receipts are counted and not flagged.

Both sides are joined on the tool name and the digest of the canonical
arguments, not on the JSON-RPC id: ids are chosen by the client, repeat across a
session, and are the first thing an attacker would control. The tool is part of
the join because `read_file` and `delete_file` called with the same path hash to
the same arguments, and only one of those calls should match a receipt.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .jsonstrict import DuplicateKeyError, canonical_bytes, loads_strict
from .redact import digest_of

CLEAN = "clean"
BYPASS = "bypass"
UNEXPLAINED = "receipt_without_call"
EXECUTED_AFTER_DENIAL = "executed_after_denial"


def _each_line(path):
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                document = loads_strict(line)
            except DuplicateKeyError as exc:
                raise ValueError(f"{path} line {number}: {exc}") from exc
            except ValueError as exc:
                raise ValueError(f"{path} line {number}: not JSON: {exc}") from exc
            if not isinstance(document, dict):
                raise ValueError(f"{path} line {number}: expected an object")
            yield number, document


def ledger_digest(entry: dict) -> str | None:
    """The arguments digest for a server-side ledger entry.

    A server that already writes digests can hand them over directly; one that
    writes the arguments gets them hashed the same way the gate hashes them, so
    the two agree without the server knowing anything about this format.
    """
    if isinstance(entry.get("args_sha256"), str) and len(entry["args_sha256"]) == 64:
        return entry["args_sha256"]
    if "args" in entry:
        return digest_of(entry["args"])
    return None


def reconcile(receipts_path, ledger_path) -> dict:
    receipts = list(_each_line(receipts_path))
    ledger = list(_each_line(ledger_path))

    by_digest: dict[str, list[dict]] = {}
    for _number, record in receipts:
        digest = record.get("args_sha256")
        if isinstance(digest, str):
            by_digest.setdefault(digest, []).append(record)

    findings: dict[str, list[dict]] = {BYPASS: [], UNEXPLAINED: [], EXECUTED_AFTER_DENIAL: []}
    matched: list[dict] = []
    seen_digests: dict[str, int] = {}

    for number, entry in ledger:
        digest = ledger_digest(entry)
        if digest is None:
            raise ValueError(f"{ledger_path} line {number}: no args_sha256 and no args")
        seen_digests[digest] = seen_digests.get(digest, 0) + 1
        candidates = [
            record for record in by_digest.get(digest, []) if record.get("tool") == entry.get("tool")
        ]
        if not candidates:
            findings[BYPASS].append(
                {
                    "ledger_line": number,
                    "tool": entry.get("tool"),
                    "args_sha256": digest,
                    "why": "the server ran this call and the receipt log has no record of it",
                }
            )
            continue
        allowed = [record for record in candidates if record.get("decision") == "Allow"]
        if not allowed:
            findings[EXECUTED_AFTER_DENIAL].append(
                {
                    "ledger_line": number,
                    "tool": entry.get("tool"),
                    "args_sha256": digest,
                    "receipt": candidates[0].get("hash"),
                    "why": "the gate refused this call and the server ran it anyway",
                }
            )
            continue
        matched.append(
            {
                "ledger_line": number,
                "receipt": allowed[0].get("hash"),
                "tool": entry.get("tool"),
                "args_sha256": digest,
            }
        )

    matched_digests = {item["args_sha256"] for item in matched}
    refused = 0
    for _number, record in receipts:
        digest = record.get("args_sha256")
        if record.get("decision") != "Allow":
            refused += 1
            continue
        if digest not in seen_digests:
            findings[UNEXPLAINED].append(
                {
                    "receipt": record.get("hash"),
                    "tool": record.get("tool"),
                    "args_sha256": digest,
                    "why": "the gate allowed this call and the server's log has no matching entry",
                }
            )

    repeated = {digest: count for digest, count in seen_digests.items() if count > 1}
    verdict = CLEAN
    if findings[BYPASS] or findings[EXECUTED_AFTER_DENIAL]:
        verdict = BYPASS
    elif findings[UNEXPLAINED]:
        verdict = UNEXPLAINED

    return {
        "verdict": verdict,
        "receipts": len(receipts),
        "ledger_entries": len(ledger),
        "matched": len(matched),
        "refused_never_forwarded": refused,
        "findings": findings,
        "matched_digests": len(matched_digests),
        "repeated_argument_sets": repeated,
    }


def exit_code(report) -> int:
    """0 clean, 1 a call ran without authorisation, 2 an allowed call has no record."""
    if report["verdict"] == CLEAN:
        return 0
    if report["verdict"] == BYPASS:
        return 1
    return 2
