"""Neutral anchor policy for nti.wimse.interop/3.

This module holds the parts of the revision that are about *other* operators:
which transparency logs a deployment accepts, whether a checkpoint signature
comes from a key the policy pins, whether an inclusion proof reaches the head it
names, and whether the same single-use token has already been redeemed somewhere
else.

Nothing here names a commercial operator. A trust store is a local policy file
that lists roles and log identifiers; the roles are the four neutral interfaces
(transparency log, clearing registry, status anchor, accepted-log trust store).
Any number of qualified operators may fill them.

Two inputs are policy, one is observation:

  trust_store  which logs and checkpoint keys this deployment accepts
  state        checkpoints and redemptions observed elsewhere, used to detect
               equivocation and duplicate redemption

Both are optional. Without a trust store an anchor is self-asserted, which local
mode allows and high-assurance mode refuses.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .canonical import (
    DuplicateKeyError,
    canonical_bytes,
    key_id,
    loads_strict,
    sha256_hex,
    verify_inclusion,
)

TRUST_STORE_SCHEMA = "nti.trust.accepted-logs/1"
ANCHOR_STATE_SCHEMA = "nti.anchor.state/1"

LOCAL = "local"
HIGH_ASSURANCE = "high-assurance"
MODES = (LOCAL, HIGH_ASSURANCE)

ROLES = (
    "transparency-log",
    "clearing-registry",
    "status-anchor",
    "accepted-log-trust-store",
)

ANCHOR_KEYS = (
    "log_id",
    "policy_id",
    "tree_size",
    "tree_head",
    "leaf",
    "leaf_index",
    "inclusion_path",
    "beacon_round",
    "checkpoint_signature",
)
LEAF_KEYS = ("attempt_id", "jti", "receipt_id", "global_sequence")
CHECKPOINT_SIGNATURE_KEYS = ("alg", "key_id", "value")


@dataclass
class Layer:
    """One verdict layer's failures and unknowns, kept apart on purpose."""

    failures: list[str] = field(default_factory=list)
    undecidable: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def load_json(path: str, expected_schema: str, what: str) -> dict:
    """Read a policy or state file, refusing one that does not say what it is."""
    try:
        document = loads_strict(Path(path).read_text(encoding="utf-8"))
    except DuplicateKeyError as exc:
        raise DuplicateKeyError(exc.key, what) from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{what}: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"{what}: expected a JSON object")
    if document.get("schema") != expected_schema:
        raise ValueError(f"{what}: schema is {document.get('schema')!r}, expected {expected_schema!r}")
    return document


def checkpoint_statement(anchor: dict) -> bytes:
    """What a checkpoint signature covers: the log, the size, the head and the round.

    The statement is rebuilt from the receipt, so a checkpoint cannot be
    re-attributed to a different log or round without invalidating it.
    """
    return canonical_bytes(
        {
            "log_id": anchor.get("log_id"),
            "tree_size": anchor.get("tree_size"),
            "tree_head": anchor.get("tree_head"),
            "beacon_round": anchor.get("beacon_round"),
        }
    )


def accepted(trust_store: dict, log_id) -> dict | None:
    for entry in trust_store.get("accepted") or []:
        if isinstance(entry, dict) and entry.get("log_id") == log_id:
            return entry
    return None


def accepted_status_source(trust_store: dict, source_id) -> dict | None:
    for entry in trust_store.get("status_anchors") or []:
        if isinstance(entry, dict) and entry.get("source_id") == source_id:
            return entry
    return None


def check_anchor(
    *,
    receipt: dict,
    anchor,
    trust_store: dict | None,
    state: dict | None,
    mode: str,
    verify,
) -> Layer:
    """The non-equivocation layer: inclusion, checkpoint signature, accepted log."""
    layer = Layer()

    if anchor is None:
        if mode == HIGH_ASSURANCE:
            layer.undecidable.append(
                "no anchor: the receipt is self-asserted, and this mode requires a checkpoint "
                "from an accepted neutral log"
            )
        else:
            layer.notes.append(
                "no anchor: local mode allows an offline receipt, so no non-equivocation claim is made"
            )
        return layer

    if not isinstance(anchor, dict):
        layer.undecidable.append("anchor is not an object")
        return layer
    absent = [key for key in ANCHOR_KEYS if key not in anchor]
    if absent:
        layer.undecidable.append(
            f"anchor is missing {', '.join(absent)}: no inclusion or checkpoint claim can be checked"
        )
        return layer
    leaf = anchor["leaf"]
    if not isinstance(leaf, dict):
        layer.undecidable.append("anchor.leaf is not an object")
        return layer
    absent = [key for key in LEAF_KEYS if key not in leaf]
    if absent:
        layer.undecidable.append(f"anchor.leaf is missing {', '.join(absent)}")
        return layer
    if not isinstance(anchor["tree_size"], int) or not isinstance(anchor["leaf_index"], int):
        layer.undecidable.append("tree_size or leaf_index is not an integer")
        return layer
    if not isinstance(anchor["inclusion_path"], list):
        layer.undecidable.append("inclusion_path is not a list")
        return layer

    leaf_hex = sha256_hex(canonical_bytes(leaf))
    if not verify_inclusion(
        leaf_hex,
        anchor["leaf_index"],
        anchor["tree_size"],
        anchor["inclusion_path"],
        anchor["tree_head"],
    ):
        layer.failures.append(
            "inclusion proof does not rebuild the checkpoint head: the redemption is not in the "
            "log this receipt names"
        )

    if trust_store is None:
        if mode == HIGH_ASSURANCE:
            layer.undecidable.append(
                "no accepted-log policy supplied, so no checkpoint can be attributed to a neutral operator"
            )
        else:
            layer.notes.append(
                "anchor is self-asserted: no accepted-log policy was supplied, so the checkpoint "
                "is not attributable to a neutral operator"
            )
    else:
        entry = accepted(trust_store, anchor["log_id"])
        if entry is None:
            layer.undecidable.append(
                f"log {anchor['log_id']!r} is not in the accepted trust store: the checkpoint is self-asserted"
            )
        elif entry.get("status", "accepted") != "accepted":
            layer.undecidable.append(
                f"log {anchor['log_id']!r} is listed with status {entry.get('status')!r}, not accepted"
            )
        else:
            if anchor["policy_id"] != trust_store.get("policy_id"):
                layer.undecidable.append(
                    f"anchor names policy {anchor['policy_id']!r}, the trust store is "
                    f"{trust_store.get('policy_id')!r}: the receipt was anchored against a different policy"
                )
            signature = anchor["checkpoint_signature"]
            if not isinstance(signature, dict) or any(
                key not in signature for key in CHECKPOINT_SIGNATURE_KEYS
            ):
                layer.undecidable.append(
                    f"checkpoint_signature must carry {', '.join(CHECKPOINT_SIGNATURE_KEYS)}"
                )
            else:
                pinned = {
                    item.get("key_id"): item
                    for item in entry.get("checkpoint_keys") or []
                    if isinstance(item, dict)
                }
                key = pinned.get(signature["key_id"])
                if key is None:
                    layer.undecidable.append(
                        f"checkpoint key {signature['key_id']!r} is not pinned by policy for "
                        f"{anchor['log_id']!r}: the signature comes from a key this deployment does not accept"
                    )
                else:
                    try:
                        pk = bytes.fromhex(key.get("public_key") or "")
                    except ValueError:
                        pk = b""
                    if not pk:
                        layer.undecidable.append("the pinned checkpoint key is not valid hex")
                    else:
                        if key_id(pk) != signature["key_id"]:
                            layer.failures.append(
                                "checkpoint key_id does not match the public key pinned under that name"
                            )
                        if not verify(
                            signature["alg"], pk, signature["value"], checkpoint_statement(anchor)
                        ):
                            layer.failures.append(
                                f"{signature['alg']} checkpoint signature does not verify over the "
                                "checkpoint statement"
                            )

    for checkpoint in (state or {}).get("checkpoints") or []:
        if not isinstance(checkpoint, dict):
            continue
        if checkpoint.get("log_id") != anchor["log_id"]:
            continue
        if (
            checkpoint.get("tree_size") == anchor["tree_size"]
            and checkpoint.get("tree_head") != anchor["tree_head"]
        ):
            layer.failures.append(
                f"log {anchor['log_id']!r} presented two different heads at size "
                f"{anchor['tree_size']}: the append-only property is violated, which is equivocation"
            )
        if (
            checkpoint.get("tree_head") == anchor["tree_head"]
            and checkpoint.get("tree_size") != anchor["tree_size"]
        ):
            layer.failures.append(
                f"the same head is claimed at size {checkpoint.get('tree_size')} and "
                f"{anchor['tree_size']}: one of the two checkpoints is false"
            )

    for redemption in (state or {}).get("redemptions") or []:
        if not isinstance(redemption, dict):
            continue
        if redemption.get("receipt_id") != receipt.get("receipt_id"):
            continue
        if redemption.get("tree_head") and redemption["tree_head"] != anchor["tree_head"]:
            layer.failures.append(
                "this receipt is anchored under two different heads: the log gave two answers for "
                "one receipt, which is equivocation"
            )

    return layer


def check_clearing(*, receipt: dict, anchor, state: dict | None, mode: str) -> Layer:
    """The single-use layer: one token, one redemption, one place in the order."""
    layer = Layer()

    if anchor is None:
        if mode == HIGH_ASSURANCE:
            layer.undecidable.append(
                "no global ordering proof: single use of the capability token is not established"
            )
        else:
            layer.notes.append(
                "no global ordering proof: local mode allows a receipt that makes no single-use claim"
            )
        return layer

    leaf = anchor.get("leaf") if isinstance(anchor, dict) else None
    if not isinstance(leaf, dict):
        layer.undecidable.append("anchor carries no leaf, so no redemption is named")
        return layer

    if leaf.get("receipt_id") != receipt.get("receipt_id"):
        layer.failures.append(
            "anchor leaf names a different receipt: the ordering proof covers another redemption"
        )
    attempt = (receipt.get("receiver_observation") or {}).get("attempt_id")
    if leaf.get("attempt_id") != attempt:
        layer.failures.append(
            "anchor leaf names a different attempt than the receiver observed"
        )

    jti = leaf.get("jti")
    for redemption in (state or {}).get("redemptions") or []:
        if not isinstance(redemption, dict) or redemption.get("jti") != jti:
            continue
        if redemption.get("log_id") != (anchor.get("log_id") if isinstance(anchor, dict) else None):
            layer.failures.append(
                f"cross-silo duplicate: jti {jti!r} is also anchored in {redemption.get('log_id')!r}, "
                "so one single-use token was redeemed in two logs"
            )
        elif redemption.get("receipt_id") != leaf.get("receipt_id"):
            layer.failures.append(
                f"duplicate redemption: jti {jti!r} is already anchored by receipt "
                f"{redemption.get('receipt_id')!r} at global sequence {redemption.get('global_sequence')}"
            )
        elif redemption.get("global_sequence") != leaf.get("global_sequence"):
            layer.failures.append(
                f"duplicate redemption: jti {jti!r} appears at global sequences "
                f"{redemption.get('global_sequence')} and {leaf.get('global_sequence')}"
            )
        else:
            layer.notes.append(
                f"idempotent: jti {jti!r} at global sequence {leaf.get('global_sequence')} is already "
                "in the clearing view, so this is the same redemption and not a second one"
            )

    return layer
