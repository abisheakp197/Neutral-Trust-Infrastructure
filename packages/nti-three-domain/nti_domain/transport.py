"""Moving evidence between two organizations without a shared database.

The requirement is that the receiver verifies without reaching into the
producer's private audit store. That rules out an API where the verifier asks the
producer questions, and leaves a portable bundle: one file that carries the
receipt, whatever authority was presented with it, and the provenance a reader
needs to see where it came from.

Schema, `nti.evidence.bundle/1`:

    {"schema": "nti.evidence.bundle/1",
     "bundle_id": "sha256:...",
     "domain": "org-to-org" | "agent-to-agent" | "machine-to-machine",
     "created_at": "...",
     "receipt": {...},
     "attachments": {"authorizations": [...], "delegation": {...},
                     "parent_delegation": {...}, "observation": {...}},
     "provenance": {"producer": "org:alpha", "channel": "file"}}

`bundle_id` is a content address over the receipt and every attachment, so a
bundle that was edited in transit has a different id than the one that was sent,
and the receiver can compare it with what the sender published. It is not a
signature: only the receipt and any signed attachments are signed. The bundle id
protects against accidental corruption and against a swapped attachment, and it
is honest about being nothing more than a checksum over named parts.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nti_conformance.canonical import DuplicateKeyError, canonical_bytes, loads_strict, sha256_hex

SCHEMA = "nti.evidence.bundle/1"
DOMAINS = ("org-to-org", "agent-to-agent", "machine-to-machine")
# The named parts a bundle may carry. A chain is two delegations, so the parent
# is its own part rather than a private field inside the child.
ATTACHMENTS = (
    "authorizations",
    "delegation",
    "parent_delegation",
    "observation",
    "contract",
)


class BundleError(ValueError):
    pass


def bundle_id(receipt: dict, attachments: dict | None) -> str:
    material = {"receipt": receipt, "attachments": attachments or {}}
    return "sha256:" + sha256_hex(canonical_bytes(material))


@dataclass
class Bundle:
    domain: str
    receipt: dict
    attachments: dict
    created_at: str
    producer: str
    channel: str = "file"
    bundle_id: str = ""

    def __post_init__(self):
        if self.domain not in DOMAINS:
            raise BundleError(f"{self.domain!r} is not one of {DOMAINS}")
        unknown = set(self.attachments) - set(ATTACHMENTS)
        if unknown:
            raise BundleError(f"unknown attachment kinds: {sorted(unknown)}")
        computed = bundle_id(self.receipt, self.attachments)
        if self.bundle_id and self.bundle_id != computed:
            raise BundleError(
                f"bundle_id {self.bundle_id} does not match its content ({computed}): "
                "the bundle was edited after it was built"
            )
        self.bundle_id = computed

    def as_dict(self):
        return {
            "schema": SCHEMA,
            "bundle_id": self.bundle_id,
            "domain": self.domain,
            "created_at": self.created_at,
            "receipt": self.receipt,
            "attachments": self.attachments,
            "provenance": {"producer": self.producer, "channel": self.channel},
        }

    def write(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.as_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return target

    @property
    def receipt_id(self) -> str | None:
        return self.receipt.get("receipt_id")


def read(path: str | Path) -> Bundle:
    raw = Path(path).read_text(encoding="utf-8")
    try:
        document = loads_strict(raw)
    except DuplicateKeyError as exc:
        raise BundleError(f"{path} carries {exc.key!r} twice: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BundleError(f"{path} is not JSON: {exc}") from exc
    return from_dict(document)


def from_dict(document: Any) -> Bundle:
    if not isinstance(document, dict):
        raise BundleError("a bundle is a JSON object")
    if document.get("schema") != SCHEMA:
        raise BundleError(f"bundle schema is {document.get('schema')!r}, expected {SCHEMA}")
    receipt = document.get("receipt")
    if not isinstance(receipt, dict):
        raise BundleError("a bundle carries no receipt object")
    attachments = document.get("attachments") or {}
    if not isinstance(attachments, dict):
        raise BundleError("attachments must be an object")
    provenance = document.get("provenance") or {}
    if not isinstance(provenance, dict) or not provenance.get("producer"):
        raise BundleError("a bundle names no producer in its provenance")
    return Bundle(
        domain=document.get("domain"),
        receipt=receipt,
        attachments=attachments,
        created_at=document.get("created_at") or "",
        producer=provenance["producer"],
        channel=provenance.get("channel", "file"),
        bundle_id=document.get("bundle_id") or "",
    )


def export_receipt(receipt: dict, path: str | Path) -> Path:
    """A bare receipt, for a receiver that only wants the signed object."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def import_receipt(path: str | Path) -> dict:
    raw = Path(path).read_text(encoding="utf-8")
    try:
        receipt = loads_strict(raw)
    except DuplicateKeyError as exc:
        raise BundleError(f"{path} carries {exc.key!r} twice: {exc}") from exc
    if not isinstance(receipt, dict):
        raise BundleError(f"{path} is not a receipt object")
    return receipt
