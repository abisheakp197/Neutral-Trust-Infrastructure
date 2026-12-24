#!/usr/bin/env python3
"""A published key manifest, so a verifier can pin keys without the bundle.

`nti.key-manifest/1` is a document committed through an ordinary receipt: the
operator that owns keys signs a list of them, and anyone holding that operator's
root key can check the list later. Each entry binds a key identifier to an
identity, a status and a validity window, which is what lets a verifier answer
three questions a bare public key cannot:

* is this signing key one the operator publishes at all?
* was it live when the receipt was issued?
* is the identity in the receipt the identity that key belongs to?

The binding is the point. Without it, a receipt that says `signer_id:
org:firecrawl` is taken at its word; with it, that name has to belong to the key
that signed.
"""
from __future__ import annotations

from datetime import datetime, timezone

from nti_conformance.canonical import key_id

DOCUMENT = "nti.key-manifest/1"
ALGORITHM = "ML-DSA-87"
STATUSES = ("active", "retired", "revoked")


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(moment: str | None) -> datetime | None:
    if not moment:
        return None
    try:
        return datetime.strptime(moment, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def entry(
    key,
    identity: str,
    *,
    status: str = "active",
    valid_from: datetime | None = None,
    valid_until: datetime | None = None,
) -> dict:
    if status not in STATUSES:
        raise ValueError(f"unknown status {status!r}")
    public = bytes.fromhex(key.public_key_hex())
    return {
        "key_id": key_id(public),
        "identity": identity,
        "algorithm": ALGORITHM,
        "status": status,
        "valid_from": iso(valid_from) if valid_from else None,
        "valid_until": iso(valid_until) if valid_until else None,
    }


def build_manifest(*, issuer: str, entries: list[dict], now: datetime) -> dict:
    return {
        "document": DOCUMENT,
        "issuer": issuer,
        "issued_at": iso(now),
        "keys": entries,
    }


def write_manifest(
    out,
    *,
    issuer: str,
    entries: list[dict],
    root_key,
    root_identity: str,
    now: datetime,
) -> dict:
    """Write keys.json, its receipt signed by the root key, and the root key file.

    The root key file ships next to the bundle so the sample verifies unattended.
    A real deployment pins the root out of band; `verify_bundle.py --root-key`
    takes it from wherever the operator publishes it.
    """
    import make_bundle

    document = build_manifest(issuer=issuer, entries=entries, now=now)
    path = out / "keys.json"
    make_bundle.write_json(path, document)

    receipt = make_bundle.build_receipt(
        response=document,
        receipt_id="key-manifest",
        attempt_id="key-manifest",
        url=f"keys:{issuer}",
        key=root_key,
        now=now,
        signer_id=root_identity,
        actor=f"agent:key-distributor@{root_identity}",
        source_id=f"caller:{root_identity}:key-distributor",
        source_version="nti-key-distributor/1",
        log_id=f"log:{issuer}:keys",
        capability_id="nti:key-manifest",
        tool="key_manifest",
    )
    receipt_path = out / "receipts" / "key-manifest.json"
    make_bundle.write_json(receipt_path, receipt)

    (out / "root-public-key.hex").write_text(root_key.public_key_hex() + "\n")
    return document


def lookup(document: dict, signing_key_id: str) -> dict | None:
    for candidate in document.get("keys") or []:
        if candidate.get("key_id") == signing_key_id:
            return candidate
    return None


def status_at(entry: dict, issued_at: str) -> tuple[bool, str]:
    """Was this key usable for a receipt issued at `issued_at`?

    A retired key still validates receipts it signed while it was live: retirement
    stops new use, it does not rewrite history. Revocation is different, and is
    treated as making the key unusable for every receipt.
    """
    moment = parse(issued_at)
    if moment is None:
        return False, f"issued_at {issued_at!r} is not an RFC 3339 timestamp, so the key window cannot be checked"
    status = entry.get("status")
    if status == "revoked":
        return False, f"key {entry.get('key_id')} is revoked"
    if status not in STATUSES:
        return False, f"key {entry.get('key_id')} has status {status!r}, which this verifier does not interpret"
    start = parse(entry.get("valid_from"))
    end = parse(entry.get("valid_until"))
    if start and moment < start:
        return False, f"key {entry.get('key_id')} is not valid until {entry.get('valid_from')}"
    if end and moment > end:
        verb = "retired at" if status == "retired" else "expired at"
        return False, f"receipt was issued at {issued_at}, after the key {verb} {entry.get('valid_until')}"
    return True, ""
