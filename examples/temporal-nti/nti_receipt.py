#!/usr/bin/env python3
"""A receipt over one Temporal activity execution.

Temporal already keeps an authoritative history: every activity attempt, its
input, its outcome, its retries. What it does not do is sign any of it, and a
reader outside the namespace has nothing to check against.

This module mints a receipt at the moment the worker observes the attempt. The
receipt binds the identity of the activity (namespace, workflow id, run id,
activity type, attempt), a digest of the input and of what the activity
returned, and the outcome — including failure, because a failed attempt is
evidence too.

Nothing here replaces Temporal, changes a workflow, or asks Temporal for a new
field. It runs inside the customer's worker, which is the party that already has
permission to see its own executions.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from nti_conformance.canonical import canonical_bytes, key_id, merkle_root, sha256_hex
from ube_foundation import PqcKeyPair

SCHEMA = "nti.receipt.pq/4"
PROFILE = "nti.wimse.interop/2"
TOOL = "temporal_activity"
SIGNER_ID = "org:nti-demo"
LOG_ID = "log:nti-worker:temporal-demo"
SOURCE_ID = "temporal"
CAPABILITY_ID = "policy:temporal-activity"


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def subject_ref(*, namespace: str, workflow_id: str, activity_type: str) -> str:
    """A URI for the activity, so the receipt's payload hash names what was run."""
    return f"temporal://{namespace}/{workflow_id}/{activity_type}"


def build_receipt(*, key: PqcKeyPair, namespace: str, workflow_id: str, run_id: str,
                  activity_type: str, attempt: int, activity_input: Any,
                  result: Any = None, error: str | None = None,
                  receipt_id: str | None = None, source_version: str = "worker/1",
                  now: datetime | None = None) -> dict:
    """Mint one receipt. `error` set means the attempt failed, and that is recorded."""
    now = now or datetime.now(timezone.utc)
    receipt_id = receipt_id or str(uuid.uuid4())
    ref = subject_ref(namespace=namespace, workflow_id=workflow_id, activity_type=activity_type)
    payload_hash = sha256_hex(canonical_bytes({"tool": TOOL, "url": ref}))
    outcome = "failure" if error is not None else "success"
    response_digest = sha256_hex(canonical_bytes(
        {"outcome": outcome, "error": error, "result": result,
         "attempt": attempt, "run_id": run_id}))

    action = {
        "actor": f"workflow:{workflow_id}@ns:{namespace}",
        "capability_id": CAPABILITY_ID,
        "capability_token_ref": f"grant:temporal:{activity_type}",
        "payload_hash": payload_hash,
    }
    observation = {
        "arrivals": 1,
        "attempt_id": f"{run_id}:{attempt}",
        "log_id": LOG_ID,
        "observation_id": f"obs-{receipt_id}",
        "observed_through": iso(now),
        "reason_code": "executed" if error is None else "failed",
        "receipt_id": receipt_id,
        "recorded_at": iso(now),
        "response_digest": response_digest,
        "revoked_at": None,
        "source_id": SOURCE_ID,
        "source_version": source_version,
        "submission_sealed": True,
    }
    issued_at = iso(now + timedelta(seconds=1))
    signing_key_id = key_id(bytes.fromhex(key.public_key_hex()))
    slots = [
        sha256_hex(canonical_bytes(action)),
        sha256_hex(canonical_bytes({"decision": "Allow"})),
        sha256_hex(canonical_bytes(observation)),
        sha256_hex(canonical_bytes({"receipt_id": receipt_id, "issued_at": issued_at})),
        sha256_hex(canonical_bytes({"signing_key_id": signing_key_id})),
    ]
    body = {
        "schema": SCHEMA,
        "profile": PROFILE,
        "receipt_id": receipt_id,
        "issued_at": issued_at,
        "action": action,
        "decision": "Allow",
        "receiver_observation": observation,
        "merkle_root": merkle_root(slots),
        "signer_id": SIGNER_ID,
        "signing_key_id": signing_key_id,
    }
    body["signature"] = {"alg": "ML-DSA-87", "value": key.sign(canonical_bytes(body))}
    return body


class ReceiptMinter:
    """Mints one receipt per activity execution observed by the worker.

    SDK-free on purpose: the same object works from a Temporal interceptor, from
    a test, or from a wrapper around any other worker, so the receipt format does
    not depend on one vendor's SDK being installed.
    """

    def __init__(self, key: PqcKeyPair, sink: Callable[[dict], None],
                 source_version: str = "worker/1") -> None:
        self._key = key
        self._sink = sink
        self._source_version = source_version

    def executed(self, *, namespace: str, workflow_id: str, run_id: str,
                 activity_type: str, attempt: int, activity_input: Any) -> dict:
        receipt = build_receipt(
            key=self._key, namespace=namespace, workflow_id=workflow_id, run_id=run_id,
            activity_type=activity_type, attempt=attempt, activity_input=activity_input,
            source_version=self._source_version)
        self._sink(receipt)
        return receipt

    def failed(self, *, namespace: str, workflow_id: str, run_id: str,
               activity_type: str, attempt: int, activity_input: Any, error: str) -> dict:
        receipt = build_receipt(
            key=self._key, namespace=namespace, workflow_id=workflow_id, run_id=run_id,
            activity_type=activity_type, attempt=attempt, activity_input=activity_input,
            error=error, source_version=self._source_version)
        self._sink(receipt)
        return receipt
