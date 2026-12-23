"""Shared plumbing for the machine-to-machine demonstration.

Three independent machine parties, three keys:

    provider:compute@org:gamma   runs the job and signs the receipt
    consumer:buyer@org:delta     placed the order and does the reconciling
    meter:grid@org:epsilon       an independent observer of what was consumed

The meter is a separate operator on purpose. A provider's own telemetry is a
claim, and a demonstration that treats it as an observation would be teaching
the opposite of the point.

No money moves anywhere in this directory. The contract has a price because a
real contract does; nothing here charges, settles, holds or transfers funds.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "packages" / "nti-three-domain"))

from nti_domain import receipts  # noqa: E402

RUN = HERE / "run"
KEYS = RUN / "keys"
ORDERS = RUN / "orders"
EVIDENCE = RUN / "evidence"
REPORTS = RUN / "reports"
STATE = RUN / "state"

PROVIDER = "provider:compute@org:gamma"
CONSUMER = "consumer:buyer@org:delta"
METER = "meter:grid@org:epsilon"

SERVICE = "service:batch-inference"
UNIT = "gpu-second"
CONTRACT_ID = "contract:batch-2026-12"
QUANTITY = 2400
PRICE_PER_UNIT = "0.0004"          # recorded, never charged
REQUEST_ID = "req-2026-12-22-0001"

ISSUED_AT = "2026-12-22T09:00:00Z"
OBSERVED_AT = "2026-12-22T09:06:00Z"


def ensure_dirs() -> None:
    for path in (KEYS, ORDERS, EVIDENCE, REPORTS, STATE):
        path.mkdir(parents=True, exist_ok=True)


def load_or_create_key(name: str):
    from ube_foundation import PqcKeyPair

    ensure_dirs()
    path = KEYS / f"{name}.json"
    if path.exists():
        return PqcKeyPair.from_json(path.read_text(encoding="utf-8"))
    key = PqcKeyPair()
    path.write_text(key.to_json(), encoding="utf-8")
    os.chmod(path, 0o600)
    return key


def publish(name: str) -> Path:
    key = load_or_create_key(name)
    path = KEYS / f"{name}.pub"
    path.write_text(key.public_key_hex() + "\n", encoding="utf-8")
    return path


def write_json(path: Path, document) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def read_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def contract() -> dict:
    """The agreed service conditions. The consumer holds this before the job runs."""
    return {
        "schema": "nti.service-contract/1",
        "contract_id": CONTRACT_ID,
        "service_id": SERVICE,
        "unit": UNIT,
        "quantity": QUANTITY,
        "tolerance_units": 0,
        "price_per_unit": PRICE_PER_UNIT,
        "currency": "USD",
        "output_rule": "sha256 of the canonical JSON output",
        "must_observe": True,
        "note": "the price is recorded for reconciliation only; nothing here settles a payment",
    }


def service_request(request_id: str = REQUEST_ID, quantity: int = QUANTITY) -> dict:
    """The consumer's own record of what it asked for. The provider never edits it."""
    request = {
        "schema": "nti.service-request/1",
        "request_id": request_id,
        "contract_id": CONTRACT_ID,
        "service_id": SERVICE,
        "quantity": quantity,
        "unit": UNIT,
        "input": {"prompts": 1200, "batch": 2, "model": "nti-demo-v1"},
        "requested_at": ISSUED_AT,
        "consumer": CONSUMER,
    }
    request["request_digest"] = request_digest_of(request)
    return request


def request_digest_of(request: dict) -> str:
    """The digest of the request without its own digest field.

    Including the field would make the digest describe a document that contains
    the digest, which nobody can recompute from the request as sent.
    """
    body = {name: value for name, value in request.items() if name != "request_digest"}
    return receipts.digest_of_effect(body)


def run_job(request: dict) -> dict:
    """The job. Deterministic, so the demonstration can be compared between runs."""
    prompts = request["input"]["prompts"]
    return {
        "outputs": [f"result-{index:04d}" for index in range(1, prompts + 1)],
        "model": request["input"]["model"],
        "units_consumed": request["quantity"],
    }


def receipt_for(*, key, request: dict, output: dict, units: int, receipt_id: str,
                issued_at: str = ISSUED_AT, decision: str = "Allow") -> dict:
    effect = {
        "request_id": request["request_id"],
        "request_digest": request["request_digest"],
        "output_digest": receipts.digest_of_effect(output),
        "units": units,
    }
    return receipts.build(
        action=receipts.action(
            actor=PROVIDER,
            capability_id=CONTRACT_ID,
            capability_token_ref=request["request_id"],
            effect=effect,
            signer_id="org:gamma",
        ),
        decision=decision,
        observed_status=receipts.observed_status(
            reported_mode="policy_constant",
            reason_code="executed",
            source_id="receiver:org:gamma:batch-host",
            response={"completed": True, "units": units},
            recorded_at=issued_at,
        ),
        signing_key=key,
        receipt_id=receipt_id,
        issued_at=issued_at,
    )


def observation(*, key, request: dict, units: int, source: str = METER,
                recorded_at: str = OBSERVED_AT) -> dict:
    """The meter's signed record of what it measured.

    It signs canonical bytes of the record without the signature, with the same
    canonicalisation the receipts use, so one implementation of "the bytes" is
    enough for both.
    """
    body = {
        "schema": "nti.meter-observation/1",
        "request_id": request["request_id"],
        "unit": UNIT,
        "units_observed": units,
        "source": source,
        "recorded_at": recorded_at,
    }
    signature = key.sign_bytes(receipts.canonical_bytes(body))
    return {**body, "signature": {"alg": "ML-DSA-87", "value": signature.hex(),
                                  "key_id": receipts.key_id_of(key)}}
