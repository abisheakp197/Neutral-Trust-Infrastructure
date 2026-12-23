"""The provider service: accept a request, do the work, sign what it did.

Idempotency is handled here, at the provider, because that is where a repeated
request would otherwise run a second job. The ledger is the provider's own, keyed
by request id, and a repeat returns the first result instead of doing the work
again. A repeated *receipt* is a different question and is answered by the
consumer's replay memory.

    python provider.py --scenario clean
    python provider.py --scenario all
"""

from __future__ import annotations

import argparse
import sys

import common

sys.path.insert(0, str(common.REPO / "packages" / "nti-three-domain"))

from nti_domain import receipts, transport  # noqa: E402

RECEIPT_IDS = {
    "clean": "b3d10000-3000-4000-8000-000000000001",
    "quantity-short": "b3d10000-3000-4000-8000-000000000002",
    "output-mismatch": "b3d10000-3000-4000-8000-000000000003",
    "no-observation": "b3d10000-3000-4000-8000-000000000004",
    "dispute": "b3d10000-3000-4000-8000-000000000005",
    "replayed-request": "b3d10000-3000-4000-8000-000000000006",
}

# Each scenario is a separate job with its own request id, except the replay,
# which deliberately reuses the first one: that is how idempotency is shown.
REQUEST_IDS = {
    "clean": "req-2026-12-22-0001",
    "quantity-short": "req-2026-12-22-0002",
    "output-mismatch": "req-2026-12-22-0003",
    "no-observation": "req-2026-12-22-0004",
    "dispute": "req-2026-12-22-0005",
    "replayed-request": "req-2026-12-22-0001",
}

# What the provider claims it did, per scenario. The claim is the provider's
# account; the reconciliation compares it with what the meter measured.
CLAIMED_UNITS = {
    "clean": common.QUANTITY,
    "quantity-short": 1000,                 # the provider admits a short run
    "output-mismatch": common.QUANTITY,
    "no-observation": common.QUANTITY,
    "dispute": common.QUANTITY,             # claims full delivery...
    "replayed-request": common.QUANTITY,
}


def ledger_path():
    return common.STATE / "provider-ledger.json"


def load_ledger() -> dict:
    path = ledger_path()
    if path.exists():
        return common.read_json(path)
    return {"schema": "nti.provider-ledger/1", "requests": {}}


def save_ledger(ledger: dict) -> None:
    common.write_json(ledger_path(), ledger)


def handle(request: dict, *, units: int, receipt_id: str, output: dict | None = None) -> dict:
    """One request, one job, one receipt, at most once."""
    ledger = load_ledger()
    known = ledger["requests"].get(request["request_id"])
    if known is not None:
        # A repeat is answered with the original result. The provider does not
        # run the job again, and does not mint a second receipt for it.
        return {"duplicate": True, "receipt_id": known["receipt_id"], "job_runs": known["job_runs"]}

    key = common.load_or_create_key("provider-compute")
    output = output if output is not None else common.run_job(request)
    receipt = common.receipt_for(
        key=key, request=request, output=output, units=units, receipt_id=receipt_id
    )
    ledger["requests"][request["request_id"]] = {
        "receipt_id": receipt_id,
        "job_runs": 1,
        "units_claimed": units,
        "output_digest": receipts.digest_of_effect(output),
    }
    save_ledger(ledger)
    return {"duplicate": False, "receipt": receipt, "output": output, "job_runs": 1}


def write_evidence(name: str, request: dict, result: dict, delivered: dict | None = None) -> Path:
    bundle = transport.Bundle(
        domain="machine-to-machine",
        receipt=result["receipt"],
        attachments={
            "contract": common.contract(),
            "observation": {
                "kind": "provider_claim",
                "source": common.PROVIDER,
                "units_claimed": CLAIMED_UNITS[name],
                # `output` is what actually reached the consumer. For most cases
                # it is the same object the receipt commits to; the mismatch case
                # delivers something else, which is the only way a digest can
                # catch a substitution.
                "output": delivered if delivered is not None else result["output"],
                "note": "the provider's own telemetry; not an independent measurement",
            },
        },
        created_at=common.ISSUED_AT,
        producer=common.PROVIDER,
    )
    return common.write_json(common.EVIDENCE / f"{name}.bundle.json", bundle.as_dict())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="the provider service")
    parser.add_argument("--scenario", default="all")
    args = parser.parse_args(argv)
    common.ensure_dirs()
    common.publish("provider-compute")
    common.write_json(common.ORDERS / "contract.json", common.contract())

    names = list(RECEIPT_IDS) if args.scenario == "all" else [args.scenario]
    for name in names:
        request = common.service_request(REQUEST_IDS[name])
        common.write_json(common.ORDERS / f"{name}.request.json", request)
        units = CLAIMED_UNITS[name]
        output = common.run_job(request)
        delivered = output
        if name == "output-mismatch":
            # The receipt commits to the full output; what arrives is truncated.
            # The receipt is genuine and the artifact is not the one it names.
            delivered = {**output, "outputs": output["outputs"][:100]}
        result = handle(request, units=units, receipt_id=RECEIPT_IDS[name], output=output)
        if result["duplicate"]:
            print(f"{name}: request {request['request_id']} already handled "
                  f"(receipt {result['receipt_id']}, job runs {result['job_runs']})")
            continue
        path = write_evidence(name, request, result, delivered)
        print(f"{name}: job run, receipt {result['receipt']['receipt_id']}, evidence {path.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
