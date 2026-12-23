"""The consumer reconciles the provider's evidence against the contract.

Four kinds of fact arrive, and they are not interchangeable:

    provider claim              the provider says it delivered
    independently observed      the meter measured something
    cryptographically verified  the receipt and the observation verify
    unverified external effect  whether the customer's work was actually done

Reconciliation combines the first three. It never produces the fourth. A
`MATCHED` result means the verified claim and the verified observation agree with
the contract; it does not mean anybody confirmed the effect in the world.

    python reconcile.py --scenario clean
    python reconcile.py --scenario all --json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import common

sys.path.insert(0, str(common.REPO / "packages" / "nti-three-domain"))

from nti_domain import epistemics, receipts, replay, transport, trust, verify  # noqa: E402

MATCHED = "MATCHED"
MISMATCH = "MISMATCH"
UNVERIFIED = "UNVERIFIED"
DISPUTED = "DISPUTED"

EXIT = {MATCHED: 0, MISMATCH: 1, UNVERIFIED: 2, DISPUTED: 1}


def provider_trust_store() -> dict:
    key = common.load_or_create_key("provider-compute")
    return trust.validate(
        {
            "schema": trust.SCHEMA,
            "policy_id": "org-delta:accepted-providers:2026-12",
            "issuers": [
                {
                    "issuer_id": "org:gamma",
                    "keys": [
                        {
                            "key_id": receipts.key_id_of(key),
                            "public_key": key.public_key_hex(),
                            "status": "active",
                        }
                    ],
                }
            ],
        }
    )


def meter_public_key_hex() -> str:
    return common.load_or_create_key("meter-grid").public_key_hex()


def check_observation(record: dict | None, request: dict) -> dict:
    """Verify the meter's signature and that it measured this request."""
    if not record:
        return {"present": False, "verified": False, "why": "no observation was presented"}
    body = {name: value for name, value in record.items() if name != "signature"}
    try:
        report = verify.verify_signature(
            public_key_hex=meter_public_key_hex(),
            message=receipts.canonical_bytes(body),
            signature_hex=(record.get("signature") or {}).get("value", ""),
        )
    except verify.MalformedEvidence as exc:
        return {"present": True, "verified": False, "why": str(exc)}
    verified = report.get("evidence_verdict") == "PASS"
    if record.get("request_id") != request["request_id"]:
        return {
            "present": True,
            "verified": False,
            "why": f"the observation is about {record.get('request_id')!r}, "
                   f"the request is {request['request_id']!r}",
        }
    return {
        "present": True,
        "verified": verified,
        "units_observed": record.get("units_observed"),
        "source": record.get("source"),
        "recorded_at": record.get("recorded_at"),
        "why": "" if verified else "the meter's signature does not verify",
    }


def reconcile(name: str, *, replay_path: Path | None = None) -> dict:
    contract = common.read_json(common.ORDERS / "contract.json")
    request = common.read_json(common.ORDERS / f"{name}.request.json")
    bundle_path = common.EVIDENCE / f"{name}.bundle.json"
    observation_path = common.EVIDENCE / f"{name}.observation.json"
    observation_record = common.read_json(observation_path) if observation_path.exists() else None

    if not bundle_path.exists():
        return {
            "schema": "nti.reconciliation/1",
            "scenario": name,
            "state": UNVERIFIED,
            "reasons": ["the provider produced no evidence for this request"],
            "facts": {},
        }

    bundle = transport.read(bundle_path)
    receipt = bundle.receipt

    # The consumer's expectation is its own request, hashed by itself. The
    # provider's receipt has to commit to the same thing, or it is evidence
    # about some other job.
    expected = common.request_digest_of(request)
    result = verify.verify_receipt(
        receipt_path=common.write_json(common.RUN / "incoming" / f"{name}.receipt.json", receipt),
        trust_store=provider_trust_store(),
        domain="machine-to-machine",
        replay_store=replay.ReplayStore(
            replay_path or (common.RUN / "state" / f"consumer-{name}.json"), policy="reject"
        ),
    )

    observation = check_observation(observation_record, request)
    effect = receipt.get("action", {})
    claimed_units = (bundle.attachments.get("observation") or {}).get("units_claimed")

    # The receipt commits to a digest of the effect record, which includes the
    # output digest. The consumer recomputes the output digest from the output
    # it received, so a provider that signed a different output is caught here
    # rather than being taken at its word.
    delivered_output = (bundle.attachments.get("observation") or {}).get("output")
    output_matches = None
    if delivered_output is not None:
        effect_record = {
            "request_id": request["request_id"],
            "request_digest": expected,
            "output_digest": receipts.digest_of_effect(delivered_output),
            "units": claimed_units,
        }
        output_matches = receipts.digest_of_effect(effect_record) == effect.get("payload_hash")

    receipt_verified = result.final == verify.PASS
    reasons = []
    state = MATCHED
    result.layers.append(
        verify.Layer(
            "effect_binding",
            verify.PASS if output_matches else verify.FAIL if output_matches is False else verify.INCONCLUSIVE,
            [] if output_matches else [
                "the delivered output and the consumer's own request do not reproduce the effect the "
                "receipt commits to"
            ],
            {"expected_request_digest": expected, "signed_effect": effect.get("payload_hash")},
        )
    )
    if not receipt_verified:
        state = MISMATCH
        reasons.append(
            f"the receipt does not verify ({result.layer('integrity').verdict} integrity, "
            f"{result.layer('issuer_trust').verdict} issuer trust)"
        )
    if output_matches is False:
        state = MISMATCH
        reasons.append(
            "the output the provider delivered is not the output its receipt commits to: "
            f"delivered {receipts.digest_of_effect(delivered_output)}, "
            f"receipt effect {effect.get('payload_hash')}"
        )

    observed_units = observation.get("units_observed")
    if not observation["present"]:
        if state == MATCHED:
            state = UNVERIFIED
        reasons.append(
            "no independent observation was presented, so the delivered quantity rests on the "
            "provider's own account"
        )
    elif not observation["verified"]:
        if state == MATCHED:
            state = UNVERIFIED
        reasons.append(f"the observation could not be relied on: {observation['why']}")
    else:
        if isinstance(observed_units, int) and observed_units < contract["quantity"] - contract.get(
            "tolerance_units", 0
        ):
            state = DISPUTED if claimed_units and claimed_units > observed_units else MISMATCH
            reasons.append(
                f"the meter measured {observed_units} {contract['unit']}, the contract is for "
                f"{contract['quantity']}, and the provider claims {claimed_units}"
            )
        elif isinstance(observed_units, int) and observed_units > contract["quantity"]:
            state = MISMATCH
            reasons.append(
                f"the meter measured {observed_units} {contract['unit']}, more than the "
                f"{contract['quantity']} contracted: the consumer is being asked to accept more than it asked for"
            )

    facts = {
        "provider_claim": epistemics.claim(
            f"delivered {claimed_units} {contract['unit']}", source=common.PROVIDER
        ).as_dict(),
        "independent_observation": (
            epistemics.Statement(
                text=f"measured {observed_units} {contract['unit']}",
                basis=epistemics.INDEPENDENT_OBSERVATION,
                source=observation.get("source"),
            ).as_dict()
            if observation["present"] and observation["verified"]
            else {
                "text": observation.get("why", "no verified observation"),
                "basis": epistemics.PROVIDER_CLAIM,
                "source": None,
            }
        ),
        "cryptographically_verified": epistemics.verified(
            f"receipt {receipt.get('receipt_id')} verifies under an accepted key; "
            f"observation {'verifies' if observation['verified'] else 'does not verify'}",
            source="nti-conformance",
        ).as_dict(),
        "unverified_external_effect": {
            "text": "whether the inference results were useful to the customer",
            "basis": epistemics.PROVIDER_CLAIM,
            "source": None,
            "verified": False,
        },
    }

    return {
        "schema": "nti.reconciliation/1",
        "scenario": name,
        "contract_id": contract["contract_id"],
        "request_id": request["request_id"],
        "state": state,
        "exit_code": EXIT[state],
        "reasons": reasons or ["the verified claim and the verified observation agree with the contract"],
        "quantities": {
            "contracted": contract["quantity"],
            "claimed": claimed_units,
            "observed": observed_units,
            "unit": contract["unit"],
        },
        "verification": result.as_dict(),
        "facts": facts,
        "settlement": {
            "performed": False,
            "note": "no payment, custody or transfer is implemented anywhere in this demonstration",
        },
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="the consumer reconciles service evidence")
    parser.add_argument("--scenario", default="all")
    parser.add_argument("--replay-state", help="the consumer's own record of receipts it has accepted")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    common.ensure_dirs()

    names = ["clean", "quantity-short", "output-mismatch", "no-observation", "dispute"]
    if args.scenario != "all":
        names = [args.scenario]
    worst = 0
    for name in names:
        payload = reconcile(
            name, replay_path=Path(args.replay_state) if args.replay_state else None
        )
        common.write_json(common.REPORTS / f"{name}.reconciliation.json", payload)
        worst = max(worst, payload["exit_code"])
        if args.as_json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"{name}: {payload['state']}")
            for reason in payload["reasons"]:
                print(f"  - {reason}")
            quantities = payload["quantities"]
            print(
                f"  contracted {quantities['contracted']} {quantities['unit']}, "
                f"claimed {quantities['claimed']}, observed {quantities['observed']}"
            )
    return worst


if __name__ == "__main__":
    sys.exit(main())
