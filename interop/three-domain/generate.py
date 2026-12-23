"""Regenerate the neutral vectors for the three-domain documents.

Run this only when a schema changes on purpose. The output is the file another
implementation reads, so a change here is a contract change, not a fixture
refresh.

The key in `keys/vector-signer.json` is a test key. It exists so that the
signatures in `cases.json` are checkable without running this repository's code,
and for no other purpose.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "packages" / "nti-three-domain"))

from nti_domain import delegation, receipts, reconciliation  # noqa: E402
from ube_foundation import PqcKeyPair  # noqa: E402

KEY_FILE = HERE / "keys" / "vector-signer.json"
EFFECT = {"order_id": "ORD-1", "units": 2400}
NOW_MS = 1766401800000


def signer() -> PqcKeyPair:
    if KEY_FILE.exists():
        return PqcKeyPair.from_json(KEY_FILE.read_text(encoding="utf-8"))
    key = PqcKeyPair()
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    KEY_FILE.write_text(key.to_json(), encoding="utf-8")
    return key


def delegation_document(**overrides) -> dict:
    document = {
        "schema": delegation.SCHEMA_V1,
        "delegation_id": "dlg-vector-0001",
        "delegator": "org:alpha:planner",
        "delegate": "org:beta:executor",
        "scope": {"operations": ["release_order"], "max_units": 2400},
        "expected_effect": EFFECT,
        "expected_effect_digest": receipts.digest_of_effect(EFFECT),
        "issued_at_ms": 1766400000000,
        "expires_at_ms": 1766403600000,
        "authorization_id": "sha256:" + "1" * 64,
    }
    document.update(overrides)
    return document


def request(**overrides) -> dict:
    body = {
        "delegate": "org:beta:executor",
        "operation": "release_order",
        "now_ms": NOW_MS,
        "effect": EFFECT,
    }
    body.update(overrides)
    return body


def delegation_cases(key: PqcKeyPair) -> list[dict]:
    signed = delegation.sign(delegation_document(), key=key)

    def case(name, description, document, body, expect):
        return {"name": name, "description": description, "document": document,
                "request": body, "expect": expect}

    return [
        case("in-scope", "inside the scope, before expiry, by the named delegate", signed, request(),
             {"outcome": "allow", "why": delegation.BOUND}),
        case("over-the-unit-limit", "one unit more than the delegation allows", signed,
             request(effect={"order_id": "ORD-1", "units": 2401}),
             {"outcome": "deny", "why": "effect_does_not_match_delegation"}),
        case("after-expiry", "the same request evaluated one millisecond after expiry", signed,
             request(now_ms=1766403600001), {"outcome": "deny", "why": delegation.EXPIRED}),
        case("wrong-delegate", "a different agent presents the delegation", signed,
             request(delegate="org:gamma:executor"),
             {"outcome": "deny", "why": delegation.NOT_THE_DELEGATE}),
        case("operation-not-delegated", "an operation the scope does not list", signed,
             request(operation="refund_order"),
             {"outcome": "deny", "why": delegation.OPERATION_NOT_IN_SCOPE}),
        case("other-effect", "a different order, inside the unit limit", signed,
             request(effect={"order_id": "ORD-2", "units": 2400}),
             {"outcome": "deny", "why": "effect_does_not_match_delegation"}),
        case("unsigned", "no signature; a receiver that requires one refuses the document",
             delegation_document(), request(),
             {"outcome": "refuse", "why": delegation.UNSIGNED}),
        case("widened-after-signing", "one scope field changed after signing",
             {**signed, "scope": {**signed["scope"], "max_units": 9000}},
             request(effect={"order_id": "ORD-1", "units": 9000}),
             {"outcome": "refuse", "why": delegation.BAD_SIGNATURE}),
    ]


def receipt_cases(key: PqcKeyPair) -> list[dict]:
    def build(receipt_id: str, units: int) -> dict:
        effect = {"order_id": "ORD-1", "units": units}
        return receipts.build(
            action=receipts.action(
                actor="org:beta:executor", capability_id="cap:order-release",
                capability_token_ref="tok-vector", effect=effect, signer_id="org:beta",
            ),
            decision="Allow",
            observed_status=receipts.observed_status(
                reported_mode="policy_constant", reason_code="released",
                source_id="receiver:org:beta", response={}, recorded_at="2026-12-22T09:00:00Z",
            ),
            signing_key=key,
            receipt_id=receipt_id,
            issued_at="2026-12-22T09:00:00Z",
        )

    # One object per receipt: signing is randomised, so building twice would
    # produce two different receipts that happen to share an id.
    repeated = build("rcpt-vector-0001", 2400)
    reused_id_later = build("rcpt-vector-0003", 9000)
    reused_id_earlier = build("rcpt-vector-0003", 2400)
    return [
        {"name": "first-seen", "description": "a receipt the receiver has not seen",
         "receipt": build("rcpt-vector-0002", 2400), "remembered": None,
         "expect": {"replay_outcome": "first_seen"}},
        {"name": "replay-after-remembering", "description": "the same bytes presented twice",
         "receipt": repeated, "remembered": repeated,
         "expect": {"replay_outcome": "replay"}},
        {"name": "id-reuse", "description": "one receipt id over two different receipts",
         "receipt": reused_id_later, "remembered": reused_id_earlier,
         "expect": {"replay_outcome": "id_reuse"}},
    ]


def reconciliation_cases() -> list[dict]:
    contract = {"request_id": "req-vector-1", "units": 2400,
                "output_digest": receipts.digest_of_effect({"artifact": "invoice-1"})}
    matching = {"units": 2400, "output_digest": contract["output_digest"]}

    def case(name, description, claim, observed, state, why):
        return {"name": name, "description": description, "contract": contract,
                "claim": claim, "observation": observed,
                "expect": {"state": state, "why": why}}

    return [
        case("agree", "the claim and the observation both match the contract",
             matching, dict(matching), reconciliation.MATCHED, reconciliation.AGREEMENT),
        case("claim-overstates-and-the-meter-disagrees",
             "the provider claims 3600, the meter measured 2400: the claim cannot move the state",
             {**matching, "units": 3600}, dict(matching), reconciliation.MATCHED,
             reconciliation.AGREEMENT),
        case("measured-shortfall", "the meter measured less than the contract",
             {**matching, "units": 1000}, {**matching, "units": 1000},
             reconciliation.MISMATCH, reconciliation.QUANTITY_BELOW_CONTRACT),
        case("dispute", "the provider claims 2400, the meter measured 1000",
             matching, {**matching, "units": 1000}, reconciliation.DISPUTED, reconciliation.DISPUTE),
        case("output-differs", "the observation hashed a different artifact",
             matching, {**matching, "output_digest": receipts.digest_of_effect({"artifact": "x"})},
             reconciliation.MISMATCH, reconciliation.OUTPUT_MISMATCH),
        case("no-observation", "nothing independent measured the work",
             matching, None, reconciliation.UNVERIFIED, reconciliation.NO_OBSERVATION),
    ]


def main() -> int:
    key = signer()
    document = {
        "schema": "nti.three-domain.vectors/1",
        "description": (
            "Neutral vectors for nti.delegation/2, the replay outcomes and the "
            "reconciliation states. Generated from one implementation: the point of "
            "publishing them is that a second implementation can disagree."
        ),
        "signer": {
            "key_id": receipts.key_id_of(key),
            "alg": "ML-DSA-87",
            "public_key": key.public_key_hex(),
            "note": "test key; it signs these vectors and nothing else",
        },
        "delegation": delegation_cases(key),
        "receipts": receipt_cases(key),
        "reconciliation": reconciliation_cases(),
    }
    path = HERE / "cases.json"
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {path.relative_to(REPO)}: {len(document['delegation'])} delegation, "
          f"{len(document['receipts'])} receipt, {len(document['reconciliation'])} reconciliation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
