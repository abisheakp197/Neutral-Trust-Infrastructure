"""Tests for the nti.receipt.pq/4 envelope and the evidence verdict.

The point of /4 is that a party holding only the receipt and the issuer's public
key can check it, so every test here uses nothing else.
"""

from __future__ import annotations

import copy
import json
import pathlib

import pytest
import ube_foundation

import nti_receipt

INTEROP = pathlib.Path(__file__).resolve().parents[2] / "interop" / "amep"


@pytest.fixture(scope="module")
def key():
    return ube_foundation.PqcKeyPair()


def make_receipt(key, **overrides):
    action = {
        "actor": "agent:browser-01@org:example-lab",
        "capability_id": "contract:expense-approval",
        "capability_token_ref": "del-7f3a91",
        "payload_hash": "a" * 64,
    }
    status = {
        "reported_mode": "policy_constant",
        "reason_code": "active",
        "source_id": "policy:nti-interop",
        "response_digest": None,
        "revoked_at": None,
        "recorded_at": "2026-12-07T09:15:00Z",
    }
    kwargs = {
        "action": action,
        "decision": "Allow",
        "observed_status": status,
        "signing_key": key,
        "receipt_id": "r-0001",
        "issued_at": "2026-12-07T09:15:02Z",
    }
    kwargs.update(overrides)
    return nti_receipt.build_v4(**kwargs)


def verifier(key):
    return ube_foundation.PqcVerifier.from_public_key_hex(key.public_key_hex())


def test_shape_is_the_agreed_one(key):
    receipt = make_receipt(key)
    assert list(sorted(receipt)) == [
        "action",
        "decision",
        "issued_at",
        "merkle_root",
        "observed_status",
        "receipt_id",
        "schema",
        "signature",
        "signing_key_id",
    ]
    assert receipt["schema"] == "nti.receipt.pq/4"
    assert sorted(receipt["action"]) == [
        "actor",
        "capability_id",
        "capability_token_ref",
        "payload_hash",
    ]
    assert sorted(receipt["observed_status"]) == [
        "reason_code",
        "recorded_at",
        "reported_mode",
        "response_digest",
        "revoked_at",
        "source_id",
    ]


def test_roundtrip_verifies(key):
    receipt = make_receipt(key)
    assert nti_receipt.verify(receipt, verifier(key)) == []
    assert nti_receipt.evidence_verdict(receipt, verifier(key)) == "PASS"


@pytest.mark.parametrize(
    "field,value",
    [
        ("decision", "Deny"),
        ("receipt_id", "r-0002"),
        ("issued_at", "2026-12-07T10:00:00Z"),
    ],
)
def test_top_level_fields_are_signed(key, field, value):
    receipt = make_receipt(key)
    receipt[field] = value
    assert nti_receipt.verify(receipt, verifier(key))
    assert nti_receipt.evidence_verdict(receipt, verifier(key)) == "FAIL"


@pytest.mark.parametrize(
    "section,field,value",
    [
        ("action", "actor", "agent:other@org:elsewhere"),
        ("action", "payload_hash", "b" * 64),
        ("observed_status", "reason_code", "revoked"),
        ("observed_status", "reported_mode", "not_attempted"),
        ("observed_status", "revoked_at", "2026-12-07T08:00:00Z"),
    ],
)
def test_nested_fields_are_signed(key, section, field, value):
    receipt = make_receipt(key)
    receipt[section][field] = value
    assert nti_receipt.verify(receipt, verifier(key))


def test_merkle_root_is_recomputable_from_the_receipt(key):
    receipt = make_receipt(key)
    leaves = nti_receipt.v4_leaves(
        receipt["action"],
        receipt["decision"],
        receipt["observed_status"],
        receipt["receipt_id"],
        receipt["issued_at"],
    )
    assert receipt["merkle_root"] == nti_receipt.merkle_root(leaves)
    bad = copy.deepcopy(receipt)
    bad["merkle_root"] = "0" * 64
    assert any("merkle root" in item for item in nti_receipt.verify(bad, verifier(key)))


def test_wrong_key_is_refused(key):
    other = ube_foundation.PqcKeyPair()
    receipt = make_receipt(key)
    failures = nti_receipt.verify(receipt, verifier(other))
    assert any("other than the one supplied" in item for item in failures)


def test_missing_field_is_inconclusive(key):
    receipt = make_receipt(key)
    del receipt["observed_status"]
    assert nti_receipt.evidence_verdict(receipt, verifier(key)) == "INCONCLUSIVE"


def test_unknown_schema_is_inconclusive(key):
    receipt = make_receipt(key)
    receipt["schema"] = "nti.receipt.pq/99"
    assert nti_receipt.evidence_verdict(receipt, verifier(key)) == "INCONCLUSIVE"


def test_decision_is_only_allow_or_deny(key):
    with pytest.raises(ValueError):
        make_receipt(key, decision="Permit")


def test_v3_receipts_still_verify(key):
    """Receipts already issued under /3 must keep verifying."""
    receipt = nti_receipt.build(
        request={"step": "x"},
        nti_request={"token": "t"},
        nti_response={"verdict": "Allow", "chain": {"links": []}},
        decision={"verdict": "Allow", "reasons": ["granted"]},
        signing_key=key,
        recorded_at="2026-12-01T00:00:00Z",
    )
    assert receipt["schema"] == "nti.receipt.pq/3"
    assert nti_receipt.verify(receipt, verifier(key)) == []


@pytest.mark.parametrize(
    "name,decision,mode,reason",
    [
        ("receipt-revoked", "Deny", "policy_constant", "revoked"),
        ("receipt-unknown", "Deny", "none", "unknown"),
        ("receipt-never-attempted", "Deny", "not_attempted", "not_attempted"),
        ("receipt-same-operator", "Allow", "policy_constant", "active"),
    ],
)
def test_published_interop_receipts_verify(name, decision, mode, reason):
    receipt_path = INTEROP / "receipts" / f"{name}.json"
    if not receipt_path.exists():
        pytest.skip("interop case set not present")
    receipt = json.loads(receipt_path.read_text())
    key_hex = (INTEROP / "keys" / f"{name}.pub").read_text().strip()
    checker = ube_foundation.PqcVerifier.from_public_key_hex(key_hex)

    assert receipt["schema"] == "nti.receipt.pq/4"
    assert receipt["decision"] == decision
    assert receipt["observed_status"]["reported_mode"] == mode
    assert receipt["observed_status"]["reason_code"] == reason
    assert nti_receipt.verify(receipt, checker) == []
    assert nti_receipt.evidence_verdict(receipt, checker) == "PASS"
