"""The evidence pack must count what it verified, and refuse a tampered file."""

from __future__ import annotations

import json

import pytest

import nti_receipt
import nti_report
import ube_foundation


def make_receipt(key, verdict: str, n: int) -> dict:
    nti_request = {"id": f"r{n}", "actor": "agent", "capability": "tool.read", "action": "invoke"}
    response = {"decision": verdict.title(), "reason": "granted" if verdict == "ALLOW" else "no cap"}
    decision = {"schema": "nti.decision/1", "verdict": verdict, "reasons": [response["reason"]]}
    return nti_receipt.build(
        request={"step": n},
        nti_request=nti_request,
        nti_response=response,
        decision=decision,
        signing_key=key,
        correlation_id=f"r{n}",
    )


@pytest.fixture
def key():
    return ube_foundation.PqcKeyPair()


def test_counts_verdicts_and_verifies_every_receipt(key):
    receipts = [make_receipt(key, "ALLOW", 1), make_receipt(key, "DENY", 2), make_receipt(key, "DENY", 3)]
    report = nti_report.build_report(receipts, key.public_key_hex())

    assert report["receipts"] == {"count": 3, "verified": 3, "failed": 0}
    assert report["verdicts"] == {"ALLOW": 1, "DENY": 2}
    assert report["archive_root"]


def test_archive_root_is_stable_and_order_sensitive(key):
    receipts = [make_receipt(key, "ALLOW", 1), make_receipt(key, "DENY", 2)]
    first = nti_report.build_report(receipts, key.public_key_hex())["archive_root"]
    again = nti_report.build_report(receipts, key.public_key_hex())["archive_root"]
    swapped = nti_report.build_report(list(reversed(receipts)), key.public_key_hex())["archive_root"]

    assert first == again
    assert first != swapped


def test_a_tampered_receipt_is_named_not_hidden(key):
    receipts = [make_receipt(key, "ALLOW", 1), make_receipt(key, "DENY", 2)]
    receipts[1]["decision"]["verdict"] = "ALLOW"
    report = nti_report.build_report(receipts, key.public_key_hex())

    assert report["receipts"]["failed"] == 1
    assert report["failures"][0]["index"] == 1
    assert any("signature" in error or "root" in error for error in report["failures"][0]["errors"])


def test_coverage_is_operator_supplied_and_says_so(key):
    receipts = [make_receipt(key, "ALLOW", 1)]
    supplied = nti_report.build_report(receipts, key.public_key_hex(), observed=4)
    missing = nti_report.build_report(receipts, key.public_key_hex())

    assert supplied["coverage"] == {"recorded": 1, "observed": 4, "source": "operator", "ratio": 0.25, "complete": False}
    assert missing["coverage"]["source"] == "not supplied"
    assert any("no timestamp" in note for note in missing["notes"])


def test_a_signed_report_verifies_and_a_tampered_one_does_not(key):
    receipts = [make_receipt(key, "DENY", 1)]
    report = nti_report.build_report(receipts, key.public_key_hex())
    signed = nti_report.sign_report(report, key.to_json())

    assert nti_report.verify_report(signed, key.public_key_hex()) == []

    forged = dict(signed)
    forged["verdicts"] = {"ALLOW": 1}
    assert nti_report.verify_report(forged, key.public_key_hex()) != []


def test_a_receipt_from_another_key_fails(key):
    other = ube_foundation.PqcKeyPair()
    report = nti_report.build_report([make_receipt(other, "ALLOW", 1)], key.public_key_hex())

    assert report["receipts"]["failed"] == 1
