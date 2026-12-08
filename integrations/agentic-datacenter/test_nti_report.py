"""The evidence pack must count what it verified, and refuse a tampered file."""

from __future__ import annotations

import json

import pytest

import nti_receipt
import nti_report
import ube_foundation


def make_receipt(key, verdict: str, n: int, recorded_at: str | None = None) -> dict:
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
        recorded_at=recorded_at,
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
    assert missing["window"]["source"] == "receipts"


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


def test_the_window_is_read_from_the_receipts(key):
    receipts = [
        make_receipt(key, "ALLOW", 1, recorded_at="2026-11-03T09:00:00Z"),
        make_receipt(key, "DENY", 2, recorded_at="2026-11-01T07:30:00Z"),
        make_receipt(key, "ALLOW", 3, recorded_at="2026-11-28T22:15:00Z"),
    ]
    report = nti_report.build_report(receipts, key.public_key_hex())

    assert report["window"] == {
        "from": "2026-11-01T07:30:00Z",
        "to": "2026-11-28T22:15:00Z",
        "source": "receipts",
    }
    assert report["receipts"]["failed"] == 0


def test_an_operator_window_flags_receipts_outside_it(key):
    receipts = [
        make_receipt(key, "ALLOW", 1, recorded_at="2026-10-31T23:59:59Z"),
        make_receipt(key, "ALLOW", 2, recorded_at="2026-11-10T12:00:00Z"),
    ]
    report = nti_report.build_report(
        receipts, key.public_key_hex(), window={"from": "2026-11-01T00:00:00Z", "to": "2026-11-30T23:59:59Z"}
    )

    assert report["window"]["source"] == "operator"
    assert any("outside the supplied window" in note for note in report["notes"])


def test_untimed_receipts_are_counted_but_not_placed(key):
    window, stamps, outside = nti_report._window(
        [{"recorded_at": "2026-11-01T00:00:00Z"}, {"schema": "nti.receipt.pq/2"}], None
    )

    assert window == {"from": "2026-11-01T00:00:00Z", "to": "2026-11-01T00:00:00Z", "source": "receipts"}
    assert stamps == ["2026-11-01T00:00:00Z"]
    assert outside == 0


def test_counts_a_v4_receipt_and_places_it_in_time(key):
    """The gate emits /4, whose decision is one word and whose timestamp sits
    inside observed_status. A report that read only /3 shape would crash on the
    gate's own output."""
    receipt = nti_receipt.build_v4(
        action={
            "actor": "agent:browser-01@org:example-lab",
            "signer_id": "org:example-lab",
            "capability_id": "contract:expense-approval",
            "capability_token_ref": "del-7f3a91",
            "payload_hash": "a" * 64,
        },
        decision="Deny",
        observed_status={
            "reported_mode": "policy_constant",
            "reason_code": "revoked",
            "source_id": "policy:token_status",
            "response_digest": None,
            "revoked_at": "2026-12-07T08:55:00Z",
            "recorded_at": "2026-12-07T09:15:00Z",
        },
        signing_key=key,
        receipt_id="r-v4-1",
        issued_at="2026-12-07T09:15:02Z",
    )
    report = nti_report.build_report([receipt], key.public_key_hex())
    assert report["receipts"] == {"count": 1, "verified": 1, "failed": 0}
    assert report["verdicts"] == {"DENY": 1}
    assert report["window"]["from"] == "2026-12-07T09:15:02Z"
    assert nti_report.verdict_of(receipt) == "DENY"
