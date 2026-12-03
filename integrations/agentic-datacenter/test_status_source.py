"""A record that says "checked" without saying what was checked overstates itself."""

from __future__ import annotations

import adapter
import nti_receipt
import ube_foundation


def _result(*links):
    return {"chain": {"links": [dict(link) for link in links]}}


def test_policy_constant_is_named(monkeypatch):
    monkeypatch.delenv("ADC_NTI_ASSUME_PARENT_ACTIVE", raising=False)
    result = _result(
        {"token_id": "parent", "status": "active", "status_check_attempted": True},
        {"token_id": "child", "status": None, "status_check_attempted": False},
    )
    adapter.annotate_status_source(result, {"token_status": {"parent": "active"}})

    links = result["chain"]["links"]
    assert links[0]["status_source"] == "policy_constant"
    assert links[1]["status_source"] == "not_attempted"


def test_assumption_is_named_as_one(monkeypatch):
    monkeypatch.setenv("ADC_NTI_ASSUME_PARENT_ACTIVE", "1")
    monkeypatch.setattr(adapter, "parent_tokens", lambda config: [{"id": "parent"}])
    result = _result({"token_id": "parent", "status": "active", "status_check_attempted": True})
    adapter.annotate_status_source(result, {})

    assert result["chain"]["links"][0]["status_source"] == "assumption"


def test_no_source_is_not_reported_as_a_query(monkeypatch):
    monkeypatch.delenv("ADC_NTI_ASSUME_PARENT_ACTIVE", raising=False)
    result = _result({"token_id": "parent", "status": "unknown", "status_check_attempted": True})
    adapter.annotate_status_source(result, {})

    assert result["chain"]["links"][0]["status_source"] == "none"


def test_the_annotation_is_inside_the_signed_receipt(monkeypatch):
    monkeypatch.delenv("ADC_NTI_ASSUME_PARENT_ACTIVE", raising=False)
    key = ube_foundation.PqcKeyPair()
    result = _result({"token_id": "parent", "status": "unknown", "status_check_attempted": True})
    adapter.annotate_status_source(result, {})

    receipt = nti_receipt.build(
        request={"step": 1},
        nti_request={"id": "r1"},
        nti_response=result,
        decision={"verdict": "DENY"},
        signing_key=key,
        recorded_at="2026-12-03T12:00:00Z",
    )

    assert receipt["diagnostics"]["links"][0]["status_source"] == "none"
    verifier = ube_foundation.PqcVerifier.from_public_key_hex(key.public_key_hex())
    assert nti_receipt.verify(receipt, verifier) == []
