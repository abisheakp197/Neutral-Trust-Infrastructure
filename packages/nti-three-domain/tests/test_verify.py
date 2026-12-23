"""End to end through the independent verifier, one layer at a time."""

from __future__ import annotations

import json

import pytest

from nti_domain import receipts, replay, transport, verify


def write(tmp_path, receipt, name="receipt.json"):
    path = tmp_path / name
    path.write_text(json.dumps(receipt), encoding="utf-8")
    return path


def test_a_clean_receipt_passes_every_layer(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    result = verify.verify_receipt(
        receipt_path=write(tmp_path, receipt),
        trust_store=store_for(),
        domain="org-to-org",
    )
    assert result.final == verify.PASS, result.as_dict()
    assert result.layer("integrity").verdict == verify.PASS
    assert result.layer("issuer_trust").verdict == verify.PASS
    assert result.decision == "accept"
    assert result.exit_code == 0


def test_a_modified_receipt_fails(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    receipt["decision"] = "Deny"
    result = verify.verify_receipt(
        receipt_path=write(tmp_path, receipt), trust_store=store_for(), domain="org-to-org"
    )
    assert result.final == verify.FAIL
    assert result.layer("integrity").verdict == verify.FAIL
    assert any("signature does not verify" in reason for reason in result.layer("integrity").reasons)


def test_an_untrusted_issuer_is_not_trusted_even_though_the_signature_holds(tmp_path, receipt_for, store_for):
    receipt = receipt_for(signer_id="org:gamma")
    result = verify.verify_receipt(
        receipt_path=write(tmp_path, receipt), trust_store=store_for(), domain="org-to-org"
    )
    assert result.final == verify.FAIL
    assert result.layer("issuer_trust").verdict == verify.FAIL
    assert result.layer("integrity").verdict == verify.INCONCLUSIVE
    assert "no accepted key" in result.layer("integrity").reasons[0]


def test_a_known_issuer_with_an_unknown_key_is_refused(tmp_path, receipt_for, store_for, other_key):
    receipt = receipt_for()
    store = store_for()
    store["issuers"][0]["keys"][0]["key_id"] = receipts.key_id_of(other_key)
    store["issuers"][0]["keys"][0]["public_key"] = other_key.public_key_hex()
    result = verify.verify_receipt(
        receipt_path=write(tmp_path, receipt), trust_store=store, domain="org-to-org"
    )
    assert result.final == verify.FAIL
    assert result.layer("issuer_trust").verdict == verify.FAIL


def test_an_authorised_effect_that_differs_from_the_signed_one_fails(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    authorised = receipts.digest_of_effect({"amount": 10, "currency": "USD", "order": "ORD-1"})
    result = verify.verify_receipt(
        receipt_path=write(tmp_path, receipt),
        trust_store=store_for(),
        domain="org-to-org",
        expected_effect=authorised,
    )
    assert result.final == verify.FAIL
    assert result.layer("effect_binding").verdict == verify.FAIL


def test_a_matching_authorised_effect_keeps_the_pass(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    result = verify.verify_receipt(
        receipt_path=write(tmp_path, receipt),
        trust_store=store_for(),
        domain="org-to-org",
        expected_effect=receipt["action"]["payload_hash"],
    )
    assert result.final == verify.PASS
    assert result.layer("effect_binding").verdict == verify.PASS


def test_a_replayed_receipt_is_refused_under_the_reject_policy(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    path = write(tmp_path, receipt)
    store = replay.ReplayStore(tmp_path / "seen.json", policy="reject")
    first = verify.verify_receipt(receipt_path=path, trust_store=store_for(), domain="org-to-org",
                                  replay_store=store)
    second = verify.verify_receipt(receipt_path=path, trust_store=store_for(), domain="org-to-org",
                                   replay_store=store)
    assert first.final == verify.PASS
    assert second.final == verify.FAIL
    assert second.layer("replay").verdict == verify.FAIL
    assert "already accepted" in second.layer("replay").reasons[0]


def test_a_replayed_receipt_passes_under_the_warn_policy(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    path = write(tmp_path, receipt)
    store = replay.ReplayStore(tmp_path / "seen.json", policy="warn")
    verify.verify_receipt(receipt_path=path, trust_store=store_for(), domain="org-to-org", replay_store=store)
    second = verify.verify_receipt(receipt_path=path, trust_store=store_for(), domain="org-to-org",
                                   replay_store=store)
    assert second.final == verify.PASS
    assert any("policy warn" in reason for reason in second.layer("replay").reasons)


def test_one_id_with_two_contents_is_a_failure_not_a_replay(tmp_path, receipt_for, store_for):
    first = receipt_for(receipt_id="rcpt-shared")
    second = receipt_for(receipt_id="rcpt-shared", effect={"amount": 9999, "currency": "USD", "order": "ORD-1"})
    store = replay.ReplayStore(tmp_path / "seen.json", policy="allow")
    verify.verify_receipt(receipt_path=write(tmp_path, first, "a.json"), trust_store=store_for(),
                          domain="org-to-org", replay_store=store)
    result = verify.verify_receipt(receipt_path=write(tmp_path, second, "b.json"), trust_store=store_for(),
                                   domain="org-to-org", replay_store=store)
    assert result.final == verify.FAIL
    assert "id_reuse" in result.layer("replay").reasons[0]


def test_a_receipt_with_a_duplicate_json_key_is_malformed_not_a_finding(tmp_path):
    path = tmp_path / "dup.json"
    path.write_text('{"receipt_id": "a", "receipt_id": "b"}', encoding="utf-8")
    with pytest.raises(verify.MalformedEvidence, match="twice"):
        verify.load_receipt(path)


def test_the_verifier_refusing_its_input_is_malformed(tmp_path, receipt_for, store_for):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(verify.MalformedEvidence):
        verify.load_receipt(path)


def test_the_report_is_machine_readable_and_names_its_layers(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    result = verify.verify_receipt(receipt_path=write(tmp_path, receipt), trust_store=store_for(),
                                   domain="machine-to-machine")
    saved = result.save(tmp_path / "report.json")
    payload = json.loads(saved.read_text(encoding="utf-8"))
    assert payload["schema"] == verify.REPORT_SCHEMA
    assert payload["domain"] == "machine-to-machine"
    assert payload["final_verdict"] == "PASS"
    assert set(payload["layers"]) >= {"issuer_trust", "integrity", "authority"}
    assert payload["policy"]["decision"] == "accept"
    assert payload["evidence"]["effect"]["status"] == "provider_claim_only"


def test_an_observation_from_another_party_confirms_the_effect(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    result = verify.verify_receipt(
        receipt_path=write(tmp_path, receipt),
        trust_store=store_for(),
        domain="machine-to-machine",
        observer="org:beta:meter",
        observed_effect_digest=receipt["action"]["payload_hash"],
        effect_description="2400 units of compute delivered",
    )
    effect = result.as_dict()["evidence"]["effect"]
    assert effect["confirmed"] is True
    assert effect["status"] == "confirmed_by_observation"
    assert effect["observations"][0]["source"] == "org:beta:meter"


def test_a_provider_cannot_confirm_its_own_effect(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    result = verify.verify_receipt(
        receipt_path=write(tmp_path, receipt),
        trust_store=store_for(),
        domain="machine-to-machine",
        observer="org:alpha",
        observed_effect_digest=receipt["action"]["payload_hash"],
    )
    assert result.as_dict()["evidence"]["effect"]["confirmed"] is False
    assert result.layer("observation").verdict == verify.INCONCLUSIVE
    assert "cannot independently observe" in result.layer("observation").reasons[0]


def test_an_observation_of_a_different_effect_fails(tmp_path, receipt_for, store_for):
    receipt = receipt_for()
    result = verify.verify_receipt(
        receipt_path=write(tmp_path, receipt),
        trust_store=store_for(),
        domain="machine-to-machine",
        observer="org:beta:meter",
        observed_effect_digest=receipts.digest_of_effect({"amount": 1}),
    )
    assert result.final == verify.FAIL
    assert result.layer("observation").verdict == verify.FAIL
    assert result.as_dict()["evidence"]["effect"]["confirmed"] is False


def test_a_bundle_survives_the_round_trip(tmp_path, receipt_for):
    receipt = receipt_for()
    bundle = transport.Bundle(
        domain="org-to-org",
        receipt=receipt,
        attachments={"observation": {"source": "org:beta", "digest": receipt["action"]["payload_hash"]}},
        created_at="2026-12-20T10:05:00Z",
        producer="org:alpha",
    )
    path = bundle.write(tmp_path / "bundle.json")
    reread = transport.read(path)
    assert reread.bundle_id == bundle.bundle_id
    assert reread.receipt == receipt


def test_an_edited_bundle_is_detected(tmp_path, receipt_for):
    receipt = receipt_for()
    bundle = transport.Bundle(
        domain="org-to-org", receipt=receipt, attachments={},
        created_at="2026-12-20T10:05:00Z", producer="org:alpha",
    )
    document = bundle.as_dict()
    document["attachments"]["observation"] = {"injected": True}
    with pytest.raises(transport.BundleError, match="does not match its content"):
        transport.from_dict(document)
