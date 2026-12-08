"""Tests for the nti.receipt.pq/4 envelope and the evidence verdict.

The point of /4 is that a party holding only the receipt and the issuer's public
key can check it, so every test here uses nothing else.
"""

from __future__ import annotations

import copy
import hashlib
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
        "signer_id": "org:example-lab",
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
        "signer_id",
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


def test_signer_id_is_required(key):
    """The operator that ran the signer is what makes the same-operator case
    checkable from the receipt. A receipt that omits it cannot answer the
    question, so the builder refuses rather than issuing one."""
    action = {
        "actor": "agent:browser-01@org:example-lab",
        "capability_id": "contract:expense-approval",
        "capability_token_ref": "del-7f3a91",
        "payload_hash": "a" * 64,
    }
    with pytest.raises(ValueError, match="signer_id"):
        make_receipt(key, action=action)


def test_signer_id_is_signed(key):
    receipt = make_receipt(key)
    receipt["action"]["signer_id"] = "org:somebody-else"
    assert "ML-DSA-87 signature does not verify" in " ".join(nti_receipt.verify(receipt, verifier(key)))


def test_diagnostics_are_signed_and_kept_verbatim(key):
    chain = {
        "links": [
            {"token_id": "del-7f3a91", "status": "active", "status_source": "policy_constant",
             "status_check_attempted": True, "depth": 0},
            {"token_id": "del-root01", "status": "revoked", "status_source": "policy_constant",
             "status_check_attempted": True, "depth": 1},
        ]
    }
    receipt = make_receipt(key, diagnostics={"chain": chain})
    assert receipt["diagnostics"] == {"chain": chain}
    assert nti_receipt.verify(receipt, verifier(key)) == []
    receipt["diagnostics"]["chain"]["links"][1]["status"] = "active"
    assert "ML-DSA-87 signature does not verify" in " ".join(nti_receipt.verify(receipt, verifier(key)))


def test_diagnostics_do_not_change_the_root(key):
    """The root commits to action, decision, observed_status and identity. The
    chain is covered by the signature instead, so adding it must not move the
    root, and both forms must verify."""
    bare = make_receipt(key)
    with_chain = make_receipt(key, diagnostics={"chain": {"links": []}})
    assert bare["merkle_root"] == with_chain["merkle_root"]
    assert nti_receipt.verify(with_chain, verifier(key)) == []


def test_diagnostics_must_be_an_object(key):
    receipt = make_receipt(key)
    receipt["diagnostics"] = "chain.txt"
    assert "diagnostics is present but is not an object" in " ".join(
        nti_receipt.verify(receipt, verifier(key))
    )


def gate_receipt(monkeypatch, key, links, verdict="ALLOW"):
    import adapter

    monkeypatch.setattr(adapter, "signing_key", lambda: key)
    built = {
        "actor": "agent:browser-01@org:example-lab",
        "capability": "contract:expense-approval",
        "action": "execute",
        "input": {"amount": 12},
        "token": "del-7f3a91",
    }
    chain = {"links": links, "authority_status": "valid", "cascade_complete": True}
    result = {"chain": chain}
    return adapter.pq_receipt(
        {"correlation": {"correlation_id": "c-0001"}}, built, result, {"verdict": verdict}
    )


def test_gate_emits_v4_and_keeps_the_whole_chain(monkeypatch, key):
    links = [
        {"token_id": "del-7f3a91", "status": "active", "status_source": "policy_constant",
         "status_check_attempted": True, "depth": 0},
        {"token_id": "del-root01", "status": "active", "status_source": "assumption",
         "status_check_attempted": True, "depth": 1},
    ]
    receipt = gate_receipt(monkeypatch, key, links)
    assert receipt["schema"] == "nti.receipt.pq/4"
    assert receipt["decision"] == "Allow"
    # Verbatim, not re-wrapped: the case sets read authority_status and
    # cascade_complete beside links, and nesting them under "chain" hid both.
    assert receipt["diagnostics"]["links"] == links
    assert receipt["diagnostics"]["authority_status"] == "valid"
    assert receipt["diagnostics"]["cascade_complete"] is True
    assert receipt["action"]["signer_id"]
    assert receipt["observed_status"]["reported_mode"] == "policy_constant"
    assert nti_receipt.verify(receipt, verifier(key)) == []


def test_gate_reports_the_link_a_refusal_rests_on(monkeypatch, key):
    """A refusal rests on the first link that is not active, not on the first
    link in the chain. Reporting link 0 as active for a revoked ancestor would
    describe a denial as though the grant were fine."""
    links = [
        {"token_id": "del-7f3a91", "status": "active", "status_source": "policy_constant",
         "status_check_attempted": True, "depth": 0},
        {"token_id": "del-root01", "status": "revoked", "status_source": "policy_constant",
         "status_check_attempted": True, "depth": 1},
    ]
    receipt = gate_receipt(monkeypatch, key, links, verdict="DENY")
    assert receipt["decision"] == "Deny"
    assert receipt["observed_status"]["reason_code"] == "revoked"
    assert receipt["observed_status"]["source_id"] == "policy:token_status"
    assert receipt["observed_status"]["response_digest"]
    assert nti_receipt.verify(receipt, verifier(key)) == []


def test_gate_says_when_no_check_was_attempted(monkeypatch, key):
    receipt = gate_receipt(monkeypatch, key, [], verdict="DENY")
    assert receipt["observed_status"]["reported_mode"] == "not_attempted"
    assert receipt["observed_status"]["reason_code"] == "not_attempted"
    assert nti_receipt.verify(receipt, verifier(key)) == []


MERKLE_VECTOR = pathlib.Path(__file__).resolve().parents[2] / "interop" / "merkle" / "vector-0001.json"


def test_root_derivation_matches_the_published_vector():
    """A root is only a commitment if an outsider lands on the same number.

    This pins every step an implementer can get wrong: the canonical bytes, the
    second hash that makes a leaf, the 32 bytes fed to a node, and the pairing.
    """
    vector = json.loads(MERKLE_VECTOR.read_text())
    payload = vector["payload"]
    names = ("action", "decision", "observed_status", "identity")

    raw = nti_receipt.v4_leaves(
        payload["action"],
        payload["decision"],
        payload["observed_status"],
        payload["receipt_id"],
        payload["issued_at"],
    )
    assert dict(zip(names, raw)) == vector["layer1"]

    leaves = [
        hashlib.sha256(vector["leaf_prefix"].encode() + bytes.fromhex(h)).hexdigest()
        for h in raw
    ]
    assert dict(zip(names, leaves)) == vector["leaves"]

    assert nti_receipt.merkle_root(raw) == vector["root"]
    assert vector["root"] == "5995f959e765adfd0efc94c0c1aabc3a7c08233a001f20002c1f1e79a7bac83e"
