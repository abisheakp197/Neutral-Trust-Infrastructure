"""The envelope is stable; the algorithm is named, dispatched, and refused when unknown.

A receipt that names an algorithm the build cannot check must fail closed with a
reason a reader can act on, and the receipt produced under one algorithm must
never verify under another.
"""

from __future__ import annotations

import hashlib

import pytest

import nti_algorithms
import nti_receipt
import ube_foundation


def make_receipt(key, algorithm: str | None = None) -> dict:
    nti_request = {"id": "r1", "actor": "agent", "capability": "tool.read", "action": "invoke"}
    response = {"decision": "Allow", "reason": "granted"}
    decision = {"schema": "nti.decision/1", "verdict": "ALLOW", "reasons": ["granted"]}
    return nti_receipt.build(
        request={"step": 1},
        nti_request=nti_request,
        nti_response=response,
        decision=decision,
        signing_key=key,
        correlation_id="r1",
        algorithm=algorithm,
    )


@pytest.fixture
def pq_key():
    return ube_foundation.PqcKeyPair()


@pytest.fixture
def ed_key():
    return ube_foundation.Ed25519KeyPair()


def test_ml_dsa_87_is_the_default_and_still_verifies(pq_key):
    receipt = make_receipt(pq_key)
    assert receipt["signature"]["alg"] == "ML-DSA-87"
    verifier = ube_foundation.PqcVerifier.from_public_key_hex(pq_key.public_key_hex())
    assert nti_receipt.verify(receipt, verifier) == []


def test_ed25519_receipt_verifies_under_its_own_algorithm(ed_key):
    receipt = make_receipt(ed_key, "Ed25519")
    assert receipt["signature"]["alg"] == "Ed25519"
    verifier = nti_algorithms.verifier("Ed25519", bytes(ed_key.public_key_bytes()))
    assert nti_receipt.verify(receipt, verifier) == []


def test_the_envelope_does_not_change_with_the_algorithm(pq_key, ed_key):
    pq = make_receipt(pq_key)
    ed = make_receipt(ed_key, "Ed25519")
    assert set(pq) == set(ed)
    assert set(pq["signature"]) == set(ed["signature"])
    # The commitment is over the decision, not the signer: the same inputs must
    # produce the same root whoever signs them.
    assert pq["merkle_root"] == ed["merkle_root"]
    assert pq["signature"]["value"] != ed["signature"]["value"]


def test_unknown_algorithm_is_refused(pq_key):
    receipt = make_receipt(pq_key)
    receipt["signature"]["alg"] = "Magic-9000"
    failures = nti_receipt.verify(receipt, ube_foundation.PqcVerifier.from_public_key_hex(pq_key.public_key_hex()))
    assert len(failures) == 1
    assert "unknown signature algorithm" in failures[0]


def test_registered_but_unimplemented_algorithm_is_refused(ed_key):
    receipt = make_receipt(ed_key, "Ed25519")
    receipt["signature"]["alg"] = "SM2-SM3"
    failures = nti_receipt.verify(receipt, nti_algorithms.verifier("Ed25519", bytes(ed_key.public_key_bytes())))
    assert len(failures) == 1
    assert "cannot verify" in failures[0] or "implements" in failures[0]


def test_a_receipt_never_verifies_under_a_different_algorithm(pq_key, ed_key):
    receipt = make_receipt(ed_key, "Ed25519")
    failures = nti_receipt.verify(receipt, ube_foundation.PqcVerifier.from_public_key_hex(pq_key.public_key_hex()))
    assert failures and "verifier implements" in failures[0]


def test_aliases_resolve_to_one_canonical_name():
    assert nti_algorithms.resolve("Dilithium5").name == "ML-DSA-87"
    assert nti_algorithms.resolve("ml-dsa-87").name == "ML-DSA-87"
    assert nti_algorithms.resolve("sm2").name == "SM2-SM3"


def test_key_id_is_the_hash_of_the_public_key(ed_key):
    receipt = make_receipt(ed_key, "Ed25519")
    expected = "sha256:" + hashlib.sha256(bytes(ed_key.public_key_bytes())).hexdigest()
    assert receipt["signature"]["key_id"] == expected


def test_tampering_with_the_body_breaks_the_signature(pq_key):
    receipt = make_receipt(pq_key)
    receipt["decision"]["verdict"] = "DENY"
    failures = nti_receipt.verify(receipt, ube_foundation.PqcVerifier.from_public_key_hex(pq_key.public_key_hex()))
    assert any("does not verify" in failure for failure in failures)


def test_the_registry_records_oid_and_status():
    entries = {entry["name"]: entry for entry in nti_algorithms.registry()}
    assert entries["ML-DSA-87"]["oid"] == "2.16.840.1.101.3.4.3.19"
    assert entries["Ed25519"]["oid"] == "1.3.101.112"
    assert entries["SM2-SM3"]["oid"] == "1.2.156.10197.1.301"
    assert entries["SM2-SM3"]["status"] == "registered"
    assert entries["ML-DSA-87"]["status"] == "implemented"
