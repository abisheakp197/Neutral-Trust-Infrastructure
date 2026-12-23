"""The /5 authority slot: permission inside the signed evidence.

A /4 receipt commits to what the gate signed. A /5 receipt commits to that plus
the authority the gate acted under, so a receipt cannot present itself as
authorised after the fact. These tests exercise the slot through the verifier the
service actually calls, not through the builder alone.
"""

from __future__ import annotations

import hashlib
import json

import pytest

import nti_algorithms
import nti_receipt
from nti_domain import receipts, verify
from ube_foundation import PqcKeyPair

EFFECT = {"order_id": "ORD-1", "units": 2400}
JECT = "2026-12-22T09:00:00Z"


def key_id_of(key) -> str:
    return "sha256:" + hashlib.sha256(bytes.fromhex(key.public_key_hex())).hexdigest()


@pytest.fixture(scope="module")
def material():
    gate, authoriser = PqcKeyPair(), PqcKeyPair()
    effect_digest = receipts.receipt_module.sha256_hex(
        receipts.receipt_module.canonical_bytes(EFFECT)
    ) if hasattr(receipts, "receipt_module") else nti_receipt.sha256_hex(
        nti_receipt.canonical_bytes(EFFECT)
    )
    authority = nti_receipt.build_authority(
        authorizer_id="org:alpha:policy",
        approved_effect_digest=effect_digest,
        signing_key=authoriser,
        scope={"capability_id": "contract:freight"},
        authorized_at="2026-12-22T08:00:00Z",
        expires_at="2026-12-22T18:00:00Z",
    )
    receipt = nti_receipt.build_v5(
        action={
            "actor": "org:alpha:gate",
            "capability_id": "contract:freight",
            "capability_token_ref": "tok-1",
            "payload_hash": effect_digest,
            "signer_id": "org:alpha",
        },
        decision="Allow",
        observed_status={
            "reported_mode": "policy_constant",
            "reason_code": "executed",
            "source_id": "receiver",
            "response_digest": "00",
            "revoked_at": None,
            "recorded_at": JECT,
        },
        authority=authority,
        signing_key=gate,
        receipt_id="rcpt-v5",
        issued_at=JECT,
    )
    return {"gate": gate, "authoriser": authoriser, "receipt": receipt, "authority": authority,
            "effect_digest": effect_digest}


def trust_store(material, *, with_authorizer: bool = True) -> dict:
    store = {
        "policy_id": "test",
        "issuers": [{
            "issuer_id": "org:alpha",
            "keys": [{"key_id": key_id_of(material["gate"]),
                      "public_key": material["gate"].public_key_hex(), "status": "active"}],
        }],
    }
    if with_authorizer:
        store["authorizers"] = [{
            "authorizer_id": "org:alpha:policy",
            "keys": [{"key_id": key_id_of(material["authoriser"]),
                      "public_key_hex": material["authoriser"].public_key_hex(),
                      "status": "active"}],
        }]
    return store


def check(tmp_path, receipt, store) -> verify.Result:
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(receipt), encoding="utf-8")
    return verify.verify_receipt(receipt_path=path, trust_store=store, domain="org-to-org")


def layer(result, name):
    return next(entry for entry in result.layers if entry.name == name)


def test_a_bound_authority_passes(tmp_path, material):
    result = check(tmp_path, material["receipt"], trust_store(material))
    assert layer(result, "integrity").verdict == "PASS"
    permission = layer(result, "permission")
    assert permission.verdict == "PASS", permission.reasons
    assert permission.detail["approved_effect_digest"] == material["effect_digest"]


def test_an_effect_nobody_approved_fails(tmp_path, material):
    receipt = dict(material["receipt"])
    receipt["action"] = {**receipt["action"], "payload_hash": "2" * 64}
    result = check(tmp_path, receipt, trust_store(material))
    permission = layer(result, "permission")
    assert permission.verdict == "FAIL"
    assert "not the effect anyone permitted" in " ".join(permission.reasons)


def test_editing_the_authority_fails_before_the_effect_is_compared(tmp_path, material):
    receipt = dict(material["receipt"])
    widened = {**material["authority"], "scope": {"operations": ["release", "destroy"]}}
    receipt["authority"] = widened
    result = check(tmp_path, receipt, trust_store(material))
    # The root covers the authority, so the integrity layer already refuses it.
    assert layer(result, "integrity").verdict == "FAIL"
    assert result.final == "FAIL"


def test_an_authority_signed_by_an_unlisted_key_fails(tmp_path, material):
    store = trust_store(material)
    store["authorizers"][0]["keys"][0]["key_id"] = "sha256:" + "0" * 64
    result = check(tmp_path, material["receipt"], store)
    permission = layer(result, "permission")
    assert permission.verdict == "FAIL"
    assert "not a key of" in " ".join(permission.reasons)


def test_no_named_authoriser_is_inconclusive_not_a_pass(tmp_path, material):
    result = check(tmp_path, material["receipt"], trust_store(material, with_authorizer=False))
    permission = layer(result, "permission")
    assert permission.verdict == "INCONCLUSIVE"
    assert "names no authoriser" in " ".join(permission.reasons)


def test_a_receipt_issued_before_the_authority_fails(tmp_path, material):
    receipt = dict(material["receipt"], issued_at="2026-12-22T07:00:00Z")
    result = check(tmp_path, receipt, trust_store(material))
    permission = layer(result, "permission")
    assert permission.verdict == "FAIL"
    assert "before the authority was granted" in " ".join(permission.reasons)


def test_a_receipt_issued_after_the_authority_expired_fails(tmp_path, material):
    receipt = dict(material["receipt"], issued_at="2026-12-23T09:00:00Z")
    result = check(tmp_path, receipt, trust_store(material))
    permission = layer(result, "permission")
    assert permission.verdict == "FAIL"
    assert "after the authority expired" in " ".join(permission.reasons)


def test_a_scope_member_this_verifier_knows_is_compared(tmp_path, material):
    permission = layer(check(tmp_path, material["receipt"], trust_store(material)), "permission")
    assert permission.detail["scope_evaluated"] == ["capability_id"]
    assert permission.detail["scope_unevaluated"] == []


def reissued(material, *, scope, receipt_id):
    """The same receipt with a different scope, authority re-signed."""
    authority = nti_receipt.build_authority(
        authorizer_id="org:alpha:policy",
        approved_effect_digest=material["effect_digest"],
        signing_key=material["authoriser"],
        scope=scope,
        authorized_at="2026-12-22T08:00:00Z",
        expires_at="2026-12-22T18:00:00Z",
    )
    return nti_receipt.build_v5(
        action=material["receipt"]["action"], decision="Allow",
        observed_status=material["receipt"]["observed_status"],
        authority=authority, signing_key=material["gate"],
        receipt_id=receipt_id, issued_at=JECT,
    )


def test_a_scope_member_it_does_not_know_is_reported_not_guessed(tmp_path, material):
    receipt = reissued(
        material,
        scope={"capability_id": "contract:freight", "max_units": 3000},
        receipt_id="rcpt-v5-scope",
    )
    permission = layer(check(tmp_path, receipt, trust_store(material)), "permission")
    assert permission.verdict == "INCONCLUSIVE"
    assert permission.detail["scope_unevaluated"] == ["max_units"]


def test_a_scope_that_names_another_capability_fails(tmp_path, material):
    receipt = reissued(
        material,
        scope={"capability_id": "contract:not-this-one"},
        receipt_id="rcpt-v5-other",
    )
    permission = layer(check(tmp_path, receipt, trust_store(material)), "permission")
    assert permission.verdict == "FAIL"
    assert "the receipt acts as 'contract:freight'" in " ".join(permission.reasons)


def test_a_receipt_without_the_slot_says_so(tmp_path, material):
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(material["receipt"]), encoding="utf-8")
    receipt = nti_receipt.build_v4(
        action=material["receipt"]["action"], decision="Allow",
        observed_status=material["receipt"]["observed_status"],
        signing_key=material["gate"], receipt_id="rcpt-v4", issued_at=JECT,
    )
    path.write_text(json.dumps(receipt), encoding="utf-8")
    result = verify.verify_receipt(
        receipt_path=path, trust_store=trust_store(material), domain="org-to-org"
    )
    permission = layer(result, "permission")
    assert permission.verdict == "INCONCLUSIVE"
    assert "no authority slot" in " ".join(permission.reasons)


def test_a_v4_root_cannot_carry_the_slot(material):
    """Relabelling a /5 receipt as /4 must not keep it valid."""
    verifier = nti_algorithms.adapt(
        __import__("ube_foundation").PqcVerifier.from_public_key_hex(
            material["gate"].public_key_hex()
        )
    )
    relabelled = {**material["receipt"], "schema": "nti.receipt.pq/4"}
    failures = nti_receipt.verify(relabelled, verifier)
    assert any("authority block" in failure for failure in failures)
