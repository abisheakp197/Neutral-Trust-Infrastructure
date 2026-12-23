"""Mutual TLS: the receiver knows who is calling before it reads a bundle.

Two properties, and they are different. The handshake refuses a caller with no
certificate the receiver's CA signed. And once a certificate is present, the name
in it is compared with the producer the bundle claims, so `producer` stops being
self-asserted.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from nti_domain import client, receipts, service, state, transport
from ube_foundation import PqcKeyPair

EFFECT = {"order_id": "ORD-1", "units": 24}


def key_id_of(key) -> str:
    return "sha256:" + hashlib.sha256(bytes.fromhex(key.public_key_hex())).hexdigest()


def bundle(key, *, producer: str = "org:alpha", receipt_id: str = "rcpt-mTLS") -> transport.Bundle:
    receipt = receipts.build(
        action=receipts.action(
            actor="org:alpha:gate", capability_id="contract:x", capability_token_ref="tok-1",
            effect=EFFECT, signer_id="org:alpha",
        ),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant", reason_code="executed", source_id="receiver",
            response={}, recorded_at="2026-12-22T09:00:00Z",
        ),
        signing_key=key,
        receipt_id=receipt_id,
        issued_at="2026-12-22T09:00:00Z",
    )
    return transport.Bundle(
        domain="org-to-org", receipt=receipt, attachments={},
        created_at="2026-12-22T09:00:01Z", producer=producer,
    )


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    root = tmp_path_factory.mktemp("pki")
    ca_certificate, ca_key = service.make_certificate_authority(root / "ca")
    server_certificate, server_key = service.make_self_signed_certificate(root / "tls")
    alpha_certificate, alpha_key = service.issue_client_certificate(
        ca_certificate, ca_key, "org:alpha", root / "clients"
    )
    other_certificate, other_key = service.issue_client_certificate(
        ca_certificate, ca_key, "org:mallory", root / "clients"
    )
    return {
        "ca": ca_certificate, "server_cert": server_certificate, "server_key": server_key,
        "alpha_cert": alpha_certificate, "alpha_key": alpha_key,
        "other_cert": other_certificate, "other_key": other_key,
    }


@pytest.fixture(scope="module")
def mutual_server(tmp_path_factory, pki):
    key = PqcKeyPair()
    root = tmp_path_factory.mktemp("mutual")
    policy_path = root / "policy.json"
    policy_path.write_text(json.dumps({
        "schema": "nti.receiver.policy/1",
        "policy_id": "mutual",
        "domain": "org-to-org",
        "trust_store": {"issuers": [{"issuer_id": "org:alpha", "keys": [{
            "key_id": key_id_of(key),
            "public_key": key.public_key_hex(),
            "status": "active",
        }]}]},
    }), encoding="utf-8")
    database = state.Database(root / "state.db")
    http = service.EvidenceServer(
        ("127.0.0.1", 0),
        service.EvidenceService(service.Receiver.load(policy_path), database),
        certfile=pki["server_cert"], keyfile=pki["server_key"], client_ca=pki["ca"],
    )
    http.run_in_thread()
    yield {"url": http.url, "key": key}
    http.stop()
    database.close()


def test_a_client_without_a_certificate_cannot_connect(mutual_server, pki):
    api = client.EvidenceClient(mutual_server["url"], ca_file=pki["server_cert"])
    with pytest.raises(client.TransportError):
        api.health()


def test_a_certificate_from_another_ca_cannot_connect(mutual_server, pki, tmp_path):
    other_ca, other_key = service.make_certificate_authority(tmp_path / "other-ca")
    certificate, key_file = service.issue_client_certificate(
        other_ca, other_key, "org:alpha", tmp_path / "outsider"
    )
    api = client.EvidenceClient(
        mutual_server["url"], ca_file=pki["server_cert"],
        cert_file=certificate, key_file=key_file,
    )
    with pytest.raises(client.TransportError):
        api.health()


def test_a_signed_client_certificate_connects(mutual_server, pki):
    api = client.EvidenceClient(
        mutual_server["url"], ca_file=pki["server_cert"],
        cert_file=pki["alpha_cert"], key_file=pki["alpha_key"],
    )
    assert api.health()["status"] == "ok"


def test_a_certificate_may_not_speak_for_another_producer(mutual_server, pki):
    api = client.EvidenceClient(
        mutual_server["url"], ca_file=pki["server_cert"],
        cert_file=pki["other_cert"], key_file=pki["other_key"],
    )
    with pytest.raises(client.TransportError, match="403"):
        api.submit(bundle(mutual_server["key"]))


def test_the_named_producer_is_accepted(mutual_server, pki):
    api = client.EvidenceClient(
        mutual_server["url"], ca_file=pki["server_cert"],
        cert_file=pki["alpha_cert"], key_file=pki["alpha_key"],
    )
    answer = api.submit(bundle(mutual_server["key"], receipt_id="rcpt-accepted"))
    assert answer["final_verdict"] == "PASS"
