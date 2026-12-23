"""The HTTPS exchange, exercised over a real socket with real TLS."""

from __future__ import annotations

import json

import pytest

from nti_domain import authorization, client, receipts, service, state, transport, trust
from ube_foundation import PqcKeyPair

NOW_MS = 1766400000000
EFFECT = {"order_id": "ORD-1"}


@pytest.fixture(scope="module")
def signing_key():
    return PqcKeyPair()


@pytest.fixture(scope="module")
def approver():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return key, public


def make_receipt(key, receipt_id: str = "rcpt-1") -> dict:
    return receipts.build(
        action=receipts.action(
            actor="org:alpha:gate", capability_id="contract:x", capability_token_ref="tok-1",
            effect=EFFECT, signer_id="org:alpha",
        ),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant", reason_code="executed",
            source_id="receiver:org:alpha", response={}, recorded_at="2026-12-22T09:00:00Z",
        ),
        signing_key=key,
        receipt_id=receipt_id,
        issued_at="2026-12-22T09:00:00Z",
    )


def make_policy(key, approver_public, *, required=("contract",), with_authorization=False) -> dict:
    store = trust.validate({
        "schema": trust.SCHEMA,
        "policy_id": "receiver-policy-1",
        "issuers": [{"issuer_id": "org:alpha", "keys": [{
            "key_id": receipts.key_id_of(key),
            "public_key": key.public_key_hex(),
            "status": "active",
        }]}],
    })
    policy = {
        "schema": "nti.receiver.policy/1",
        "policy_id": "receiver-policy-1",
        "domain": "org-to-org",
        "trust_store": store,
        "required_evidence": list(required),
    }
    if with_authorization:
        policy["authorization"] = {
            "signers": [authorization.signer_entry("org:alpha:ops-approver", approver_public)],
            "principal": "org:alpha:gate",
            "contract_id": "contract:x",
            "arguments": EFFECT,
            "now_ms": NOW_MS,
        }
    return policy


@pytest.fixture
def server(tmp_path, signing_key, approver):
    _, approver_public = approver
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(make_policy(signing_key, approver_public)), encoding="utf-8")
    database = state.Database(tmp_path / "state.db")
    svc = service.EvidenceService(service.Receiver.load(policy_path), database)
    certificate, key_file = service.make_self_signed_certificate(tmp_path / "tls")
    http = service.EvidenceServer(("127.0.0.1", 0), svc, certfile=certificate, keyfile=key_file)
    http.run_in_thread()
    yield {"url": http.url, "cert": certificate, "db": database, "service": svc, "tmp": tmp_path}
    http.stop()
    database.close()


def bundle(key, receipt_id="rcpt-1", attachments=None, created_at="2026-12-22T09:00:01Z"):
    return transport.Bundle(
        domain="org-to-org",
        receipt=make_receipt(key, receipt_id),
        attachments=attachments if attachments is not None else {"contract": {"contract_id": "contract:x"}},
        created_at=created_at,
        producer="org:alpha",
    )


def test_health_reports_the_domain_and_the_verdict_counts(server):
    payload = client.EvidenceClient(server["url"], ca_file=server["cert"]).health()
    assert payload["status"] == "ok"
    assert payload["domain"] == "org-to-org"
    assert payload["schema"] == service.SERVICE_SCHEMA


def test_a_valid_bundle_passes_over_tls(server, signing_key):
    api = client.EvidenceClient(server["url"], ca_file=server["cert"])
    answer = api.submit(bundle(signing_key))
    assert answer["final_verdict"] == "PASS"
    assert answer["duplicate"] is False
    assert answer["report"]["layers"]["issuer_trust"]["verdict"] == "PASS"


def test_a_200_is_not_acceptance(server, signing_key):
    """The verdict is in the body. A rejected bundle still returns 200."""
    api = client.EvidenceClient(server["url"], ca_file=server["cert"])
    answer = api.submit(bundle(signing_key, attachments={}))
    assert answer["final_verdict"] == "INCONCLUSIVE"
    assert answer["report"]["layers"]["required_evidence"]["verdict"] == "INCONCLUSIVE"


def test_the_same_bundle_twice_is_idempotent(server, signing_key):
    api = client.EvidenceClient(server["url"], ca_file=server["cert"])
    # The same document, byte for byte: a rebuilt receipt has a fresh randomised
    # signature and therefore a different bundle id, which is a different case.
    document = bundle(signing_key)
    first = api.submit(document)
    second = api.submit(document)
    assert first["bundle_id"] == second["bundle_id"]
    assert first["duplicate"] is False
    assert second["duplicate"] is True
    assert second["final_verdict"] == "PASS"


def test_the_same_receipt_in_a_new_bundle_is_a_replay(server, signing_key):
    api = client.EvidenceClient(server["url"], ca_file=server["cert"])
    api.submit(bundle(signing_key))
    again = api.submit(
        bundle(
            signing_key,
            attachments={"contract": {"contract_id": "contract:x"}, "observation": {"a": 1}},
            created_at="2026-12-22T09:00:05Z",
        )
    )
    assert again["duplicate"] is False
    assert again["final_verdict"] == "FAIL"
    assert again["report"]["layers"]["replay"]["verdict"] == "FAIL"


def test_a_malformed_bundle_is_a_transport_error_not_a_verdict(server):
    api = client.EvidenceClient(server["url"], ca_file=server["cert"])
    with pytest.raises(client.TransportError, match="400"):
        api.submit_document({"schema": "nti.evidence.bundle/1"})


def test_a_report_can_be_fetched_afterwards(server, signing_key):
    api = client.EvidenceClient(server["url"], ca_file=server["cert"])
    answer = api.submit(bundle(signing_key))
    fetched = api.report(answer["bundle_id"])
    assert fetched["report"]["final_verdict"] == "PASS"


def test_an_https_client_refuses_to_run_without_a_ca(server):
    with pytest.raises(client.TransportError, match="needs a CA file"):
        client.EvidenceClient(server["url"])


def test_a_certificate_from_another_receiver_is_refused(server, tmp_path, signing_key):
    other = tmp_path / "other"
    other.mkdir()
    certificate, _ = service.make_self_signed_certificate(other)
    api = client.EvidenceClient(server["url"], ca_file=certificate)
    with pytest.raises(client.TransportError, match="CERTIFICATE_VERIFY_FAILED|failed"):
        api.health()


def test_the_receiver_remembers_across_a_restart(tmp_path, signing_key, approver):
    _, approver_public = approver
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(make_policy(signing_key, approver_public)), encoding="utf-8")
    certificate, key_file = service.make_self_signed_certificate(tmp_path / "tls")
    receiver = service.Receiver.load(policy_path)
    submitted = bundle(signing_key)

    database = state.Database(tmp_path / "state.db")
    http = service.EvidenceServer(("127.0.0.1", 0), service.EvidenceService(receiver, database),
                                  certfile=certificate, keyfile=key_file)
    http.run_in_thread()
    first = client.EvidenceClient(http.url, ca_file=certificate).submit(submitted)
    http.stop()
    database.close()

    database = state.Database(tmp_path / "state.db")
    http = service.EvidenceServer(("127.0.0.1", 0), service.EvidenceService(receiver, database),
                                  certfile=certificate, keyfile=key_file)
    http.run_in_thread()
    api = client.EvidenceClient(http.url, ca_file=certificate)
    repeat = api.submit(submitted)
    http.stop()
    database.close()

    assert first["final_verdict"] == "PASS"
    assert repeat["duplicate"] is True


def test_an_authorisation_is_consumed_once_across_two_bundles(tmp_path, signing_key, approver):
    approver_key, approver_public = approver
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(make_policy(signing_key, approver_public, required=(), with_authorization=True)),
        encoding="utf-8",
    )
    database = state.Database(tmp_path / "state.db")
    receiver = service.Receiver.load(policy_path)
    http = service.EvidenceServer(
        ("127.0.0.1", 0), service.EvidenceService(receiver, database),
        certfile=service.make_self_signed_certificate(tmp_path / "tls")[0],
        keyfile=tmp_path / "tls" / "receiver.key",
    )
    http.run_in_thread()
    api = client.EvidenceClient(http.url, ca_file=tmp_path / "tls" / "receiver.crt")

    document = authorization.sign_authorization(
        principal="org:alpha:gate", contract_id="contract:x", arguments=EFFECT,
        signer_name="org:alpha:ops-approver", signer_key=approver_key,
        signer_public=approver_public, issued_at_ms=NOW_MS - 60_000,
        expires_at_ms=NOW_MS + 3_600_000, reason="WO-1",
    )
    first = api.submit(bundle(signing_key, "rcpt-a", attachments={"authorizations": [document]}))
    second = api.submit(bundle(signing_key, "rcpt-b", attachments={"authorizations": [document]}))
    http.stop()
    database.close()

    assert first["final_verdict"] == "PASS"
    assert first["report"]["layers"]["authorization"]["verdict"] == "PASS"
    assert second["final_verdict"] == "FAIL"
    # The single-use rule refuses it inside the authorisation layer, before the
    # service's own ledger guard is reached. Two defences, one reason.
    assert "used" in second["report"]["layers"]["authorization"]["reasons"][0]


def test_the_ledger_guard_refuses_an_authorisation_consumed_while_verifying(tmp_path, signing_key):
    """The race the ledger exists for: two requests, both pass, one may consume."""
    policy = service.Receiver(
        domain="org-to-org",
        trust_store=trust.validate({
            "schema": trust.SCHEMA,
            "policy_id": "p",
            "issuers": [{"issuer_id": "org:alpha", "keys": [{
                "key_id": receipts.key_id_of(signing_key),
                "public_key": signing_key.public_key_hex(),
                "status": "active",
            }]}],
        }),
    )
    database = state.Database(tmp_path / "state.db")
    document = authorization.sign_authorization(
        principal="org:alpha:gate", contract_id="contract:x", arguments=EFFECT,
        signer_name="org:alpha:ops-approver",
        signer_key=_ed25519(), signer_public=_ed25519_public(),
        issued_at_ms=NOW_MS - 60_000, expires_at_ms=NOW_MS + 3_600_000, reason="WO-1",
    )

    def always_pass(_bundle, _receiver):
        return {"final_verdict": "PASS", "exit_code": 0, "layers": {}, "receipt_id": "rcpt"}

    svc = service.EvidenceService(policy, database, verify_bundle=always_pass)
    state.AuthorizationLedger(database).consume(document["id"])
    adjudication = svc.adjudicate(
        bundle(signing_key, attachments={"authorizations": [document]}).as_dict()
    )
    database.close()
    assert adjudication.report["final_verdict"] == "FAIL"
    assert "authorization_already_used" in adjudication.report["layers"]["authorization"]["reasons"][0]


def _ed25519():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.generate()


def _ed25519_public():
    from cryptography.hazmat.primitives import serialization

    return _ed25519().public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )


def test_a_policy_that_is_not_a_receiver_policy_is_refused_at_load(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({
        "schema": "nti.receiver.policy/1",
        "domain": "org-to-org",
        "trust_store": {"note": "this is a whole example policy, not a trust store"},
    }), encoding="utf-8")
    with pytest.raises(service.ServiceError, match="'issuers' list"):
        service.Receiver.load(path)


def test_an_internal_error_returns_500_instead_of_dropping_the_connection(tmp_path, signing_key):
    """A reset tells the producer nothing; a 500 tells it what broke."""
    def explode(bundle, receiver):
        raise RuntimeError("the trust store is on fire")

    database = state.Database(tmp_path / "state.db")
    receiver = service.Receiver(domain="org-to-org", trust_store={"issuers": []})
    certificate, key_file = service.make_self_signed_certificate(tmp_path / "tls")
    http = service.EvidenceServer(
        ("127.0.0.1", 0), service.EvidenceService(receiver, database, verify_bundle=explode),
        certfile=certificate, keyfile=key_file,
    )
    http.run_in_thread()
    try:
        api = client.EvidenceClient(http.url, ca_file=certificate)
        with pytest.raises(client.TransportError, match="500"):
            api.submit(bundle(signing_key))
    finally:
        http.stop()
        database.close()
