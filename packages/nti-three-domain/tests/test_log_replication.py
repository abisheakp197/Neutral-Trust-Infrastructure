"""Two running receivers, replicating over the network they share.

The unit tests in `test_log.py` use a log as its own peer. This one starts two
receivers, each with its own certificate and its own SQLite file, and lets one
pull the other's history over mutual TLS. What it checks is the property that
matters operationally: after a few exchanges the two chains are identical, and
when they are not, the pull says so instead of pretending.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from nti_domain import client, log, receipts, service, state, transport
from ube_foundation import PqcKeyPair

policy_cache = None


def policy_for(tmp_path, key) -> "object":
    key_id = "sha256:" + hashlib.sha256(bytes.fromhex(key.public_key_hex())).hexdigest()
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({
        "schema": "nti.receiver.policy/1", "policy_id": "replicated", "domain": "org-to-org",
        "trust_store": {"issuers": [{"issuer_id": "org:alpha", "keys": [
            {"key_id": key_id, "public_key": key.public_key_hex(), "status": "active"}]}]},
    }), encoding="utf-8")
    return path


def bundle(key, receipt_id: str, order: str) -> dict:
    receipt = receipts.build(
        action=receipts.action(actor="org:alpha:gate", capability_id="contract:x",
                               capability_token_ref="tok-1", effect={"order_id": order},
                               signer_id="org:alpha"),
        decision="Allow",
        observed_status=receipts.observed_status(
            reported_mode="policy_constant", reason_code="executed", source_id="receiver",
            response={}, recorded_at="2026-12-22T09:00:00Z"),
        signing_key=key, receipt_id=receipt_id, issued_at="2026-12-22T09:00:00Z",
    )
    return transport.Bundle(
        domain="org-to-org", receipt=receipt, attachments={},
        created_at="2026-12-22T09:00:01Z", producer="org:alpha",
    ).as_dict()


class Receiver:
    """A running receiver: server, client, store and log."""

    def __init__(self, tmp_path, name: str, policy):
        self.tmp_path = tmp_path / name
        self.tmp_path.mkdir(parents=True)
        certificate, key_file = service.make_self_signed_certificate(self.tmp_path / "tls")
        self.database = state.Database(self.tmp_path / "state.db")
        self.service = service.EvidenceService(
            service.Receiver.load(policy), self.database, workdir=self.tmp_path
        )
        self.http = service.EvidenceServer(
            ("127.0.0.1", 0), self.service, certfile=certificate, keyfile=key_file
        )
        self.http.run_in_thread()
        self.client = client.EvidenceClient(self.http.url, ca_file=certificate)
        self.log = self.service.log

    def close(self) -> None:
        self.http.stop()
        self.database.close()


def test_two_receivers_end_up_with_the_same_chain(tmp_path):
    key = PqcKeyPair()
    policy = policy_for(tmp_path, key)
    alpha = Receiver(tmp_path, "alpha", policy)
    try:
        beta = Receiver(tmp_path, "beta", policy)
        try:
            assert alpha.client.submit_document(bundle(key, "rcpt-1", "ORD-1"))["final_verdict"] == "PASS"

            pulled = log.Replicator(alpha.client).pull(beta.log)
            assert pulled["accepted"] == 1 and pulled["divergence"] is None
            assert beta.log.head()["entry_hash"] == alpha.log.head()["entry_hash"]

            assert beta.client.submit_document(bundle(key, "rcpt-2", "ORD-2"))["final_verdict"] == "PASS"
            back = log.Replicator(beta.client).pull(alpha.log)
            assert back["accepted"] == 1

            assert alpha.log.length() == 2 and beta.log.length() == 2
            assert alpha.log.head()["entry_hash"] == beta.log.head()["entry_hash"]
            assert alpha.log.verify() == [] and beta.log.verify() == []

            # Pulling again changes nothing: replication is idempotent.
            assert log.Replicator(alpha.client).pull(beta.log)["accepted"] == 0
        finally:
            beta.close()
    finally:
        alpha.close()


def test_a_receiver_reading_a_different_history_gets_409(tmp_path):
    key = PqcKeyPair()
    policy = policy_for(tmp_path, key)
    alpha = Receiver(tmp_path, "alpha", policy)
    try:
        beta = Receiver(tmp_path, "beta", policy)
        try:
            alpha.client.submit_document(bundle(key, "rcpt-1", "ORD-1"))
            log.Replicator(alpha.client).pull(beta.log)

            # Beta's first entry now claims a different receipt, and its hash is
            # recomputed so the chain is internally consistent. It is a valid
            # chain, and it is not alpha's chain.
            beta.database.execute(
                "UPDATE log_entries SET receipt_id = 'rcpt-other' WHERE sequence = 1"
            )
            row = dict(beta.database.query("SELECT * FROM log_entries WHERE sequence = 1")[0])
            beta.database.execute(
                "UPDATE log_entries SET entry_hash = ? WHERE sequence = 1", (log.entry_hash(row),)
            )

            # Beta accepts something new. Its next entry chains onto the edited
            # hash, so the batch no longer joins alpha's log at all, and the
            # pull refuses rather than forking the chain.
            beta.log.append(receipt_id="rcpt-2", receipt_digest="b" * 64, verdict="PASS",
                            recorded_at="2026-12-22T09:00:02Z")
            with pytest.raises(log.LogError, match="the batch has a gap"):
                log.Replicator(beta.client).pull(alpha.log)
            assert alpha.log.length() == 1, "nothing was applied"

            # Pushing the same history is refused by the receiver that holds a
            # different one, so a replica cannot overwrite a chain by posting.
            with pytest.raises(client.TransportError, match="409"):
                alpha.client.post_log(beta.log.entries())
        finally:
            beta.close()
    finally:
        alpha.close()


def test_the_log_endpoint_answers_with_entries_after_a_position(tmp_path):
    key = PqcKeyPair()
    alpha = Receiver(tmp_path, "alpha", policy_for(tmp_path, key))
    try:
        for index in range(3):
            alpha.client.submit_document(bundle(key, f"rcpt-{index}", f"ORD-{index}"))
        answer = alpha.client.get_log(after=1, limit=10)
        assert [entry["sequence"] for entry in answer["entries"]] == [2, 3]
        assert answer["head"]["sequence"] == 3
        assert answer["length"] == 3
    finally:
        alpha.close()
