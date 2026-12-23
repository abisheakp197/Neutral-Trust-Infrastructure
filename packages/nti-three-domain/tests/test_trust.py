"""The trust store decides who may speak, and when."""

from __future__ import annotations

import json

import pytest

from nti_domain import receipts, trust


def test_a_valid_store_resolves_the_key(store_for, issuer_key):
    store = store_for()
    resolution = trust.resolve(store, "org:alpha", receipts.key_id_of(issuer_key), "2026-12-20T10:00:00Z")
    assert resolution.ok
    assert resolution.reason == trust.TRUSTED
    assert resolution.key.key_id == receipts.key_id_of(issuer_key)


def test_an_issuer_outside_the_store_is_not_trusted(store_for, issuer_key):
    resolution = trust.resolve(store_for(), "org:gamma", receipts.key_id_of(issuer_key), "2026-12-20T10:00:00Z")
    assert not resolution.ok
    assert resolution.reason == trust.UNKNOWN_ISSUER


def test_a_key_not_registered_for_that_issuer_is_not_trusted(store_for, issuer_key):
    resolution = trust.resolve(store_for(), "org:alpha", "sha256:" + "0" * 64, "2026-12-20T10:00:00Z")
    assert not resolution.ok
    assert resolution.reason == trust.UNKNOWN_KEY


def test_a_receipt_dated_after_revocation_is_refused(store_for, issuer_key):
    store = store_for(status="revoked", revoked_at="2026-12-01T00:00:00Z")
    resolution = trust.resolve(store, "org:alpha", receipts.key_id_of(issuer_key), "2026-12-20T10:00:00Z")
    assert not resolution.ok
    assert resolution.reason == trust.REVOKED_BEFORE


def test_a_receipt_dated_before_revocation_still_stands(store_for, issuer_key):
    store = store_for(status="revoked", revoked_at="2026-12-25T00:00:00Z")
    resolution = trust.resolve(store, "org:alpha", receipts.key_id_of(issuer_key), "2026-12-20T10:00:00Z")
    assert resolution.ok
    assert "revoked" in resolution.detail
    assert "signature stands" in resolution.detail


def test_a_key_not_yet_valid_is_refused(store_for, issuer_key):
    store = store_for(not_before="2027-01-01T00:00:00Z")
    resolution = trust.resolve(store, "org:alpha", receipts.key_id_of(issuer_key), "2026-12-20T10:00:00Z")
    assert not resolution.ok
    assert resolution.reason == trust.NOT_YET_VALID


def test_an_expired_key_is_refused(store_for, issuer_key):
    store = store_for(not_after="2026-12-01T00:00:00Z")
    resolution = trust.resolve(store, "org:alpha", receipts.key_id_of(issuer_key), "2026-12-20T10:00:00Z")
    assert not resolution.ok
    assert resolution.reason == trust.EXPIRED_BEFORE


def test_a_receipt_with_no_signer_is_refused(store_for, issuer_key):
    resolution = trust.resolve(store_for(), None, receipts.key_id_of(issuer_key), "2026-12-20T10:00:00Z")
    assert not resolution.ok
    assert resolution.reason == trust.UNKNOWN_ISSUER


def test_a_mislabelled_key_is_refused_at_load(tmp_path, issuer_key):
    path = tmp_path / "store.json"
    path.write_text(
        json.dumps(
            {
                "schema": trust.SCHEMA,
                "policy_id": "p",
                "issuers": [
                    {
                        "issuer_id": "org:alpha",
                        "keys": [
                            {
                                "key_id": "sha256:" + "1" * 64,
                                "public_key": issuer_key.public_key_hex(),
                                "status": "active",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(trust.TrustStoreError, match="does not match the public key"):
        trust.load(path)


def test_a_store_with_a_duplicate_key_is_refused(tmp_path):
    path = tmp_path / "store.json"
    path.write_text('{"schema": "nti.trust.issuers/1", "issuers": [], "issuers": []}', encoding="utf-8")
    with pytest.raises(trust.TrustStoreError, match="twice"):
        trust.load(path)


def test_an_unknown_status_is_refused():
    with pytest.raises(trust.TrustStoreError, match="status"):
        trust.validate(
            {
                "schema": trust.SCHEMA,
                "policy_id": "p",
                "issuers": [{"issuer_id": "org:alpha", "keys": [
                    {"key_id": "sha256:" + "0" * 64, "public_key": "00", "status": "maybe"}]}],
            }
        )


def test_a_timestamp_without_a_timezone_is_refused(store_for, issuer_key):
    resolution = trust.resolve(store_for(), "org:alpha", receipts.key_id_of(issuer_key), "2026-12-20T10:00:00")
    assert not resolution.ok
    assert resolution.reason == trust.NOT_YET_VALID
