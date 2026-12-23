"""Keys that are not in the process: a PKCS#11 token, and a signing service.

The token tests run against SoftHSM 2. It is a software token, so the storage is
a file — but the mechanism is PKCS#11 and the private key is non-extractable, so
these tests exercise the real code path a hardware module would take. They are
skipped when SoftHSM is not installed, and say so rather than passing quietly.
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ube_foundation import PqcKeyPair

from nti_domain import keys_hsm, receipts

SOFTHSM_UTIL = shutil.which("softhsm2-util")
MODULE = "/usr/lib/softhsm/libsofthsm2.so"
needs_token = pytest.mark.skipif(
    not SOFTHSM_UTIL or not os.path.exists(MODULE),
    reason="SoftHSM 2 and its PKCS#11 module are not installed on this machine",
)


@pytest.fixture
def token(tmp_path, monkeypatch):
    tokens = tmp_path / "tokens"
    tokens.mkdir()
    configuration = tmp_path / "softhsm2.conf"
    configuration.write_text(
        f"directories.tokendir = {tokens}\nobjectstore.backend = file\nlog.level = ERROR\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SOFTHSM2_CONF", str(configuration))
    completed = subprocess.run(
        [SOFTHSM_UTIL, "--init-token", "--free", "--label", "nti-test",
         "--so-pin", "1234", "--pin", "1234"],
        capture_output=True, text=True,
    )
    assert completed.returncode == 0, completed.stderr
    return {"label": "nti-test", "module": MODULE}


@needs_token
def test_a_token_signature_verifies_and_the_key_stays_inside(token):
    provider = keys_hsm.Pkcs11KeyProvider(
        module=token["module"], token_label=token["label"], pin="1234",
        key_label="org-alpha", create=True,
    )
    try:
        public = bytes.fromhex(provider.public_key_hex("org-alpha"))
        signature = provider.sign("org-alpha", b"a receipt body")
        Ed25519PublicKey.from_public_bytes(public).verify(signature, b"a receipt body")
        assert len(public) == 32
    finally:
        provider.close()


@needs_token
def test_the_token_refuses_a_receipt_naming_an_algorithm_it_cannot_sign(token):
    provider = keys_hsm.Pkcs11KeyProvider(
        module=token["module"], token_label=token["label"], pin="1234",
        key_label="org-alpha", create=True,
    )
    try:
        with pytest.raises(keys_hsm.TokenError, match="does not offer ML-DSA-87"):
            provider.sign("org-alpha", b"body", algorithm="ML-DSA-87")
        assert "ML-DSA-87" not in provider.supported_algorithms
    finally:
        provider.close()


@needs_token
def test_a_provider_will_not_answer_for_a_key_it_does_not_hold(token):
    provider = keys_hsm.Pkcs11KeyProvider(
        module=token["module"], token_label=token["label"], pin="1234",
        key_label="org-alpha", create=True,
    )
    try:
        with pytest.raises(keys_hsm.TokenError, match="holds 'org-alpha', not 'org-beta'"):
            provider.public_key_hex("org-beta")
    finally:
        provider.close()


@needs_token
def test_a_receipt_can_be_built_with_a_token_key(token):
    provider = keys_hsm.Pkcs11KeyProvider(
        module=token["module"], token_label=token["label"], pin="1234",
        key_label="org-alpha", create=True,
    )
    try:
        signer = keys_hsm.provider_signer(provider, "org-alpha", "Ed25519")
        receipt = receipts.build(
            action=receipts.action(
                actor="org:alpha:gate", capability_id="contract:x",
                capability_token_ref="tok-1", effect={"order_id": "ORD-1", "units": 24},
                signer_id="org:alpha",
            ),
            decision="Allow",
            observed_status=receipts.observed_status(
                reported_mode="policy_constant", reason_code="executed", source_id="receiver",
                response={}, recorded_at="2026-12-22T09:00:00Z",
            ),
            signing_key=signer,
            receipt_id="rcpt-token",
            issued_at="2026-12-22T09:00:00Z",
        )
        assert receipt["signature"]["alg"] == "Ed25519"
        assert receipt["signing_key_id"] == signer.key_id()
    finally:
        provider.close()


def test_the_remote_signer_holds_the_key_and_returns_only_signatures(tmp_path):
    key = PqcKeyPair()
    service = keys_hsm.ReferenceSigner(tmp_path / "signer.sock", {"authoriser": key})
    service.run_in_thread()
    try:
        provider = keys_hsm.RemoteSignerProvider(tmp_path / "signer.sock", algorithm="ML-DSA-87")
        assert provider.key_ids() == ("authoriser",)
        assert provider.public_key_hex("authoriser") == key.public_key_hex()

        message = b"what the authoriser permits"
        signature = provider.sign("authoriser", message)
        # The signature verifies against the public key the service reports.
        assert key.verify(message, signature.hex())
        # And the private key is not in the answer: the protocol has no field for it.
        with pytest.raises(keys_hsm.TokenError, match="no key named"):
            provider.sign("somebody-else", message)
    finally:
        service.stop()


def test_a_remote_signer_receipt_is_signed_by_the_other_process(tmp_path):
    key = PqcKeyPair()
    service = keys_hsm.ReferenceSigner(tmp_path / "signer.sock", {"authoriser": key})
    service.run_in_thread()
    try:
        signer = keys_hsm.provider_signer(
            keys_hsm.RemoteSignerProvider(tmp_path / "signer.sock"), "authoriser", "ML-DSA-87"
        )
        receipt = receipts.build(
            action=receipts.action(
                actor="org:alpha:gate", capability_id="contract:x",
                capability_token_ref="tok-1", effect={"order_id": "ORD-1", "units": 24},
                signer_id="org:alpha",
            ),
            decision="Allow",
            observed_status=receipts.observed_status(
                reported_mode="policy_constant", reason_code="executed", source_id="receiver",
                response={}, recorded_at="2026-12-22T09:00:00Z",
            ),
            signing_key=signer,
            receipt_id="rcpt-remote",
            issued_at="2026-12-22T09:00:00Z",
        )
        assert receipt["signature"]["alg"] == "ML-DSA-87"
        assert key.verify(
            receipts.canonical_bytes({k: v for k, v in receipt.items() if k != "signature"}),
            receipt["signature"]["value"],
        )
    finally:
        service.stop()
