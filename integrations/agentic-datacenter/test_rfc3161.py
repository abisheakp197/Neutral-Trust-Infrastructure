"""An anchor must be refused when it is absent, stale, or signed by someone else.

The token here is built in the test rather than fetched: a real TSA is a network
dependency, and the point is to exercise the parser and the binding, not a
provider's uptime.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone

import pytest

import nti_receipt
import rfc3161
import ube_foundation
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def _oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, body)


def _integer(value: int) -> bytes:
    body = value.to_bytes((value.bit_length() + 8) // 8 or 1, "big", signed=True)
    return _tlv(0x02, body)


def _algorithm(dotted: str) -> bytes:
    return _tlv(0x30, _oid(dotted) + _tlv(0x05, b""))


def _generalized_time(value: str) -> bytes:
    return _tlv(0x18, value.encode("ascii"))


def _tstinfo(imprint_hex: str, gen_time: str) -> bytes:
    message_imprint = _tlv(0x30, _algorithm(rfc3161.OID_SHA256) + _tlv(0x04, bytes.fromhex(imprint_hex)))
    return _tlv(
        0x30,
        _integer(1)
        + _oid("1.2.3.4.1")
        + message_imprint
        + _integer(4242)
        + _generalized_time(gen_time),
    )


def _attribute(oid: str, value: bytes) -> bytes:
    return _tlv(0x30, _oid(oid) + _tlv(0x31, value))


def _build_token(key: rsa.RSAPrivateKey, certificate: x509.Certificate, imprint_hex: str, gen_time: str) -> bytes:
    tstinfo = _tstinfo(imprint_hex, gen_time)
    attributes = sorted(
        [
            _attribute(rfc3161.OID_CONTENT_TYPE, _oid(rfc3161.OID_TSTINFO)),
            _attribute(rfc3161.OID_MESSAGE_DIGEST, _tlv(0x04, hashlib.sha256(tstinfo).digest())),
        ]
    )
    content = b"".join(attributes)
    signature = key.sign(_tlv(0x31, content), padding.PKCS1v15(), hashes.SHA256())

    signer_info = _tlv(
        0x30,
        _integer(1)
        + _tlv(0x30, certificate.issuer.public_bytes() + _integer(certificate.serial_number))
        + _algorithm(rfc3161.OID_SHA256)
        + _tlv(0xA0, content)
        + _algorithm("1.2.840.113549.1.1.11")
        + _tlv(0x04, signature),
    )
    encap = _tlv(0x30, _oid(rfc3161.OID_TSTINFO) + _tlv(0xA0, _tlv(0x04, tstinfo)))
    signed_data = _tlv(
        0x30,
        _integer(3)
        + _tlv(0x31, _algorithm(rfc3161.OID_SHA256))
        + encap
        + _tlv(0xA0, certificate.public_bytes(serialization.Encoding.DER))
        + _tlv(0x31, signer_info),
    )
    return _tlv(0x30, _oid(rfc3161.OID_SIGNED_DATA) + _tlv(0xA0, signed_data))


@pytest.fixture(scope="module")
def tsa():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TSA")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(12345)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return key, certificate.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def key():
    return ube_foundation.PqcKeyPair()


def _receipt(key, anchor_token=None):
    return nti_receipt.build(
        request={"step": 1},
        nti_request={"id": "r1", "actor": "agent", "capability": "tool.read", "action": "invoke"},
        nti_response={"decision": "Allow", "reason": "granted"},
        decision={"schema": "nti.decision/1", "verdict": "ALLOW", "reasons": ["granted"]},
        signing_key=key,
        correlation_id="r1",
        recorded_at="2026-12-03T11:00:00Z",
        anchor_token=anchor_token,
    )


def test_unanchored_receipt_still_verifies(key):
    receipt = _receipt(key)
    assert "anchor" not in receipt
    assert nti_receipt.verify(receipt, ube_foundation.PqcVerifier.from_public_key_hex(key.public_key_hex())) == []


def test_anchor_roundtrip(key, tsa):
    private_key, certificate = tsa
    body = _receipt(key)
    without_anchor = {k: v for k, v in body.items() if k != "signature"}
    token = _build_token(private_key, x509.load_pem_x509_certificate(certificate), rfc3161.imprint(without_anchor), "20261203120000Z")

    receipt = _receipt(key, anchor_token=token)
    assert receipt["anchor"]["gen_time"] == "2026-12-03T12:00:00Z"

    verifier = ube_foundation.PqcVerifier.from_public_key_hex(key.public_key_hex())
    assert nti_receipt.verify(receipt, verifier, certificate) == []


def test_anchor_without_certificate_fails_closed(key, tsa):
    private_key, certificate = tsa
    body = _receipt(key)
    without_anchor = {k: v for k, v in body.items() if k != "signature"}
    token = _build_token(private_key, x509.load_pem_x509_certificate(certificate), rfc3161.imprint(without_anchor), "20261203120000Z")

    receipt = _receipt(key, anchor_token=token)
    failures = nti_receipt.verify(receipt, ube_foundation.PqcVerifier.from_public_key_hex(key.public_key_hex()))
    assert any("no TSA certificate" in failure for failure in failures)


def test_token_over_a_different_imprint_is_refused(key, tsa):
    private_key, certificate = tsa
    token = _build_token(private_key, x509.load_pem_x509_certificate(certificate), "00" * 32, "20261203120000Z")

    receipt = _receipt(key, anchor_token=token)
    failures = nti_receipt.verify(receipt, ube_foundation.PqcVerifier.from_public_key_hex(key.public_key_hex()), certificate)
    assert any("timestamp covers" in failure for failure in failures)


def test_token_from_another_tsa_is_refused(key, tsa):
    private_key, _ = tsa
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Other TSA")])
    now = datetime.now(timezone.utc)
    other_certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(other.public_key())
        .serial_number(999)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(other, hashes.SHA256())
    )

    body = _receipt(key)
    without_anchor = {k: v for k, v in body.items() if k != "signature"}
    token = _build_token(other, other_certificate, rfc3161.imprint(without_anchor), "20261203120000Z")
    receipt = _receipt(key, anchor_token=token)

    trusted = tsa[1]
    failures = nti_receipt.verify(receipt, ube_foundation.PqcVerifier.from_public_key_hex(key.public_key_hex()), trusted)
    assert any("does not verify against the supplied TSA certificate" in failure for failure in failures)


def test_swapping_the_anchor_breaks_the_receipt_signature(key, tsa):
    private_key, certificate = tsa
    receipt = _receipt(key)
    without_anchor = {k: v for k, v in receipt.items() if k != "signature"}
    token = _build_token(private_key, x509.load_pem_x509_certificate(certificate), rfc3161.imprint(without_anchor), "20261203120000Z")

    receipt["anchor"] = {
        "kind": "rfc3161",
        "imprint": rfc3161.imprint(without_anchor),
        "gen_time": "2026-12-03T12:00:00Z",
        "token_b64": base64.b64encode(token).decode(),
    }
    failures = nti_receipt.verify(receipt, ube_foundation.PqcVerifier.from_public_key_hex(key.public_key_hex()), certificate)
    assert any("signature does not verify" in failure for failure in failures)


def test_token_from_response_unwraps_a_successful_reply(tsa):
    private_key, certificate = tsa
    token = _build_token(private_key, x509.load_pem_x509_certificate(certificate), "ab" * 32, "20261203120000Z")
    response = _tlv(0x30, _tlv(0x30, _integer(0)) + token)

    assert rfc3161.token_from_response(response) == token
    assert rfc3161.token_from_response(token) == token


def test_token_from_response_refuses_a_rejected_request():
    from rfc3161 import DerError

    response = _tlv(0x30, _tlv(0x30, _integer(2)) + _tlv(0x30, _oid("1.2.3.4")))
    with pytest.raises(DerError, match="refused"):
        rfc3161.token_from_response(response)
