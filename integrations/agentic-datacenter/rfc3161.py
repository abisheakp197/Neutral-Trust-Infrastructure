"""RFC 3161 timestamp anchors for NTI receipts.

A receipt's `recorded_at` is written by the issuer, so it proves nothing about
when the record existed: an operator can backdate it or set the clock forward.
An RFC 3161 timestamp closes that, because the time comes from a third party and
cannot be changed afterwards without invalidating the token.

The anchor binds the receipt body by digest. The TSA never sees the receipt; it
sees a SHA-256 imprint and signs it. Verifying consists of recomputing that
imprint from the receipt and checking that the token timestamps the same value.

Verification needs the TSA certificate. Without it the imprint comparison still
proves the token was made for this receipt, but not that the token came from a
TSA: anyone can mint a token over any digest. So a receipt carrying an anchor is
refused unless the caller names the certificate that should have issued it.

Only the structures a timestamp token needs are parsed, and only RSA PKCS#1 v1.5
or ECDSA with SHA-256 are accepted for the TSA's own signature. Anything else is
reported as unsupported rather than silently accepted.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from datetime import datetime
from typing import Any

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"

# Real authorities differ: FreeTSA signs with ECDSA over SHA-384 while the
# imprint it timestamps is SHA-256, so the two are chosen independently.
DIGEST_OIDS = {OID_SHA256: "sha256", OID_SHA384: "sha384", OID_SHA512: "sha512"}
RSA_PKCS1_OIDS = {
    "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384",
    "1.2.840.113549.1.1.13": "sha512",
}
ECDSA_OIDS = {
    "1.2.840.10045.4.3.2": "sha256",
    "1.2.840.10045.4.3.3": "sha384",
    "1.2.840.10045.4.3.4": "sha512",
}
OID_RSA_PSS = "1.2.840.113549.1.1.10"

TAG_SEQUENCE = 0x30
TAG_SET = 0x31
TAG_INTEGER = 0x02
TAG_OID = 0x06
TAG_OCTET_STRING = 0x04
TAG_GENERALIZED_TIME = 0x18
TAG_NULL = 0x05


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def imprint(body: dict[str, Any]) -> str:
    """The digest a TSA timestamps: SHA-256 over the receipt body without the anchor."""
    return hashlib.sha256(canonical_bytes(body)).hexdigest()


class DerError(ValueError):
    """The token is not the DER the parser expects."""


def _read(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise DerError("truncated element")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise DerError("truncated length")
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise DerError("unsupported length encoding")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    end = offset + length
    if end > len(data):
        raise DerError("element runs past the end of the buffer")
    return tag, data[offset:end], end


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    body = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _encode_length(len(content)) + content


def _children(der: bytes) -> list[dict[str, Any]]:
    """Split a constructed element's content into tag/value/raw triples."""
    out: list[dict[str, Any]] = []
    offset = 0
    while offset < len(der):
        tag, value, next_offset = _read(der, offset)
        out.append({"tag": tag, "value": value, "raw": der[offset:next_offset]})
        offset = next_offset
    return out


def _expect(element: dict[str, Any], tag: int, what: str) -> bytes:
    if element["tag"] != tag:
        raise DerError(f"{what} has tag 0x{element['tag']:02x}, expected 0x{tag:02x}")
    return element["value"]


def _decode_oid(value: bytes) -> str:
    if not value:
        raise DerError("empty object identifier")
    first = value[0]
    parts = [first // 40, first % 40]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(current)
            current = 0
    return ".".join(str(part) for part in parts)


def _decode_integer(value: bytes) -> int:
    return int.from_bytes(value, "big", signed=True)


def _decode_generalized_time(value: bytes) -> datetime:
    text = value.decode("ascii").rstrip("Z")
    for fmt, size in (("%Y%m%d%H%M%S", 14), ("%Y%m%d%H%M", 12), ("%Y%m%d%H", 10)):
        if len(text) >= size:
            return datetime.strptime(text[:size], fmt)
    raise DerError(f"unparsable GeneralizedTime {value!r}")


def token_from_response(der: bytes) -> bytes:
    """Return the TimeStampToken from what a TSA returns.

    A TSA answers with a TimeStampResp, which wraps the token after a
    PKIStatusInfo. `openssl ts` writes that wrapper to disk, so a caller who
    passes the file straight through needs this before `parse_token`.
    """
    tag, content, _ = _read(der, 0)
    if tag != TAG_SEQUENCE:
        raise DerError("response is not a SEQUENCE")
    children = _children(content)
    if not children:
        raise DerError("response is empty")
    if children[0]["tag"] == TAG_OID:
        return der  # already a token
    if len(children) != 2:
        raise DerError("response does not hold a status and a token")
    status = _children(_expect(children[0], TAG_SEQUENCE, "PKIStatusInfo"))
    if not status:
        raise DerError("PKIStatusInfo is empty")
    code = _decode_integer(_expect(status[0], TAG_INTEGER, "status"))
    if code not in (0, 1):
        raise DerError(f"the timestamp authority refused the request, status {code}")
    return children[1]["raw"]


def parse_token(der: bytes) -> dict[str, Any]:
    """Parse a TimeStampToken into the fields a verifier needs.

    Returns the imprint the token covers, the time it asserts, the encapsulated
    TSTInfo bytes, the signer attributes and the signature, so that the caller
    can check each one rather than trusting the parse.
    """
    tag, content, end = _read(der, 0)
    if tag != TAG_SEQUENCE:
        raise DerError("token is not a SEQUENCE")
    if end != len(der):
        raise DerError("trailing bytes after the token")

    info = _children(content)
    if len(info) < 2:
        raise DerError("ContentInfo is incomplete")
    content_type = _decode_oid(_expect(info[0], TAG_OID, "contentType"))
    if content_type != OID_SIGNED_DATA:
        raise DerError(f"contentType is {content_type}, expected SignedData")

    explicit = _children(_expect(info[1], 0xA0, "content"))
    if len(explicit) != 1:
        raise DerError("content does not hold exactly one element")
    signed_data = _children(_expect(explicit[0], TAG_SEQUENCE, "SignedData"))

    if len(signed_data) < 4:
        raise DerError("SignedData is incomplete")
    encap = _children(_expect(signed_data[2], TAG_SEQUENCE, "encapContentInfo"))
    if len(encap) < 2:
        raise DerError("encapContentInfo carries no content")
    encap_type = _decode_oid(_expect(encap[0], TAG_OID, "eContentType"))
    if encap_type != OID_TSTINFO:
        raise DerError(f"eContentType is {encap_type}, expected id-ct-TSTInfo")

    inner = _children(_expect(encap[1], 0xA0, "eContent"))
    if len(inner) != 1:
        raise DerError("eContent does not hold exactly one element")
    tstinfo = _expect(inner[0], TAG_OCTET_STRING, "eContent")

    signer_infos = [element for element in signed_data[3:] if element["tag"] == TAG_SET]
    if not signer_infos:
        raise DerError("SignedData carries no signerInfos")
    signers = _children(signer_infos[-1]["value"])
    if not signers:
        raise DerError("signerInfos is empty")

    return {
        "imprint": _tstinfo_imprint(tstinfo),
        "gen_time": _tstinfo_time(tstinfo),
        "tstinfo": tstinfo,
        "signer": _signer(signers[0]),
    }


def _tstinfo_imprint(tstinfo: bytes) -> tuple[str, str]:
    tag, content, _ = _read(tstinfo, 0)
    if tag != TAG_SEQUENCE:
        raise DerError("TSTInfo is not a SEQUENCE")
    fields = _children(content)
    if len(fields) < 3:
        raise DerError("TSTInfo is incomplete")
    message_imprint = _children(_expect(fields[2], TAG_SEQUENCE, "messageImprint"))
    if len(message_imprint) != 2:
        raise DerError("messageImprint is incomplete")
    algorithm = _children(_expect(message_imprint[0], TAG_SEQUENCE, "hashAlgorithm"))
    algorithm_oid = _decode_oid(_expect(algorithm[0], TAG_OID, "hashAlgorithm"))
    digest = _expect(message_imprint[1], TAG_OCTET_STRING, "hashedMessage")
    return algorithm_oid, digest.hex()


def _tstinfo_time(tstinfo: bytes) -> str:
    tag, content, _ = _read(tstinfo, 0)
    fields = _children(content)
    for field in fields:
        if field["tag"] == TAG_GENERALIZED_TIME:
            return _decode_generalized_time(field["value"]).strftime("%Y-%m-%dT%H:%M:%SZ")
    raise DerError("TSTInfo carries no genTime")


def _signer(signer: dict[str, Any]) -> dict[str, Any]:
    fields = _children(_expect(signer, TAG_SEQUENCE, "SignerInfo"))
    if len(fields) < 5:
        raise DerError("SignerInfo is incomplete")
    index = 2
    digest_algorithm = _children(_expect(fields[index], TAG_SEQUENCE, "digestAlgorithm"))
    digest_oid = _decode_oid(_expect(digest_algorithm[0], TAG_OID, "digestAlgorithm"))
    index += 1

    signed_attrs_raw = None
    if fields[index]["tag"] == 0xA0:
        signed_attrs_raw = fields[index]["raw"]
        index += 1

    signature_algorithm = _children(_expect(fields[index], TAG_SEQUENCE, "signatureAlgorithm"))
    signature_oid = _decode_oid(_expect(signature_algorithm[0], TAG_OID, "signatureAlgorithm"))
    index += 1
    signature = _expect(fields[index], TAG_OCTET_STRING, "signature")

    return {
        "digest_algorithm": digest_oid,
        "signature_algorithm": signature_oid,
        "signed_attrs": signed_attrs_raw,
        "signature": signature,
        "sid": fields[1]["raw"],
    }


def _signed_attribute(signed_attrs_raw: bytes, attribute_oid: str) -> bytes | None:
    _, content, _ = _read(signed_attrs_raw, 0)
    for attribute in _children(content):
        fields = _children(_expect(attribute, TAG_SEQUENCE, "Attribute"))
        if len(fields) != 2:
            continue
        if _decode_oid(_expect(fields[0], TAG_OID, "attribute type")) != attribute_oid:
            continue
        values = _children(_expect(fields[1], TAG_SET, "attribute values"))
        if not values:
            return None
        return values[0]["value"]
    return None


def verify_anchor(
    receipt: dict[str, Any],
    body_without_anchor: dict[str, Any],
    tsa_certificate_pem: bytes | str | None,
) -> list[str]:
    """Check the anchor against the receipt body. Returns failures; empty means valid."""
    anchor = receipt.get("anchor")
    if not isinstance(anchor, dict):
        return ["anchor is present but is not an object"]
    if anchor.get("kind") != "rfc3161":
        return [f"anchor kind is {anchor.get('kind')!r}, expected 'rfc3161'"]

    expected = imprint(body_without_anchor)
    if anchor.get("imprint") != expected:
        return [f"anchor imprint is {anchor.get('imprint')}, recomputed {expected}"]

    token_b64 = anchor.get("token_b64")
    if not isinstance(token_b64, str) or not token_b64:
        return ["anchor carries no token"]
    try:
        der = base64.b64decode(token_b64, validate=True)
    except (binascii.Error, ValueError):
        return ["anchor token is not valid base64"]

    try:
        parsed = parse_token(der)
    except DerError as error:
        return [f"anchor token is malformed: {error}"]

    failures: list[str] = []
    algorithm, digest_hex = parsed["imprint"]
    if algorithm != OID_SHA256:
        failures.append(f"timestamp imprint uses {algorithm}, expected SHA-256")
    if digest_hex != expected:
        failures.append(f"timestamp covers {digest_hex}, receipt is {expected}")
    if anchor.get("gen_time") != parsed["gen_time"]:
        failures.append(f"anchor gen_time is {anchor.get('gen_time')!r}, token says {parsed['gen_time']!r}")

    if tsa_certificate_pem is None:
        failures.append("anchor present but no TSA certificate supplied: token authenticity is unverified")
        return failures

    failures.extend(_verify_token_signature(parsed, tsa_certificate_pem))
    return failures


def _verify_token_signature(parsed: dict[str, Any], certificate_pem: bytes | str) -> list[str]:
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding

    if isinstance(certificate_pem, str):
        certificate_pem = certificate_pem.encode()

    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem)
    except ValueError as error:
        return [f"TSA certificate is not readable: {error}"]

    signer = parsed["signer"]
    if signer["signed_attrs"] is None:
        return ["token carries no signed attributes, so it asserts no message digest"]

    digest_name = DIGEST_OIDS.get(signer["digest_algorithm"])
    if digest_name is None:
        return [f"token digest algorithm {signer['digest_algorithm']} is not supported"]
    digest = getattr(hashes, digest_name.upper())()

    content_digest = _signed_attribute(signer["signed_attrs"], OID_MESSAGE_DIGEST)
    if content_digest is None:
        return ["token carries no messageDigest attribute"]
    if content_digest != hashlib.new(digest_name, parsed["tstinfo"]).digest():
        return ["messageDigest attribute does not match the timestamped content"]

    content_type = _signed_attribute(signer["signed_attrs"], OID_CONTENT_TYPE)
    if content_type is None or _decode_oid(content_type) != OID_TSTINFO:
        return ["contentType attribute does not name TSTInfo"]

    # The signature covers the attributes re-tagged as a SET, not as [0].
    _, attributes, _ = _read(signer["signed_attrs"], 0)
    signed = _tlv(TAG_SET, attributes)
    signature = signer["signature"]
    algorithm = signer["signature_algorithm"]

    def attempts():
        if algorithm in RSA_PKCS1_OIDS:
            name = RSA_PKCS1_OIDS[algorithm]
            yield lambda: certificate.public_key().verify(
                signature, signed, padding.PKCS1v15(), getattr(hashes, name.upper())()
            )
        elif algorithm in ECDSA_OIDS:
            name = ECDSA_OIDS[algorithm]
            yield lambda: certificate.public_key().verify(
                signature, signed, ec.ECDSA(getattr(hashes, name.upper())())
            )
        elif algorithm == OID_RSA_PSS:
            # The parameters name the hash; the common ones are tried rather than
            # parsed, since a wrong guess fails the verify anyway.
            for name in ("sha256", "sha384", "sha512"):
                digest_class = getattr(hashes, name.upper())
                yield lambda digest_class=digest_class: certificate.public_key().verify(
                    signature,
                    signed,
                    padding.PSS(mgf=padding.MGF1(digest_class()), salt_length=digest_class().digest_size),
                    digest_class(),
                )

    tried = False
    for attempt in attempts():
        tried = True
        try:
            attempt()
            return []
        except InvalidSignature:
            continue
        except Exception as error:  # a key of the wrong type for the algorithm
            return [f"timestamp signature could not be checked: {error}"]

    if not tried:
        return [f"token signature algorithm {algorithm} is not supported"]
    return ["timestamp signature does not verify against the supplied TSA certificate"]
