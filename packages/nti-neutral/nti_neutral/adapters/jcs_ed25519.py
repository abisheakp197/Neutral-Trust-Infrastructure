"""A vendor envelope that signs RFC 8785 bytes with Ed25519.

This is a different format from `sorted_json.py`, not a rename of it. A producer
whose receipts are "JCS bytes, Ed25519, hex" signs the bytes RFC 8785 defines:
keys ordered by UTF-16 code unit, numbers written the way ECMAScript writes them,
`2.0` as `2`. A verifier that canonicalises the other way computes a different
message and rejects a good signature, which is the failure Creduent reported and
the reason this module exists.

The canonicaliser is not reimplemented here. It comes from `nti_conformance.jcs`,
which is held to the `jcs` package on PyPI by `interop/jcs-vectors`, so there is
one implementation of the rule and one place for it to be wrong. When that
package is not installed the adapter reports `unsupported` rather than guessing:
a format verifier that falls back to a different canonical form is worse than one
that says it cannot answer.
"""

from __future__ import annotations

from .. import ed25519
from .base import ACCEPT, REJECT, UNDECIDABLE, UNSUPPORTED, Adapter, Result

FORMAT = "demo-rfc8785-ed25519"


def _canonicalize(payload) -> bytes | None:
    try:
        from nti_conformance import jcs
    except ImportError:
        return None
    return jcs.canonicalize(payload)


def _fields(document):
    payload = document.get("payload")
    signature = document.get("signature")
    key_id = document.get("key_id")
    algorithm = document.get("sig_alg")
    return payload, signature, key_id, algorithm


class Ed25519Adapter(Adapter):
    format = FORMAT
    name = "python-stdlib"

    def handles(self, document) -> bool:
        if not isinstance(document, dict):
            return False
        _payload, signature, _key_id, algorithm = _fields(document)
        return algorithm == "Ed25519" and isinstance(signature, str)

    def verify(self, document, context) -> Result:
        payload, signature, key_id, _algorithm = _fields(document)
        if not self.handles(document):
            return Result(UNSUPPORTED, ["not an Ed25519 envelope"], "ed25519", False)
        if not isinstance(payload, dict):
            return Result(REJECT, ["payload is not an object"], "ed25519", False)
        message = _canonicalize(payload)
        if message is None:
            # A missing canonicaliser is this verifier's gap, not a verdict on the
            # document: `undecidable` would read as "the evidence does not settle
            # it", which is a claim about the vector and not about us.
            return Result(
                UNSUPPORTED,
                ["RFC 8785 canonicalisation is unavailable: install nti-conformance"],
                "ed25519",
                False,
            )
        public_hex = ((context or {}).get("keys") or {}).get(key_id)
        if not public_hex:
            return Result(UNDECIDABLE, [f"no key for key_id {key_id!r}"], "ed25519", False)
        try:
            public = bytes.fromhex(public_hex)
            raw = bytes.fromhex(signature)
        except ValueError:
            return Result(REJECT, ["key or signature is not hex"], "ed25519", False)
        if len(raw) != 64:
            return Result(REJECT, [f"signature is {len(raw)} bytes, an Ed25519 signature is 64"],
                          "ed25519", False)
        if len(public) != 32:
            return Result(REJECT, [f"public key is {len(public)} bytes, an Ed25519 key is 32"],
                          "ed25519", False)
        if not ed25519.verify(public, message, raw):
            return Result(REJECT, ["signature does not verify over the RFC 8785 payload"],
                          "ed25519", False)
        return Result(ACCEPT, [], "ed25519", False)
