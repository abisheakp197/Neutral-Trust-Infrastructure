"""A vendor envelope that signs canonical JSON with Ed25519.

This is the shape most of the classical formats share: a payload, a key id, and
a signature over the canonical bytes of the payload. `demo-jcs-ed25519` is the
name used in the vectors so that nobody mistakes it for a standard that does not
exist: it stands in for any producer whose receipts are "JCS bytes, Ed25519,
hex".

Two verifiers are registered for it, and they are deliberately independent: one
uses this package's arithmetic, the other refuses to be helpful. If they ever
disagree, that is exactly the event the suite exists to report.
"""

from __future__ import annotations

from .. import ed25519
from .base import ACCEPT, REJECT, UNDECIDABLE, Adapter, Result, canonical_bytes

FORMAT = "demo-jcs-ed25519"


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
        keys = (context or {}).get("keys") or {}
        public_hex = keys.get(key_id)
        if not public_hex:
            return Result(UNDECIDABLE, [f"no key for key_id {key_id!r}"], "ed25519", False)
        try:
            public = bytes.fromhex(public_hex)
        except ValueError:
            return Result(REJECT, ["context key is not hex"], "ed25519", False)
        try:
            raw = bytes.fromhex(signature)
        except ValueError:
            return Result(REJECT, ["signature is not hex"], "ed25519", False)
        if len(raw) != 64:
            return Result(REJECT, [f"signature is {len(raw)} bytes, an Ed25519 signature is 64"],
                          "ed25519", False)
        if len(public) != 32:
            return Result(REJECT, [f"public key is {len(public)} bytes, an Ed25519 key is 32"],
                          "ed25519", False)
        if not ed25519.verify(public, canonical_bytes(payload), raw):
            return Result(REJECT, ["signature does not verify over the canonical payload"],
                          "ed25519", False)
        return Result(ACCEPT, [], "ed25519", False)


class StrictOrderAdapter(Adapter):
    """The same format, checked by a reader that refuses what the first accepts.

    It re-canonicalises the payload after a round trip through a second parse, the
    way a verifier written against a different JSON library would. When the two
    agree, the format is replayable across stacks; when they do not, the report
    says which vector and why, instead of both sides claiming the format works.
    """

    format = FORMAT
    name = "round-trip"

    def handles(self, document) -> bool:
        if not isinstance(document, dict):
            return False
        _payload, signature, _key_id, algorithm = _fields(document)
        return algorithm == "Ed25519" and isinstance(signature, str)

    def verify(self, document, context) -> Result:
        payload, signature, key_id, _algorithm = _fields(document)
        import json

        try:
            again = json.loads(json.dumps(payload, sort_keys=True))
        except (TypeError, ValueError) as exc:
            return Result(REJECT, [f"payload does not survive a round trip: {exc}"], "ed25519", False)
        if canonical_bytes(again) != canonical_bytes(payload):
            return Result(REJECT, ["payload changes when re-serialised"], "ed25519", False)
        public_hex = ((context or {}).get("keys") or {}).get(key_id)
        if not public_hex:
            return Result(UNDECIDABLE, [f"no key for key_id {key_id!r}"], "ed25519", False)
        try:
            ok = ed25519.verify(bytes.fromhex(public_hex), canonical_bytes(payload), bytes.fromhex(signature))
        except ValueError:
            return Result(REJECT, ["key or signature is not hex"], "ed25519", False)
        return Result(ACCEPT if ok else REJECT, [] if ok else ["signature does not verify"], "ed25519", False)
