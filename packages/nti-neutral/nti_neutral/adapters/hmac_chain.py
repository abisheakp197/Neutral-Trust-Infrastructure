"""A hash-chained log with an HMAC per record: the shape every audit trail has.

This format cannot be checked by anyone but the key holder, and it has no
signature a third party can verify. That is not a defect of this adapter, it is
the property the matrix exists to expose: two formats can both say "integrity
ok" while offering completely different evidence to a court, and a neutral
report has to show that rather than collapse it into a green tick.
"""

from __future__ import annotations

import hashlib
import hmac
import json

from .base import ACCEPT, REJECT, UNDECIDABLE, Adapter, Result, canonical_bytes

FORMAT = "demo-hmac-chain"


def _record_body(record):
    return {key: value for key, value in record.items() if key not in ("prev", "hash", "mac")}


class HmacChainAdapter(Adapter):
    format = FORMAT
    name = "python-stdlib"

    def handles(self, document) -> bool:
        if isinstance(document, dict) and isinstance(document.get("records"), list):
            return True
        return isinstance(document, list) and bool(document) and isinstance(document[0], dict)

    def verify(self, document, context) -> Result:
        if not self.handles(document):
            return Result("unsupported", ["not a record chain"], "hmac-sha256", False)
        records = document["records"] if isinstance(document, dict) else document
        key_hex = (context or {}).get("hmac_key")
        previous = "0" * 64
        for number, record in enumerate(records, start=1):
            if not isinstance(record, dict):
                return Result(REJECT, [f"record {number} is not an object"], "hmac-sha256", False)
            if record.get("prev") != previous:
                return Result(REJECT, [f"record {number} does not chain to record {number - 1}"],
                              "hmac-sha256", False)
            body = canonical_bytes(_record_body(record))
            digest = hashlib.sha256(previous.encode() + body).hexdigest()
            if record.get("hash") != digest:
                return Result(REJECT, [f"record {number} hash does not match its body"],
                              "hmac-sha256", False)
            if key_hex is None:
                previous = digest
                continue
            try:
                key = bytes.fromhex(key_hex)
            except ValueError:
                return Result(REJECT, ["context hmac_key is not hex"], "hmac-sha256", False)
            expected = hmac.new(key, previous.encode() + body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(record.get("mac", "")), expected):
                return Result(REJECT, [f"record {number} was not signed with this key"],
                              "hmac-sha256", False)
            previous = digest
        if key_hex is None:
            return Result(UNDECIDABLE, ["the chain is intact but this verifier holds no key, so "
                                        "nothing here is attributable"], "hmac-sha256", False)
        return Result(ACCEPT, [], "hmac-sha256", False)


def build_chain(records, key: bytes | None = None):
    """Produce a chain, used by the vector generator and the tests."""
    out = []
    previous = "0" * 64
    for record in records:
        body = canonical_bytes(_record_body(record))
        digest = hashlib.sha256(previous.encode() + body).hexdigest()
        entry = dict(record)
        entry["prev"] = previous
        entry["hash"] = digest
        if key is not None:
            entry["mac"] = hmac.new(key, previous.encode() + body, hashlib.sha256).hexdigest()
        out.append(entry)
        previous = digest
    return out


def dumps(chain) -> str:
    return json.dumps({"records": chain}, sort_keys=True, indent=2)
