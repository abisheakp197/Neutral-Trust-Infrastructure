"""The hash-chained receipt log, and the verifier that re-walks it.

Version 2 of the record adds two fields: `args_sha256` binds the decision to the
arguments it was made about even when the arguments themselves are redacted, and
`caller` names the authenticated identity that asked, when the transport
authenticates one.

Version 3 adds `args_merkle_root`: the root of a Merkle tree over the argument
fields, so one field can later be revealed and proven against this receipt
without revealing the rest. The root is in the signed body, so a disclosure
cannot be moved to a different call.

Version 1 records (no args_sha256, no caller) still verify under the field list
they were written with. A record's field list is chosen by its own `v`, never by
the reader, and a field outside that list makes the record invalid: an unbound
field is a field the signature never covered.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time

from .jsonstrict import DuplicateKeyError, canonical_bytes, loads_strict

RECEIPT_KEYS_V1 = ("v", "tool", "args", "decision", "reason", "call_id", "ts", "prev")
RECEIPT_KEYS_V2 = ("v", "tool", "args", "args_sha256", "caller", "decision", "reason", "call_id", "ts", "prev")
RECEIPT_KEYS_V3 = RECEIPT_KEYS_V2 + ("args_merkle_root",)
RECEIPT_KEYS = {1: RECEIPT_KEYS_V1, 2: RECEIPT_KEYS_V2, 3: RECEIPT_KEYS_V3}
ENVELOPE_KEYS = ("hash", "alg", "sig", "pk")


class NoSigner:
    alg = "sha256"

    def sign(self, blob):
        return None, None


class HmacSigner:
    alg = "hmac-sha256"

    def __init__(self, key):
        self.key = key

    def sign(self, blob):
        return hmac.new(self.key, blob, hashlib.sha256).hexdigest(), None


class PqSigner:
    alg = "ml-dsa-87"

    def __init__(self, keypair):
        self.keypair = keypair

    def sign(self, blob):
        return self.keypair.sign(blob), self.keypair.public_key_hex()


def load_signer(log):
    pq_path = os.environ.get("NTI_PQ_KEY")
    hmac_hex = os.environ.get("NTI_HMAC_KEY")

    if pq_path:
        try:
            from ube_foundation import PqcKeyPair
        except ImportError:
            raise SystemExit("NTI_PQ_KEY is set but ube-foundation is not installed")
        path = os.path.expanduser(pq_path)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                keypair = PqcKeyPair.from_json(handle.read())
        else:
            keypair = PqcKeyPair()
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(keypair.to_json())
            log(f"generated ML-DSA-87 signing key at {path}")
        return PqSigner(keypair)

    if hmac_hex:
        return HmacSigner(bytes.fromhex(hmac_hex))

    return NoSigner()


class Receipts:
    def __init__(self, path, signer):
        self.path = path
        self.signer = signer
        self.prev = "0" * 64
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)

    def append(self, tool, redacted_args, args_sha256, allowed, reason, call_id, caller=None, args_merkle_root=None):
        record = {
            "v": 3 if args_merkle_root else 2,
            "tool": tool,
            "args": redacted_args,
            "args_sha256": args_sha256,
            "caller": caller,
            "decision": "Allow" if allowed else "Deny",
            "reason": reason,
            "call_id": call_id,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "prev": self.prev,
        }
        if args_merkle_root:
            record["args_merkle_root"] = args_merkle_root
        base = {key: record[key] for key in RECEIPT_KEYS[record["v"]]}
        blob = canonical_bytes(base)
        digest = hashlib.sha256(blob).hexdigest()
        record["hash"] = digest
        record["alg"] = self.signer.alg
        signature, public_key = self.signer.sign(blob)
        if signature:
            record["sig"] = signature
        if public_key:
            record["pk"] = public_key
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
        self.prev = digest
        return digest


def verify_receipts(path, require_signature=False, hmac_key_hex=None):
    """Walk the chain. Returns (ok, message)."""
    prev = "0" * 64
    checked = 0
    verifiers = {}
    for number, line in enumerate(open(path, encoding="utf-8"), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            record = loads_strict(line)
        except DuplicateKeyError as exc:
            return False, f"line {number}: {exc}"
        except ValueError as exc:
            return False, f"line {number}: not JSON: {exc}"
        if not isinstance(record, dict):
            return False, f"line {number}: record is not an object"

        version = record.get("v")
        if version not in RECEIPT_KEYS:
            return False, f"line {number}: unknown receipt version {version!r}"
        keys = RECEIPT_KEYS[version]
        missing = [key for key in keys if key not in record]
        if missing:
            return False, f"line {number}: missing {', '.join(missing)}"
        unknown = sorted(set(record) - set(keys) - set(ENVELOPE_KEYS))
        if unknown:
            return False, (
                f"line {number}: field(s) {', '.join(unknown)} are not covered by the signature: "
                "a record may not carry meaning the hash does not commit to"
            )

        if record.get("prev") != prev:
            return False, f"line {number}: prev does not match the previous hash"
        base = {key: record[key] for key in keys}
        blob = canonical_bytes(base)
        if hashlib.sha256(blob).hexdigest() != record.get("hash"):
            return False, f"line {number}: hash mismatch, record was edited"

        alg = record.get("alg", "sha256")
        if alg == "sha256":
            if require_signature:
                return False, f"line {number}: record is not signed"
        elif alg == "ml-dsa-87":
            from ube_foundation import PqcVerifier

            public_key = record.get("pk")
            if not public_key:
                return False, f"line {number}: signed record carries no public key"
            if public_key not in verifiers:
                verifiers[public_key] = PqcVerifier.from_public_key_hex(public_key)
            if not verifiers[public_key].verify(blob, record.get("sig", "")):
                return False, f"line {number}: ML-DSA-87 signature is invalid"
        elif alg == "hmac-sha256":
            key_hex = hmac_key_hex or os.environ.get("NTI_HMAC_KEY")
            if not key_hex:
                return False, f"line {number}: HMAC receipt but no HMAC key supplied"
            expected = hmac.new(bytes.fromhex(key_hex), blob, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, record.get("sig", "")):
                return False, f"line {number}: HMAC mismatch"
        else:
            return False, f"line {number}: unknown alg {alg!r}"
        prev = record["hash"]
        checked += 1
    if not checked:
        return False, "no receipts in the log"
    return True, f"{checked} receipts verified"
