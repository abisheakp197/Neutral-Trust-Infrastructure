"""A receiving organization's memory of what it has already seen.

A receipt is a portable object. Nothing stops the same one arriving twice, and
"twice" is often the interesting case: a second payment, a second delivery, a
second redemption. The receiving side therefore keeps its own record, because
the sender cannot be trusted to remember for it.

Three policies, chosen explicitly by the receiving deployment:

    reject   a receipt already seen is a failure (default)
    warn     it is reported and does not change the verdict
    allow    duplicates are expected and not mentioned

`replay` here means the same receipt identifier arriving again with the same
content. The same identifier with *different* content is a worse case and is
reported separately as `id_reuse`, because one of the two is a forgery and the
store cannot tell which.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from nti_conformance.canonical import canonical_bytes, sha256_hex

POLICIES = ("reject", "warn", "allow")
FIRST_SEEN = "first_seen"
REPLAY = "replay"
ID_REUSE = "id_reuse"


def digest_of(receipt: dict) -> str:
    """Content address of the whole receipt, signature included."""
    return sha256_hex(canonical_bytes(receipt))


@dataclass(frozen=True)
class Observation:
    outcome: str
    first_digest: str
    seen_digest: str

    @property
    def is_replay(self) -> bool:
        return self.outcome == REPLAY


class ReplayStore:
    """A JSON file the receiver owns. No shared state with the sender."""

    def __init__(self, path: str | Path, policy: str = "reject"):
        if policy not in POLICIES:
            raise ValueError(f"replay policy {policy!r} is not one of {POLICIES}")
        self.path = Path(path)
        self.policy = policy
        self._seen: dict[str, str] = {}
        if self.path.exists():
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if raw.get("schema") != "nti.replay.store/1":
                raise ValueError(f"{self.path} is not an nti.replay.store/1 file")
            self._seen = dict(raw.get("seen") or {})

    def check(self, receipt: dict) -> Observation:
        receipt_id = receipt.get("receipt_id")
        if not isinstance(receipt_id, str) or not receipt_id:
            raise ValueError("a receipt without a receipt_id cannot be checked for replay")
        digest = digest_of(receipt)
        previous = self._seen.get(receipt_id)
        if previous is None:
            return Observation(FIRST_SEEN, digest, digest)
        if previous == digest:
            return Observation(REPLAY, previous, digest)
        return Observation(ID_REUSE, previous, digest)

    def remember(self, receipt: dict) -> None:
        self._seen[receipt["receipt_id"]] = digest_of(receipt)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(
                {"schema": "nti.replay.store/1", "seen": dict(sorted(self._seen.items()))},
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
