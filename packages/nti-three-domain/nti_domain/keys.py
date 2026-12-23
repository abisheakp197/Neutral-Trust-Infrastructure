"""Where signing keys come from, and what this is not.

Every demonstration in this repository reads a private key from a JSON file. That
is fine for a demonstration and wrong for a deployment, and the difference is not
a matter of degree: a file key is readable by anything that can read the file.

So the code goes through a provider, and the provider is the seam:

    FileKeyProvider      what the demonstrations use: a JSON file, mode 0600,
                         refused if anybody else can read it
    MemoryKeyProvider    tests, and nothing else

An HSM or a KMS implementation of the same two methods would drop in here. This
module does not implement one, does not emulate one, and does not claim to. What
it does is make the assumption explicit and check the one property a file key can
have: that it is not world-readable.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Protocol

from . import receipts


class KeyError_(RuntimeError):
    pass


class KeyProvider(Protocol):
    """The two operations everything else needs."""

    def public_key_hex(self, key_id: str) -> str: ...

    def sign(self, key_id: str, message: bytes) -> bytes: ...


class FileKeyProvider:
    """Keys in files, with the permission check that makes that defensible."""

    def __init__(self, directory: str | Path, *, allow_world_readable: bool = False):
        self.directory = Path(directory)
        self.allow_world_readable = allow_world_readable

    def _path(self, key_id: str) -> Path:
        return self.directory / f"{key_id}.json"

    def _load(self, key_id: str):
        path = self._path(key_id)
        if not path.exists():
            raise KeyError_(f"no key named {key_id!r} in {self.directory}")
        self.check_permissions(path)
        return receipts.load_key(path)

    def check_permissions(self, path: Path) -> None:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & (stat.S_IRWXG | stat.S_IRWXO) and not self.allow_world_readable:
            raise KeyError_(
                f"{path} is mode {mode:04o}: readable beyond its owner. A private key that "
                "another account can read is not a private key. Use chmod 600, or pass "
                "allow_world_readable=True if you have decided otherwise."
            )

    def public_key_hex(self, key_id: str) -> str:
        return self._load(key_id).public_key_hex()

    def sign(self, key_id: str, message: bytes) -> bytes:
        return self._load(key_id).sign_bytes(message)

    def key_ids(self) -> tuple[str, ...]:
        return tuple(sorted(path.stem for path in self.directory.glob("*.json")))

    def write(self, key_id: str, key) -> Path:
        """Store a key with 0600 from the moment it exists."""
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self._path(key_id)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(key.to_json())
        os.chmod(path, 0o600)
        return path


class MemoryKeyProvider:
    """Keys in memory. For tests, where a file would be ceremony without a benefit."""

    def __init__(self, keys: dict[str, object] | None = None):
        self._keys = dict(keys or {})

    def add(self, key_id: str, key) -> None:
        self._keys[key_id] = key

    def public_key_hex(self, key_id: str) -> str:
        return self._require(key_id).public_key_hex()

    def sign(self, key_id: str, message: bytes) -> bytes:
        return self._require(key_id).sign_bytes(message)

    def _require(self, key_id: str):
        if key_id not in self._keys:
            raise KeyError_(f"no key named {key_id!r}")
        return self._keys[key_id]
