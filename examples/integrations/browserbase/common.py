"""Shared producer/test helpers for the synthetic Browserbase reference example.

The receiver (receiver.py) does not import this file. It receives an exported
bundle and its own policy file, and verifies those with nti_domain and
nti-conformance.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ube_foundation import PqcKeyPair

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
PRIVATE_MODE = 0o600


def agent_key_name(actor: str) -> str:
    return actor.split("@")[0].replace(":", "-")


def load_or_create_pqc_keys(path: Path):
    """Create or load one ML-DSA-87 key pair, readable only by its owner."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return PqcKeyPair.from_json(path.read_text(encoding="utf-8"))
    key = PqcKeyPair()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PRIVATE_MODE)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(key.to_json())
    return key


def load_or_create_approver_key(path: Path):
    """Create or load one Ed25519 approver key, readable only by its owner."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = json.loads(path.read_text(encoding="utf-8"))
        key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(raw["private_key"]))
    else:
        key = Ed25519PrivateKey.generate()
        payload = {
            "private_key": base64.b64encode(
                key.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            ).decode("ascii")
        }
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PRIVATE_MODE)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload))
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return key, public


def write_json(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def read_json(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))
