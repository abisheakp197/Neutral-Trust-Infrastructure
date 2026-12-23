"""Key handling: the permission check is the point."""

from __future__ import annotations

import os
import stat

import pytest

from nti_domain import keys, verify
from ube_foundation import PqcKeyPair


def test_a_key_written_by_the_provider_is_readable_only_by_its_owner(tmp_path):
    provider = keys.FileKeyProvider(tmp_path)
    path = provider.write("agent-a", PqcKeyPair())
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert provider.key_ids() == ("agent-a",)


def test_a_world_readable_key_is_refused(tmp_path):
    provider = keys.FileKeyProvider(tmp_path)
    path = provider.write("agent-a", PqcKeyPair())
    os.chmod(path, 0o644)
    with pytest.raises(keys.KeyError_, match="readable beyond its owner"):
        provider.public_key_hex("agent-a")


def test_a_world_readable_key_can_be_accepted_deliberately(tmp_path):
    provider = keys.FileKeyProvider(tmp_path, allow_world_readable=True)
    path = provider.write("agent-a", PqcKeyPair())
    os.chmod(path, 0o644)
    assert provider.public_key_hex("agent-a")


def test_a_group_readable_key_is_refused(tmp_path):
    provider = keys.FileKeyProvider(tmp_path)
    path = provider.write("agent-a", PqcKeyPair())
    os.chmod(path, 0o640)
    with pytest.raises(keys.KeyError_, match="readable beyond its owner"):
        provider.sign("agent-a", b"message")


def test_signing_through_the_provider_produces_a_verifiable_signature(tmp_path):
    provider = keys.FileKeyProvider(tmp_path)
    key = PqcKeyPair()
    provider.write("agent-a", key)
    signature = provider.sign("agent-a", b"message")
    report = verify.verify_signature(
        public_key_hex=provider.public_key_hex("agent-a"),
        message=b"message",
        signature_hex=signature.hex(),
    )
    assert report["evidence_verdict"] == "PASS"


def test_an_unknown_key_is_named_in_the_error(tmp_path):
    with pytest.raises(keys.KeyError_, match="no key named 'missing'"):
        keys.FileKeyProvider(tmp_path).public_key_hex("missing")


def test_the_memory_provider_serves_tests_without_a_file():
    key = PqcKeyPair()
    provider = keys.MemoryKeyProvider()
    provider.add("agent-a", key)
    assert provider.public_key_hex("agent-a") == key.public_key_hex()
    assert len(provider.sign("agent-a", b"m")) > 0
