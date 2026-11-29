"""Verifying ML-DSA-87 signatures with a public key alone.

A receipt is checked by a party that holds no secret. Before `PqcVerifier`
existed the only way to verify was to build a `PqcKeyPair`, which requires
generating one, so a verifier would have needed the issuer's private key.
"""

import hashlib
import unittest

import ube_foundation


class PqcVerifierTest(unittest.TestCase):
    def setUp(self):
        self.key = ube_foundation.PqcKeyPair()
        self.verifier = ube_foundation.PqcVerifier.from_public_key_bytes(
            self.key.get_public_key_bytes()
        )

    def test_accepts_a_signature_made_by_the_matching_key(self):
        message = b'{"decision":"ALLOW"}'
        self.assertTrue(self.verifier.verify(message, self.key.sign(message)))

    def test_rejects_a_changed_message(self):
        signature = self.key.sign(b"original")
        self.assertFalse(self.verifier.verify(b"changed", signature))

    def test_rejects_a_signature_from_another_key(self):
        other = ube_foundation.PqcKeyPair()
        self.assertFalse(self.verifier.verify(b"m", other.sign(b"m")))

    def test_rejects_malformed_signature_hex(self):
        self.assertFalse(self.verifier.verify(b"m", "not hex"))

    def test_key_id_is_the_sha256_of_the_raw_public_key(self):
        expected = "sha256:" + hashlib.sha256(self.key.get_public_key_bytes()).hexdigest()
        self.assertEqual(self.verifier.key_id(), expected)

    def test_hex_constructor_matches_the_bytes_constructor(self):
        from_hex = ube_foundation.PqcVerifier.from_public_key_hex(self.key.public_key_hex())
        self.assertEqual(from_hex.key_id(), self.verifier.key_id())
        self.assertEqual(from_hex.public_key_hex(), self.verifier.public_key_hex())


class PqcKeyPersistenceTest(unittest.TestCase):
    """A receipt issuer whose key changes on restart cannot be verified."""

    def test_json_round_trip_keeps_the_key_and_can_still_sign(self):
        original = ube_foundation.PqcKeyPair()
        restored = ube_foundation.PqcKeyPair.from_json(original.to_json())
        self.assertEqual(restored.public_key_hex(), original.public_key_hex())

        verifier = ube_foundation.PqcVerifier.from_public_key_hex(original.public_key_hex())
        message = b"survives a restart"
        self.assertTrue(verifier.verify(message, restored.sign(message)))

    def test_invalid_json_is_rejected(self):
        with self.assertRaises(ValueError):
            ube_foundation.PqcKeyPair.from_json('{"not":"a keypair"}')


if __name__ == "__main__":
    unittest.main()
