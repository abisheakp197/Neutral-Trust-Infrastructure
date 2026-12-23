"""The arithmetic, against the vectors the RFC publishes."""

import unittest

from nti_neutral import ed25519

# RFC 8032 section 7.1, first two vectors, verbatim.
VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
]


class RfcTest(unittest.TestCase):
    def test_public_key_and_signature_match_the_rfc(self):
        for seed_hex, public_hex, message_hex, signature_hex in VECTORS:
            seed = bytes.fromhex(seed_hex)
            message = bytes.fromhex(message_hex)
            self.assertEqual(ed25519.public_key(seed).hex(), public_hex)
            self.assertEqual(ed25519.sign(seed, message).hex(), signature_hex)

    def test_every_vector_verifies(self):
        for _seed_hex, public_hex, message_hex, signature_hex in VECTORS:
            self.assertTrue(
                ed25519.verify(bytes.fromhex(public_hex), bytes.fromhex(message_hex),
                               bytes.fromhex(signature_hex))
            )


class RejectionTest(unittest.TestCase):
    def setUp(self):
        self.public = bytes.fromhex(VECTORS[0][1])
        self.message = bytes.fromhex(VECTORS[0][2])
        self.signature = bytes.fromhex(VECTORS[0][3])

    def test_an_altered_message_is_refused(self):
        self.assertFalse(ed25519.verify(self.public, self.message + b"x", self.signature))

    def test_a_flipped_signature_bit_is_refused(self):
        broken = bytearray(self.signature)
        broken[0] ^= 1
        self.assertFalse(ed25519.verify(self.public, self.message, bytes(broken)))

    def test_a_signature_from_another_key_is_refused(self):
        other = ed25519.public_key(bytes.fromhex(VECTORS[1][0]))
        self.assertFalse(ed25519.verify(other, self.message, self.signature))

    def test_wrong_lengths_are_refused_without_arithmetic(self):
        self.assertFalse(ed25519.verify(b"short", self.message, self.signature))
        self.assertFalse(ed25519.verify(self.public, self.message, self.signature[:63]))

    def test_a_public_key_that_is_not_a_point_is_refused(self):
        self.assertFalse(ed25519.verify(b"\xff" * 32, self.message, self.signature))

    def test_an_s_above_the_group_order_is_refused(self):
        # The malleability case: adding the group order to s would give a second
        # valid-looking signature for the same message if s were not bounded.
        s = int.from_bytes(self.signature[32:], "little") + ed25519.Q
        broken = self.signature[:32] + int.to_bytes(s, 32, "little")
        self.assertFalse(ed25519.verify(self.public, self.message, broken))


if __name__ == "__main__":
    unittest.main()
