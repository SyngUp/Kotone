"""Tests for the D-function / SessionKeyR1 layer."""

import random
import unittest

from kotone import session_key

# Verified D(R2) input/output pairs recovered from the generator harness.
DFUNC_VECTORS = [
    ("00" * 21, "71ed32da851af7908977b2c5ec42dcd2"),
    ("ff" * 21, "641325568668b237d541f7c052d63904"),
    ("01" + "00" * 20, "fabc6847941069fbc88738eb33f3ba12"),
    ("40" + "00" * 20, "a4cee8f3e1629e4fa896647d2cc9b2a3"),
]


class DfuncTests(unittest.TestCase):
    def test_known_vectors(self):
        for r2_hex, expected_hex in DFUNC_VECTORS:
            self.assertEqual(session_key.dfunc(bytes.fromhex(r2_hex)), bytes.fromhex(expected_hex),
                             f"D(R2) mismatch for r2={r2_hex}")

    def test_dfunc_composition(self):
        r2 = bytes.fromhex("178cbd2a46e370c8a6041563fc3b462268b09356fb")
        h16 = session_key.stage1(r2)
        s3 = session_key.stage3(r2)
        y = session_key.stage5_aes3(h16)
        self.assertEqual(session_key.dfunc(r2), bytes(a ^ b for a, b in zip(y, s3)))

    def test_pure_aes_fips197_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        block = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(
            session_key._pure_aes128_encrypt_block(key, block),
            bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a"),
        )

    def test_derive_hu_from_config(self):
        import hashlib

        self.assertEqual(session_key.derive_hu_from_config("0123456789abcdef"),
                         hashlib.sha1(b"0123456789ABCDEF").digest())

    def test_session_key_roundtrip(self):
        r2 = bytes.fromhex("00" * 21)
        blob, integrity = session_key.build_session_key_r1(r2, rng=random.Random(9))
        self.assertEqual(len(blob), 112)
        self.assertEqual(len(integrity), 16)
        check = session_key.verify_session_key_r1(r2, blob, integrity)
        self.assertTrue(check["valid"])
        bad = bytes([integrity[0] ^ 0xFF]) + integrity[1:]
        self.assertFalse(session_key.verify_session_key_r1(r2, blob, bad)["valid"])


if __name__ == "__main__":
    unittest.main()
