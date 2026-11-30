"""Tests for the SPC v2 container layer."""

import unittest

import kotone
from kotone import container
from helpers import make_bundle


class ContainerTests(unittest.TestCase):
    def setUp(self):
        self.leaf_key, self.bundle = make_bundle()
        self.tllv = bytes(range(16)) * 3  # 48 bytes, 16-aligned

    def test_select_leaf_prefers_rsa2048(self):
        leaf = container.select_leaf_cert(self.bundle)
        self.assertEqual(leaf["key_size"], 2048)
        self.assertEqual(leaf["index"], 1)

    def test_build_parse_roundtrip(self):
        spck = bytes.fromhex("00112233445566778899aabbccddeeff")
        iv = bytes.fromhex("f0e0d0c0b0a090807060504030201000")
        msg = container.build_spc(self.tllv, self.bundle, spck=spck, data_iv=iv)
        self.assertEqual(len(msg), container.SPC_V2_HEADER_LEN + len(self.tllv))
        parsed = container.parse_spc(msg, expected_cert_der=self.bundle, private_key=self.leaf_key)
        self.assertTrue(parsed["valid"], parsed["checks"])
        self.assertEqual(parsed["unwrapped_spck"], spck)
        self.assertEqual(parsed["plaintext_tllv"], self.tllv)
        self.assertEqual(parsed["data_iv"], iv)

    def test_tampered_wrapped_key_is_rejected(self):
        msg = bytearray(container.build_spc(self.tllv, self.bundle))
        msg[0x20] ^= 0x01  # flip one bit inside wrappedKey
        with self.assertRaises(Exception):
            container.parse_spc(bytes(msg), private_key=self.leaf_key)

    def test_size_conservation_check(self):
        msg = container.build_spc(self.tllv, self.bundle)
        parsed = container.parse_spc(msg)
        self.assertTrue(parsed["checks"]["size_conservation"])
        self.assertEqual(parsed["payload_len"] % 16, 0)

    def test_unaligned_payload_rejected(self):
        with self.assertRaises(ValueError):
            container.build_spc(b"\x00" * 15, self.bundle)


if __name__ == "__main__":
    unittest.main()
