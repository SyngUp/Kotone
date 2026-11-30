"""Tests for the high-level generator and inspector."""

import unittest

import kotone
from kotone import generator
from helpers import make_cert


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.leaf_key, self.cert_der = make_cert(2048, "generator test")

    def _request(self, seed=99):
        return generator.SpcRequest(
            cert_der=self.cert_der,
            key_uri="skd://example.invalid/p7/c2",
            adam_id=7,
            now=1_700_000_000,
            seed=seed,
        )

    def test_payload_is_deterministic_per_seed(self):
        a = generator.generate(self._request())
        b = generator.generate(self._request())
        self.assertEqual(a.tllv, b.tllv)
        self.assertEqual(a.data[:24], b.data[:24])
        self.assertEqual(a.data[280:], b.data[280:])
        # wrappedKey carries a fresh OAEP salt, so the whole file is not identical
        self.assertNotEqual(a.data[24:280], b.data[24:280])

    def test_summary_and_sizes(self):
        result = generator.generate(self._request())
        s = result.summary
        self.assertEqual(s["total_len"], s["header_len"] + s["payload_len"])
        self.assertEqual(s["header_len"], 304)
        self.assertEqual(s["payload_len"] % 16, 0)
        self.assertEqual(s["tllv_semantic_blocks"], 19)
        self.assertTrue(s["self_check_valid"])

    def test_inspect_roundtrip(self):
        result = generator.generate(self._request())
        parsed = generator.inspect_spc(result.data, expected_cert_der=self.cert_der, private_key=self.leaf_key)
        self.assertTrue(parsed["valid"])
        self.assertTrue(parsed["decrypted"])
        self.assertEqual(sum(1 for b in parsed["blocks"] if b["is_semantic"]), 19)

    def test_different_seeds_differ(self):
        a = generator.generate(self._request(seed=1))
        b = generator.generate(self._request(seed=2))
        self.assertNotEqual(a.tllv, b.tllv)

    def test_empty_key_uri_rejected(self):
        with self.assertRaises(ValueError):
            generator.generate(generator.SpcRequest(cert_der=self.cert_der, key_uri=""))

    def test_explicit_session_key_is_accepted(self):
        req = self._request()
        r2 = bytes.fromhex("00" * 21)
        blob, integrity = kotone.build_session_key_r1(r2, rng=__import__("random").Random(4))
        req.r2 = r2
        req.session_key_r1 = blob
        req.session_key_r1_integrity = integrity
        summary = generator.generate(req).summary
        self.assertEqual(summary["r2_hex"], r2.hex())
        self.assertTrue(summary["self_check_valid"])


if __name__ == "__main__":
    unittest.main()
