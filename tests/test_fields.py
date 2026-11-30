"""Tests for the closed TLLV field builders."""

import random
import unittest

from kotone import fields, tllv
from helpers import make_cert


class FieldsTests(unittest.TestCase):
    def setUp(self):
        self._key, self.cert_der = make_cert(2048, "ext auth test")

    def test_ext_device_auth_roundtrip(self):
        body = fields.build_ext_device_auth_body(self.cert_der, rng=random.Random(3))
        self.assertEqual(len(body), 80)
        check = fields.decrypt_ext_device_auth_body(body, expected_cert_der=self.cert_der)
        self.assertTrue(check["valid"], check["checks"])

    def test_ext_device_auth_wrong_cert(self):
        body = fields.build_ext_device_auth_body(self.cert_der, rng=random.Random(3))
        _other_key, other_der = make_cert(2048, "other cert")
        check = fields.decrypt_ext_device_auth_body(body, expected_cert_der=other_der)
        self.assertFalse(check["valid"])
        self.assertFalse(check["checks"].get("cert_hash_ok", True))

    def test_offline_sync_value(self):
        value = fields.build_offline_sync_value(rng=random.Random(1))
        self.assertEqual(len(value), 40)
        self.assertEqual(value[:4], b"\x00\x00\x00\x00")

    def test_semantic_pad_len_invariants(self):
        rng = random.Random(11)
        for vlen in list(range(0, 200, 7)) + [16, 88, 112, 21]:
            pad = fields.sample_semantic_pad_len(vlen, rng)
            self.assertEqual((vlen + pad) % 16, 0)
            self.assertGreaterEqual(pad, 1)
            self.assertLessEqual(pad, 16 + 16 * 11)

    def test_gap_decoys_invariants(self):
        rng = random.Random(5)
        pairs = [p for _ in range(200) for p in fields.sample_gap_decoys(rng)]
        self.assertTrue(pairs)
        for total, vlen in pairs:
            self.assertEqual(total % 16, 0)
            self.assertGreaterEqual(total, 16)
            self.assertLess(vlen, total)

    def test_sample_default_layout_covers_all_tags(self):
        layout = fields.sample_default_layout(len(b"skd://k/p1/c1"), random.Random(2))
        self.assertEqual(set(layout.semantic_totals), set(tllv.ALL_SEMANTIC_TAGS))
        self.assertEqual(len(layout.gaps_before), 19)
        for tag, total in layout.semantic_totals.items():
            self.assertEqual(total % 16, 0)


if __name__ == "__main__":
    unittest.main()
