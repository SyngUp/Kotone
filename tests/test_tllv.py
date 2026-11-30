"""Tests for the plaintext TLLV stream layer."""

import random
import unittest

import kotone
from kotone import tllv


class TllvStreamTests(unittest.TestCase):
    def _build(self, seed=123, key_uri="skd://example.invalid/p42/c7", include_seg2=True):
        rng = random.Random(seed)
        return tllv.build_tllv_stream(key_uri, 42, 0x1122334455667788, 1_700_000_000, rng,
                                      include_segment2=include_seg2)

    def test_roundtrip_and_semantic_order(self):
        data = self._build()
        blocks = tllv.parse_tllv_stream(data)
        semantic = [b for b in blocks if b["is_semantic"]]
        self.assertEqual(len(semantic), 19)
        self.assertEqual([b["tag"] for b in semantic], list(tllv.ALL_SEMANTIC_TAGS))

    def test_layout_invariants(self):
        data = self._build(key_uri="skd://abc/def")
        off = 0
        for b in tllv.parse_tllv_stream(data):
            self.assertEqual(b["offset"], off)
            self.assertEqual(b["total"] % 16, 0)
            self.assertLessEqual(b["vlen"], b["total"])
            off += 16 + b["total"]
        self.assertEqual(off, len(data))

    def test_deterministic_with_fixed_rng(self):
        rng_a = tllv.FixedByteRng(0x5A)
        a = tllv.build_tllv_stream("skd://k", 1, 2, 3, rng_a)
        rng_b = tllv.FixedByteRng(0x5A)
        b = tllv.build_tllv_stream("skd://k", 1, 2, 3, rng_b)
        self.assertEqual(a, b)

    def test_segment1_only(self):
        data = self._build(include_seg2=False)
        blocks = tllv.parse_tllv_stream(data)
        self.assertEqual(sum(1 for b in blocks if b["is_semantic"]), 16)

    def test_media_playback_state_layout(self):
        data = self._build(key_uri="skd://q")
        blocks = {b["tag"]: b for b in tllv.parse_tllv_stream(data) if b["is_semantic"]}
        mps = blocks[tllv.TAG_MEDIA_PLAYBACK_STATE]
        now, state, movie = __import__("struct").unpack(">IIQ", mps["value"])
        self.assertEqual(now, 1_700_000_000)
        self.assertEqual(state, tllv.CONST_PLAYBACK_STATE_READY_TO_START)
        self.assertEqual(movie, 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
