"""Tests for the KDGenMovieId PRNG layer."""

import unittest

from kotone import movieid


class MovieIdTests(unittest.TestCase):
    def test_init_matches_standard_mt(self):
        st = movieid.mt_init_state(5489)
        self.assertEqual(st[0], 5489)
        expected_1 = (1812433253 * (5489 ^ (5489 >> 30)) + 1) & 0xFFFFFFFF
        self.assertEqual(st[1], expected_1)
        self.assertEqual(len(st), 624)

    def test_deterministic_and_valid(self):
        a = movieid.generate_movie_id(seed=12345)
        b = movieid.generate_movie_id(seed=12345)
        self.assertEqual(a, b)
        self.assertTrue(movieid.is_valid_movie_id(a))
        self.assertNotIn(0, a.to_bytes(8, "big"))

    def test_trace_consistency(self):
        gen = movieid.MovieIdGenerator(seed=7)
        trace = gen.next_movie_id_with_trace()
        self.assertEqual(trace["twists"], trace["words"])
        self.assertLess(gen.mti, 624)

    def test_distinct_seeds_differ(self):
        self.assertNotEqual(movieid.generate_movie_id(seed=1), movieid.generate_movie_id(seed=2))


if __name__ == "__main__":
    unittest.main()
