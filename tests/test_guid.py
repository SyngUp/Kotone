"""Tests for GUID generation and parsing."""

import hashlib
import unittest

import kotone
from kotone import guid

# Recovered (android_id -> F1) pairs from the original reverse-engineering work.
KNOWN_PAIRS = {
    "4b83c5e60a33f2d6": "2c3362d531abd4c8b7ad8024e64f1d0a63ca",
    "ffffffffffffffff": "d2acbf71a51822f7a3c82a5f91f1089d5ccd",
    "0000000000000000": "8b8b4e6a39ef24afd3bd1de82b7c0ccebfd0",
    "0123456789abcdef": "7fbe646bcd4d162291e240cfa89313660770",
    "deadbeefcafebabe": "1b3ab6cab41bc775742b2b664a973067b530",
    "000000000a33f2d6": "320e22e290319bcf31d5a4991b0c3b57a17a",
    "4b83c5e600000000": "3e86f19e503a64fe85fe00cbdbc5c1e278c6",
}

EXPECTED_GUID = (
    "2c3362d531abd4c8b7ad8024e64f1d0a63ca.00000000000000.00000000000000."
    "56630dc1f5028e.00000000000000.00000000000000"
)

EXPECTED_GUID_OBSERVED_F2 = (
    "2c3362d531abd4c8b7ad8024e64f1d0a63ca.97cccc9966e22c.00000000000000."
    "56630dc1f5028e.00000000000000.00000000000000"
)


class GuidTests(unittest.TestCase):
    def test_known_f1_pairs(self):
        for android_id, expected in KNOWN_PAIRS.items():
            self.assertEqual(guid.f1(android_id).hex(), expected, f"F1 mismatch for {android_id}")

    def test_digest_is_20_bytes(self):
        digest = guid.f1_digest20("4b83c5e60a33f2d6")
        self.assertEqual(len(digest), 20)
        self.assertEqual(digest[:18], guid.f1("4b83c5e60a33f2d6"))

    def test_build_guid_full_string(self):
        self.assertEqual(guid.build_guid("4b83c5e60a33f2d6"), EXPECTED_GUID)
        self.assertEqual(len(EXPECTED_GUID), 111)
        self.assertEqual(guid.build_guid("4b83c5e60a33f2d6", f2=guid.OBSERVED_F2),
                         EXPECTED_GUID_OBSERVED_F2)

    def test_segment_structure(self):
        g = guid.build_guid("0123456789abcdef")
        parsed = guid.parse_guid(g)
        self.assertEqual(parsed["lengths"], (36, 14, 14, 14, 14, 14))
        self.assertEqual(parsed["F4"], hashlib.sha1(b"0123456789abcdef").hexdigest()[-14:])

    def test_f2_and_conf2_overrides(self):
        g = guid.build_guid("0123456789abcdef", f2="00112233445566", conf2="aabbccddeeff00")
        parsed = guid.parse_guid(g)
        self.assertEqual(parsed["F2"], "00112233445566")
        self.assertEqual(parsed["F3"], "aabbccddeeff00")

    def test_free_form_segments(self):
        g = guid.build_guid("0123456789abcdef", f2="zzzzzzzzzzzzzz", conf2="ABCDEFGHIJKLMN")
        parsed = guid.parse_guid(g)
        self.assertEqual(parsed["F2"], "zzzzzzzzzzzzzz")
        self.assertEqual(parsed["F3"], "ABCDEFGHIJKLMN")
        for bad in ("abcdefghij.klm", "short", "abcdefghijklmno"):
            with self.assertRaises(ValueError):
                guid.build_guid("0123456789abcdef", f2=bad)

    def test_verify_guid(self):
        g = guid.build_guid("deadbeefcafebabe")
        self.assertTrue(guid.verify_guid(g, "deadbeefcafebabe")["valid"])
        bad = guid.verify_guid(g, "0123456789abcdef")
        self.assertFalse(bad["valid"])
        self.assertFalse(bad["f1_match"])

    def test_invalid_inputs(self):
        for bad in ("", "xyz", "12345", "0123456789abcdefff", "0123456789abcde"):
            with self.assertRaises(ValueError):
                guid.build_guid(bad)
        with self.assertRaises(ValueError):
            guid.build_guid("0123456789abcdef", f2="xyz")
        with self.assertRaises(ValueError):
            guid.parse_guid("a.b.c")

    def test_package_exports(self):
        self.assertEqual(kotone.build_guid("4b83c5e60a33f2d6"), EXPECTED_GUID)


class GuidCliTests(unittest.TestCase):
    def _run(self, *args):
        import os
        import subprocess
        import sys
        from helpers import PROJECT_DIR

        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_DIR) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run([sys.executable, "-m", "kotone", *args],
                              capture_output=True, text=True, env=env)

    def test_guid_command(self):
        res = self._run("guid", "4b83c5e60a33f2d6")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), EXPECTED_GUID)

    def test_parse_guid_command(self):
        res = self._run("parse-guid", EXPECTED_GUID, "--android-id", "4b83c5e60a33f2d6")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("verified: PASS", res.stdout)


if __name__ == "__main__":
    unittest.main()
