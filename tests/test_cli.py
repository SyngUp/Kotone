"""End-to-end CLI tests (run the real command in a subprocess)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from helpers import PROJECT_DIR, make_cert


class CliTests(unittest.TestCase):
    def setUp(self):
        self._key, self.cert_der = make_cert(2048, "cli test")
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.cert_path = self.tmp / "cert.der"
        self.cert_path.write_bytes(self.cert_der)

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *args):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_DIR) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run([sys.executable, "-m", "kotone", *args],
                              capture_output=True, text=True, env=env)

    def test_generate_then_inspect(self):
        out = self.tmp / "out.spc"
        spck = "00112233445566778899aabbccddeeff"
        gen = self._run("generate", "--cert", str(self.cert_path), "--keyuri", "skd://x/p1/c1",
                        "--adamid", "1", "--now", "1700000000", "--seed", "5",
                        "--spck", spck, "-o", str(out), "--json")
        self.assertEqual(gen.returncode, 0, gen.stderr)
        self.assertTrue(out.is_file())
        summary = json.loads(gen.stdout)
        self.assertEqual(summary["tllv_semantic_blocks"], 19)

        insp = self._run("inspect", str(out), "--cert", str(self.cert_path), "--spck", spck, "--json")
        self.assertEqual(insp.returncode, 0, insp.stderr)
        result = json.loads(insp.stdout)
        self.assertTrue(result["valid"])
        self.assertTrue(result["decrypted"])
        self.assertEqual(sum(1 for b in result["blocks"] if b["is_semantic"]), 19)

    def test_selftest(self):
        res = self._run("selftest")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PASS", res.stdout)


if __name__ == "__main__":
    unittest.main()
