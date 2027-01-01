"""Run the third-language Node.js/OpenSSL conformance check against frozen corpora."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestNodeIndependentInterop(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node runtime not installed")
    def test_node_implementation_passes_frozen_v01_v05_corpora(self):
        proc = subprocess.run(
            ["node", str(ROOT / "scripts" / "run_node_ntp_independent.js")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[-2000:])
        report = json.loads(proc.stdout)
        self.assertTrue(report["all_passed"])
        impl = report["implementation"]
        self.assertEqual(impl["language"], "javascript")
        self.assertFalse(impl["shares_rust_or_python_code"])
        self.assertFalse(impl["external_audit"])
        self.assertEqual(report["v01_v04"]["total"], 92)
        per = report["v01_v04"]["per_version"]
        self.assertEqual(per["v0.1"], {"total": 20, "passed": 20, "failed": 0})
        self.assertEqual(per["v0.2"], {"total": 25, "passed": 25, "failed": 0})
        self.assertEqual(per["v0.3"], {"total": 25, "passed": 25, "failed": 0})
        self.assertEqual(per["v0.4"], {"total": 22, "passed": 22, "failed": 0})
        self.assertEqual(report["v01_v04"]["failures"], [])
        self.assertEqual(report["v05"]["total"], 17)
        self.assertEqual(report["v05"]["passed"], 17)
        self.assertEqual(report["v05"]["failed"], 0)
        proofs = report["v05"]["proof_vectors"]
        self.assertTrue(proofs)
        self.assertTrue(all(p["commitment_matches"] for p in proofs))
        self.assertEqual(report["v06"]["total"], 9)
        self.assertEqual(report["v06"]["passed"], 9)
        self.assertEqual(report["v06"]["failed"], 0)
        self.assertEqual(report["v05plus_interop"]["total"], 7)
        self.assertEqual(report["v05plus_interop"]["passed"], 7)
        self.assertEqual(report["v05plus_interop"]["failed"], 0)


if __name__ == "__main__":
    unittest.main()
