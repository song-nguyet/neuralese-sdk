"""Tests for the frozen v0.5-v0.8 deterministic interop corpus."""
from __future__ import annotations
import unittest
from pathlib import Path

from neuralese_sdk.ntp05plus_interop import load_corpus, run_conformance

ROOT = Path(__file__).resolve().parents[1]

class TestNtp05PlusInterop(unittest.TestCase):
    def test_frozen_corpus_passes(self):
        corpus = load_corpus(ROOT / "spec" / "ntp05plus_interop" / "vectors_v1.json")
        report = run_conformance(corpus)
        self.assertTrue(report["all_passed"], report["failures"][:5])
        self.assertGreaterEqual(report["checks"], 40)
        self.assertEqual(report["failures"], [])

if __name__ == "__main__":
    unittest.main()
