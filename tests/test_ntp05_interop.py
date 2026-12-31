"""Stdlib tests for the frozen NTP v0.5 canonical/commitment/AEAD interop corpus."""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from neuralese_sdk.ntp05_interop import (
    CORPUS_SCHEMA,
    load_corpus,
    run_conformance,
)

SDK_ROOT = Path(__file__).resolve().parent.parent
VECTORS = SDK_ROOT / "spec" / "ntp05_interop" / "vectors_v1.json"
MANIFEST = SDK_ROOT / "spec" / "ntp05_interop" / "manifest_v1.json"


class TestNtp05InteropCorpus(unittest.TestCase):
    def test_manifest_verification_and_counts(self):
        corpus = load_corpus(VECTORS, MANIFEST)
        self.assertEqual(corpus["schema"], CORPUS_SCHEMA)
        ids = [v["id"] for v in corpus["vectors"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(corpus["vectors"]), 17)
        self.assertEqual(len(corpus["proof_vectors"]), 1)
        ops = {v["operation"] for v in corpus["vectors"]}
        self.assertEqual(ops, {"canonical", "commitment", "frame_header", "frame_aead"})
        self.assertEqual(corpus["_verification"]["vectors_file"], VECTORS.name)

    def test_tampered_corpus_rejected_by_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            vec_copy = Path(tmp) / "vectors_v1.json"
            man_copy = Path(tmp) / "manifest_v1.json"
            shutil.copyfile(VECTORS, vec_copy)
            shutil.copyfile(MANIFEST, man_copy)
            payload = vec_copy.read_text(encoding="utf-8")
            vec_copy.write_text(payload.replace("v05_commitment_docs", "v05_tampered", 1), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_corpus(vec_copy, man_copy)

    def test_reference_python_passes_all_vectors(self):
        corpus = load_corpus(VECTORS, MANIFEST)
        report = run_conformance(corpus)
        self.assertTrue(report["all_passed"], report.get("failures", [])[:3])
        self.assertEqual(report["counts"], {"total": 17, "passed": 17, "failed": 0})
        self.assertEqual(report["proof_vectors"][0]["id"], "v05_proof_docs_vector")
        self.assertTrue(report["proof_vectors"][0]["commitment_matches"])
        self.assertIsNone(report["proof_vectors"][0]["proof_verified"])
        self.assertEqual(report["proof_vectors"][0]["requires_backend"], "rust-plonky3-verifier")
        self.assertTrue(report["proof_vectors"][0]["expected_proof_verified"])


if __name__ == "__main__":
    unittest.main()
