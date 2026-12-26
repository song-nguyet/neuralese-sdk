"""Stdlib tests for frozen NTP v0.1-v0.4 interop vectors and deterministic fuzz harness."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parent.parent
VECTORS = SDK_ROOT / "spec" / "ntp_interop" / "vectors_v1.json"
MANIFEST = SDK_ROOT / "spec" / "ntp_interop" / "manifest_v1.json"

from neuralese_sdk.ntp_interop import (  # noqa: E402
    CORPUS_SCHEMA,
    ReferencePythonTarget,
    load_corpus,
    run_conformance,
)
from neuralese_sdk.ntp_interop_fuzz import run_fuzz  # noqa: E402


class TestNtpInteropCorpus(unittest.TestCase):
    def test_manifest_hashes_and_counts(self):
        corpus = load_corpus(VECTORS, MANIFEST)
        self.assertEqual(corpus["schema"], CORPUS_SCHEMA)
        ids = [v["id"] for v in corpus["vectors"]]
        self.assertEqual(len(ids), len(set(ids)), "duplicate vector ids")
        versions = {v["version"] for v in corpus["vectors"]}
        self.assertEqual(versions, {"v0.1", "v0.2", "v0.3", "v0.4"})
        for version in versions:
            subset = [v for v in corpus["vectors"] if v["version"] == version]
            self.assertTrue(any(v["category"] == "positive" for v in subset))
            self.assertTrue(any(v["category"] != "positive" for v in subset))
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(manifest["counts"]["total"], len(ids))

    def test_tampered_corpus_rejected_by_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            vec_copy = Path(tmp) / "vectors_v1.json"
            man_copy = Path(tmp) / "manifest_v1.json"
            shutil.copyfile(VECTORS, vec_copy)
            shutil.copyfile(MANIFEST, man_copy)
            payload = json.loads(vec_copy.read_text(encoding="utf-8"))
            payload["vectors"][0]["category"] = "tampered"
            vec_copy.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_corpus(vec_copy, man_copy)

    def test_corpus_covers_required_categories(self):
        corpus = load_corpus(VECTORS, MANIFEST)
        categories = {v["category"] for v in corpus["vectors"]}
        required = {
            "positive",
            "bad_length",
            "bad_magic",
            "bad_version",
            "reserved_flag",
            "missing_mera",
            "tamper",
            "replay",
            "wrong_key_or_auth",
            "policy",
            "low_order",
            "reflection",
            "epoch",
            "persistence",
            "nonfinite",
        }
        self.assertTrue(required.issubset(categories), sorted(required - categories))


class TestNtpInteropConformance(unittest.TestCase):
    def test_reference_python_passes_all_frozen_vectors(self):
        corpus = load_corpus(VECTORS, MANIFEST)
        target = ReferencePythonTarget()
        self.assertFalse(target.independent)
        report = run_conformance(corpus, target=target)
        self.assertTrue(report["all_passed"], report.get("failures", [])[:5])
        self.assertEqual(report["counts"]["failed"], 0)
        self.assertEqual(report["counts"]["total"], len(corpus["vectors"]))
        self.assertFalse(report["independent_implementation"])
        self.assertIn("independent", report["claim_status"])
        self.assertEqual(set(report["per_version"]), {"v0.1", "v0.2", "v0.3", "v0.4"})
        self.assertGreater(report["counts"]["negative_rejected"], 20)


class TestNtpInteropFuzz(unittest.TestCase):
    def test_fuzz_is_deterministic_and_clean(self):
        r1 = run_fuzz(seed=20261226, cases=80)
        r2 = run_fuzz(seed=20261226, cases=80)
        self.assertEqual(r1["outcomes_sha256"], r2["outcomes_sha256"])
        self.assertEqual(r1["cases_executed"], 80)
        self.assertTrue(r1["all_passed"], r1.get("failures", [])[:5])
        self.assertEqual(r1["counts"]["failed"], 0)
        self.assertEqual(set(r1["per_version"]), {"v0.1", "v0.2", "v0.3", "v0.4"})
        self.assertFalse(r1["independent_implementation"])
        self.assertEqual(r1["differential_target"], "reference-self-consistency")


if __name__ == "__main__":
    unittest.main()
