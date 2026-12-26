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
        self.assertEqual(corpus["_verification"]["vectors_file_sha256"], manifest["vectors_file_sha256"])
        self.assertEqual(len(corpus["_verification"]["manifest_sha256"]), 64)

    def test_manifest_requires_file_and_all_count_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            vec_copy = Path(tmp) / "vectors_v1.json"
            man_copy = Path(tmp) / "manifest_v1.json"
            shutil.copyfile(VECTORS, vec_copy)
            shutil.copyfile(MANIFEST, man_copy)
            base_manifest = json.loads(man_copy.read_text(encoding="utf-8"))
            # Missing vectors_file must be rejected (not treated as None == None).
            mutated = json.loads(json.dumps(base_manifest))
            mutated.pop("vectors_file")
            man_copy.write_text(json.dumps(mutated), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_corpus(vec_copy, man_copy)
            # Wrong per-version count must be rejected.
            mutated = json.loads(json.dumps(base_manifest))
            mutated["counts"]["by_version"]["v0.1"] += 1
            man_copy.write_text(json.dumps(mutated), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_corpus(vec_copy, man_copy)
            # Wrong by_expect count must be rejected.
            mutated = json.loads(json.dumps(base_manifest))
            mutated["counts"]["by_expect"]["accepted_true"] += 1
            man_copy.write_text(json.dumps(mutated), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_corpus(vec_copy, man_copy)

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
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        self.assertTrue(report["corpus"]["verified"])
        self.assertEqual(report["corpus"]["vectors_file_sha256"], manifest["vectors_file_sha256"])
        self.assertEqual(report["corpus"]["vectors_canonical_sha256"], manifest["vectors_canonical_sha256"])
        self.assertEqual(len(report["corpus"]["manifest_sha256"]), 64)
        self.assertIsInstance(report["source_commit"], str)
        self.assertTrue(report["source_commit"])

    def test_positive_pack_vectors_required_for_every_version(self):
        corpus = load_corpus(VECTORS, MANIFEST)
        pack_vectors = [v for v in corpus["vectors"] if v.get("operation") == "pack"]
        self.assertEqual({v["version"] for v in pack_vectors}, {"v0.1", "v0.2", "v0.3", "v0.4"})
        for v in pack_vectors:
            self.assertTrue(v["expect"]["accepted"])
            self.assertIn("frame_hex", v["expect"])
        # A broken/always-rejecting encoder must fail conformance.
        class BrokenPackTarget(ReferencePythonTarget):
            def execute(self, vector, corpus):
                if vector.get("operation") == "pack":
                    return {"accepted": False, "error": "encoder unavailable"}
                return super().execute(vector, corpus)
        report = run_conformance(corpus, target=BrokenPackTarget())
        self.assertFalse(report["all_passed"])
        self.assertEqual(report["counts"]["failed"], len(pack_vectors))
        failed_ids = {f["id"] for f in report["failures"]}
        self.assertEqual(failed_ids, {v["id"] for v in pack_vectors})

    def test_comparison_rejects_float_for_int_and_nonfinite_values(self):
        corpus = load_corpus(VECTORS, MANIFEST)
        target_v = next(v for v in corpus["vectors"] if v["id"] == "v02_cos023_seq1")

        class FloatSeqTarget(ReferencePythonTarget):
            def execute(self, vector, corpus):
                result = super().execute(vector, corpus)
                if vector["id"] == target_v["id"]:
                    result["unpacked"]["seq_nonce"] = 1.9
                return result

        class NanTarget(ReferencePythonTarget):
            def execute(self, vector, corpus):
                result = super().execute(vector, corpus)
                if vector["id"] == target_v["id"]:
                    result["unpacked"]["phase_commit"] = float("nan")
                return result

        r_float = run_conformance(corpus, target=FloatSeqTarget())
        self.assertFalse(r_float["all_passed"])
        self.assertTrue(any(f["id"] == target_v["id"] for f in r_float["failures"]))
        r_nan = run_conformance(corpus, target=NanTarget())
        self.assertFalse(r_nan["all_passed"])
        self.assertTrue(any(f["id"] == target_v["id"] for f in r_nan["failures"]))

    def test_conformance_requires_verified_corpus(self):
        corpus = load_corpus(VECTORS, MANIFEST)
        raw = {k: v for k, v in corpus.items() if k != "_verification"}
        with self.assertRaises(ValueError):
            run_conformance(raw)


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
        self.assertIsInstance(r1["source_commit"], str)
        self.assertEqual(len(r1["inputs_sha256"]), 64)
        self.assertEqual(len(r1["config_sha256"]), 64)
        r_other_seed = run_fuzz(seed=20261227, cases=80)
        self.assertNotEqual(r1["inputs_sha256"], r_other_seed["inputs_sha256"])
        self.assertNotEqual(r1["config_sha256"], r_other_seed["config_sha256"])
        self.assertNotEqual(r1["outcomes_sha256"], r_other_seed["outcomes_sha256"])


if __name__ == "__main__":
    unittest.main()
