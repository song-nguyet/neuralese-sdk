"""Synthetic unit tests for `neuralese_sdk.translator` (pure NumPy; no models, no task data)."""
from __future__ import annotations

import json
import io
import math
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import numpy as np

from neuralese_sdk.translator import (
    TRANSLATOR_SCHEMA_VERSION,
    TranslatorMap,
    TranslatorRegistry,
    fit_cca_map,
    fit_orthogonal_map,
    fit_ridge_map,
    fit_translator_map,
    main as translator_cli,
    retention_ratio,
)


def _model(tag: str, hidden_dim: int, layer: int = 0) -> dict:
    return {"id": tag, "revision": "rev-" + tag, "layer": layer, "hidden_dim": hidden_dim}


def _provenance(data_sha: str, *, regime: str = "R2", n_pairs: int = 48, task_labels: bool = False) -> dict:
    data_kind = {
        "R1": "vocabulary_frozen_embeddings",
        "R2": "neutral_corpus",
        "R3": "task_fitted",
    }[regime]
    prov = {
        "data_sha256": data_sha,
        "n_pairs": n_pairs,
        "seed": 7,
        "task_labels_used": task_labels,
        "data_kind": data_kind,
    }
    if regime == "R1":
        prov["vocabulary_sha256"] = "e" * 64
    return prov


class TestMapFitting(unittest.TestCase):
    def test_orthogonal_map_recovers_rotation_and_scale(self):
        rng = np.random.default_rng(123)
        source = rng.normal(size=(80, 6)).astype(np.float64)
        q, _ = np.linalg.qr(rng.normal(size=(6, 6)))
        if np.linalg.det(q) < 0:
            q[:, -1] *= -1.0
        target = (source - source.mean(0)) @ q * 1.7 + np.arange(6, dtype=np.float64) * 0.25
        result = fit_orthogonal_map(source, target, allow_reflection=False)
        self.assertEqual(result.matrix.shape, (6, 6))
        self.assertAlmostEqual(result.metadata["orthogonality_error"], 0.0, places=5)
        pred = result.apply(source)
        cos = float(np.mean(np.sum((pred - pred.mean(0)) * (target - target.mean(0)), axis=1) /
                            (np.linalg.norm(pred - pred.mean(0), axis=1) *
                             np.linalg.norm(target - target.mean(0), axis=1) + 1e-12)))
        self.assertGreater(cos, 0.999)
        self.assertGreater(result.metadata["r2_centered"], 0.999)

    def test_orthogonal_rejects_rank_or_shape_mismatch(self):
        with self.assertRaises(ValueError):
            fit_orthogonal_map(np.ones((4, 3)), np.ones((5, 3)))

    def test_ridge_map_matches_regularized_least_squares(self):
        rng = np.random.default_rng(42)
        source = rng.normal(size=(40, 5))
        target = rng.normal(size=(40, 4))
        result = fit_ridge_map(source, target, ridge_mult=0.5)
        xc = source - source.mean(0)
        yc = target - target.mean(0)
        mean_var = float(np.trace(xc.T @ xc) / xc.shape[1])
        expected = np.linalg.solve(xc.T @ xc + 0.5 * mean_var * np.eye(5), xc.T @ yc)
        np.testing.assert_allclose(result.matrix, expected, rtol=1e-4, atol=1e-4)
        self.assertEqual(result.metadata["ridge_mult"], 0.5)

    def test_cca_map_recovers_shared_signal(self):
        rng = np.random.default_rng(7)
        source = rng.normal(size=(120, 5))
        mix = rng.normal(size=(5, 4))
        target = source @ mix + 0.05 * rng.normal(size=(120, 4))
        result = fit_cca_map(source, target, ridge=1e-6, n_components=3)
        self.assertEqual(result.matrix.shape, (5, 4))
        corrs = result.metadata["canonical_correlations"]
        self.assertEqual(len(corrs), 3)
        self.assertTrue(all(corrs[i] >= corrs[i + 1] - 1e-9 for i in range(len(corrs) - 1)))
        pred = result.apply(source)
        yt = target - target.mean(0)
        yp = pred - pred.mean(0)
        cos = float(np.mean(np.sum(yt * yp, axis=1) /
                            (np.linalg.norm(yt, axis=1) * np.linalg.norm(yp, axis=1) + 1e-12)))
        self.assertGreater(cos, 0.85)

    def test_invalid_inputs_rejected(self):
        with self.assertRaises(ValueError):
            fit_orthogonal_map(np.array([[math.nan, 1.0]]), np.array([[1.0, 2.0]]))
        with self.assertRaises(ValueError):
            fit_ridge_map(np.ones((1, 2)), np.ones((1, 2)))


class TestTranslatorMap(unittest.TestCase):
    def _fit(self, regime="R2", family="orthogonal"):
        rng = np.random.default_rng(11)
        source = rng.normal(size=(48, 4))
        target = rng.normal(size=(48, 5))
        return fit_translator_map(
            regime=regime,
            family=family,
            source=source,
            target=target,
            source_model=_model("src", 4, 3),
            target_model=_model("tgt", 5, 6),
            basis_sha256="a" * 64,
            fit_provenance=_provenance("b" * 64, regime=regime, n_pairs=48, task_labels=(regime == "R3")),
        )

    def test_regimes_and_deployment_gate(self):
        for regime in ("R1", "R2"):
            tmap = self._fit(regime=regime)
            tmap.assert_deployable()
            self.assertTrue(tmap.manifest["deployment_claim_allowed"])
            self.assertEqual(tmap.manifest["regime"], regime)
        r3 = self._fit(regime="R3")
        self.assertFalse(r3.manifest["deployment_claim_allowed"])
        with self.assertRaises(ValueError):
            r3.assert_deployable()
        with self.assertRaises(ValueError):
            self._fit(family="not-a-family")

    def test_r1_r2_reject_task_labels_and_bad_metadata(self):
        rng = np.random.default_rng(3)
        src = rng.normal(size=(20, 3))
        tgt = rng.normal(size=(20, 3))
        with self.assertRaises(ValueError):
            fit_translator_map(
                regime="R2", family="orthogonal", source=src, target=tgt,
                source_model=_model("a", 3), target_model=_model("b", 3),
                basis_sha256="c" * 64,
                fit_provenance=_provenance("d" * 64, regime="R2", n_pairs=20, task_labels=True),
            )
        with self.assertRaises(ValueError):
            fit_translator_map(
                regime="R3", family="orthogonal", source=src, target=tgt,
                source_model=_model("a", 3), target_model=_model("b", 3),
                basis_sha256="c" * 64,
                fit_provenance=_provenance("d" * 64, regime="R3", n_pairs=20, task_labels=False),
            )
        with self.assertRaises(ValueError):
            fit_translator_map(
                regime="R2", family="orthogonal", source=src, target=tgt,
                source_model=_model("a", 99), target_model=_model("b", 3),
                basis_sha256="c" * 64,
                fit_provenance=_provenance("d" * 64, regime="R2", n_pairs=20),
            )
        # Provenance n_pairs must match actual fit rows.
        with self.assertRaises(ValueError):
            fit_translator_map(
                regime="R2", family="orthogonal", source=src, target=tgt,
                source_model=_model("a", 3), target_model=_model("b", 3),
                basis_sha256="c" * 64,
                fit_provenance=_provenance("d" * 64, regime="R2", n_pairs=19),
            )
        # R1/R2 require distinct data kinds (vocabulary-frozen vs neutral corpus).
        with self.assertRaises(ValueError):
            fit_translator_map(
                regime="R1", family="orthogonal", source=src, target=tgt,
                source_model=_model("a", 3), target_model=_model("b", 3),
                basis_sha256="c" * 64,
                fit_provenance=_provenance("d" * 64, regime="R2", n_pairs=20),
            )
        with self.assertRaises(ValueError):
            fit_translator_map(
                regime="R2", family="orthogonal", source=src, target=tgt,
                source_model=_model("a", 3), target_model=_model("b", 3),
                basis_sha256="c" * 64,
                fit_provenance=_provenance("d" * 64, regime="R1", n_pairs=20),
            )

    def test_apply_vector_and_batch(self):
        tmap = self._fit()
        self.assertEqual(tmap.manifest["schema_version"], TRANSLATOR_SCHEMA_VERSION)
        single = tmap.apply(np.ones(4))
        batch = tmap.apply(np.ones((3, 4)))
        self.assertEqual(single.shape, (5,))
        self.assertEqual(batch.shape, (3, 5))
        np.testing.assert_allclose(batch[1], single, rtol=1e-5, atol=1e-5)
        with self.assertRaises(ValueError):
            tmap.apply(np.ones(9))

    def test_save_load_and_tamper_detection(self):
        tmap = self._fit()
        x = np.arange(8, dtype=np.float64).reshape(2, 4)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "map"
            written = tmap.save(out_dir)
            manifest_path = written / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema_version"], TRANSLATOR_SCHEMA_VERSION)
            self.assertEqual(manifest["source_model"]["id"], "src")
            self.assertEqual(manifest["target_model"]["id"], "tgt")
            self.assertEqual(manifest["basis_sha256"], "a" * 64)
            self.assertIn("fit_provenance", manifest)
            self.assertIn("weights_sha256", manifest)
            self.assertEqual(len(manifest["matrix_sha256"]), 64)
            self.assertEqual(len(manifest["integrity_sha256"]), 64)
            self.assertEqual(len(manifest["fit_data_sha256"]), 64)
            loaded = TranslatorMap.load(out_dir)
            np.testing.assert_allclose(loaded.apply(x), tmap.apply(x), rtol=1e-5, atol=1e-5)
            # Tamper with weight bytes -> loader must reject.
            weights = out_dir / "weights.npz"
            raw = bytearray(weights.read_bytes())
            raw[-1] ^= 0x01
            weights.write_bytes(bytes(raw))
            with self.assertRaises(ValueError):
                TranslatorMap.load(out_dir)

    def test_manifest_metadata_tampering_rejected(self):
        tmap = self._fit(regime="R3")
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "map"
            tmap.save(out_dir)
            manifest_path = out_dir / "manifest.json"
            original = manifest_path.read_text(encoding="utf-8")
            mutations = [
                lambda m: m.__setitem__("regime", "R2"),
                lambda m: m.__setitem__("deployment_claim_allowed", True),
                lambda m: m["source_model"].__setitem__("id", "evil-model"),
                lambda m: m.__setitem__("basis_sha256", "f" * 64),
                lambda m: m["fit_provenance"].__setitem__("task_labels_used", False),
                lambda m: m.__setitem__("map_id", "tr-0000000000000000"),
            ]
            for mutate in mutations:
                payload = json.loads(original)
                mutate(payload)
                manifest_path.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(ValueError):
                    TranslatorMap.load(out_dir)
            manifest_path.write_text(original, encoding="utf-8")
            self.assertEqual(TranslatorMap.load(out_dir).map_id, tmap.map_id)

    def test_registry_interface(self):
        tmap = self._fit()
        registry = TranslatorRegistry()
        registry.register(tmap)
        self.assertEqual(registry.map_ids(), [tmap.manifest["map_id"]])
        self.assertIs(registry.get(tmap.manifest["map_id"]), tmap)
        out = registry.apply(tmap.manifest["map_id"], np.ones(4))
        self.assertEqual(out.shape, (5,))
        with self.assertRaises(ValueError):
            registry.register(tmap)
        with self.assertRaises(KeyError):
            registry.get("missing")

    def test_retention_ratio(self):
        self.assertAlmostEqual(retention_ratio(0.8, 0.2, 1.0), 0.75)
        with self.assertRaises(ValueError):
            retention_ratio(0.5, 0.5, 0.5)

    def test_cli_inspect_and_apply(self):
        tmap = self._fit()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "map"
            tmap.save(out_dir)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = translator_cli(["inspect", str(out_dir)])
            self.assertEqual(rc, 0)
            inspected = json.loads(buf.getvalue())
            self.assertEqual(inspected["map_id"], tmap.map_id)
            input_path = Path(tmp) / "vectors.json"
            input_path.write_text(json.dumps({"vectors": [[1.0, 2.0, 3.0, 4.0]]}), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = translator_cli(["apply", str(out_dir), "--input", str(input_path)])
            self.assertEqual(rc, 0)
            applied = json.loads(buf.getvalue())
            self.assertEqual(len(applied["output"]), 1)
            self.assertEqual(len(applied["output"][0]), 5)


if __name__ == "__main__":
    unittest.main()
