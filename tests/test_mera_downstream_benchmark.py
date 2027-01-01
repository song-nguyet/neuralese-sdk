"""Tests for the MERA 4-float downstream benchmark harness (pure synthetic; no network)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import run_mera_downstream_benchmark as bench  # noqa: E402


def _write_split(path: Path, x: np.ndarray, y: np.ndarray) -> None:
    lines = []
    for row, label in zip(x, y):
        vals = [str(int(round(float(v)))) for v in row]
        lines.append(",".join(vals + [str(int(label))]))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _synthetic_split(seed: int, per_class: int, noise: float = 0.25):
    rng = np.random.default_rng(seed)
    prototypes = np.zeros((10, 64), dtype=np.float64)
    for c in range(10):
        # Spread class signal across the first 32 coordinates (the SSPJ-retained half).
        prototypes[c, c * 3 : c * 3 + 3] = 8.0
        prototypes[c, c + 32] = 0.0
    xs, ys = [], []
    for c in range(10):
        xs.append(prototypes[c] + rng.normal(0.0, noise, size=(per_class, 64)))
        ys.append(np.full(per_class, c, dtype=np.int64))
    x = np.clip(np.vstack(xs), 0.0, 16.0)
    y = np.concatenate(ys)
    return x, y


class TestMeraDownstreamBenchmark(unittest.TestCase):
    def test_parse_dataset_and_ascii(self):
        x, y = _synthetic_split(1, 2)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "toy.tra"
            _write_split(p, x, y)
            xp, yp = bench.parse_optdigits(p)
            self.assertEqual(xp.shape, (20, 64))
            self.assertEqual(yp.shape, (20,))
            self.assertTrue(np.array_equal(xp.astype(int), np.rint(x).astype(int)))
        row = np.arange(64, dtype=np.float64) % 17
        s64 = bench.vector_to_ascii(row, 64)
        self.assertEqual(len(s64), 71)
        self.assertEqual(s64.count("/"), 7)
        self.assertEqual(len(bench.vector_to_ascii(row, 32)), 35)
        with self.assertRaises(ValueError):
            bench.vector_to_ascii(row, 36)

    def test_sspj_and_mera_pipeline_matches_wire_helpers(self):
        x, _ = _synthetic_split(2, 1)
        san = bench.sanitize_sspj(x)
        self.assertEqual(san.shape, x.shape)
        # Coordinates 0..31 are preserved; 32..63 are replaced by deterministic noise.
        self.assertTrue(np.array_equal(san[:, :32], x[:, :32]))
        self.assertFalse(np.allclose(san[:, 32:], x[:, 32:]))
        san2 = bench.sanitize_sspj(x)
        self.assertTrue(np.array_equal(san, san2))
        bulk = bench.mera_bulk(san)
        self.assertEqual(bulk.shape, (x.shape[0], 4))
        self.assertTrue(np.all(np.isfinite(bulk)))

    def test_learned_projections_and_mcnemar(self):
        x, y = _synthetic_split(3, 12)
        pca = bench.fit_pca_projection(x, 4)
        self.assertEqual(pca.shape, (64, 4))
        self.assertTrue(np.allclose(pca.T @ pca, np.eye(4), atol=1e-8))
        lda = bench.fit_lda_projection(x, y, 4)
        self.assertEqual(lda.shape, (64, 4))
        proj = x @ lda
        means = np.vstack([proj[y == c].mean(axis=0) for c in range(10)])
        # Projected class centroids should be separated.
        self.assertGreater(float(np.mean(np.linalg.norm(means[:, None] - means[None, :], axis=2))), 0.1)

        labels = np.arange(20) % 10
        perfect = labels.copy()
        wrong = (labels + 1) % 10
        same = bench.mcnemar_exact(perfect, perfect, labels)
        self.assertEqual(same["p_value"], 1.0)
        diff = bench.mcnemar_exact(wrong, perfect, labels)
        self.assertEqual(diff["a_wrong_b_right"], 20)
        self.assertEqual(diff["a_right_b_wrong"], 0)
        self.assertLess(diff["p_value"], 1e-5)

    def test_text_nb_learns_ascii_patterns(self):
        tr_x, tr_y = _synthetic_split(4, 15, noise=0.05)
        te_x, te_y = _synthetic_split(5, 5, noise=0.05)
        tr_texts = [bench.vector_to_ascii(r, 32) for r in tr_x]
        te_texts = [bench.vector_to_ascii(r, 32) for r in te_x]
        model = bench.train_text_nb(tr_texts, tr_y)
        preds = bench.predict_text_nb(model, te_texts)
        acc = float(np.mean(preds == te_y))
        self.assertGreater(acc, 0.25)

    def test_end_to_end_benchmark_on_synthetic_split(self):
        tr_x, tr_y = _synthetic_split(6, 25)
        te_x, te_y = _synthetic_split(7, 10)
        meta = {"name": "synthetic", "train_samples": 250, "test_samples": 100}
        report = bench.run_benchmark(tr_x, tr_y, te_x, te_y, meta)
        self.assertEqual(report["benchmark"], "mera_downstream_benchmark_v1")
        expected = {
            "full64",
            "full32",
            "full64_sanitized",
            "mera4_ntp",
            "mera4_raw",
            "pca4_raw",
            "lda4_raw",
            "lda4_sanitized",
            "text_ascii64",
            "text_ascii32",
        }
        self.assertEqual(set(report["results"]), expected)
        for name, entry in report["results"].items():
            for model_name, block in entry.items():
                self.assertIn(model_name, {"softmax", "knn5", "char_ngram_nb"}, name)
                self.assertEqual(block["total"], 100)
                self.assertTrue(0.0 <= block["accuracy"] <= 1.0)
        for key in (
            "sspj_energy_retained_ratio_mean",
            "mera4_ntp_energy_vs_original_ratio_mean",
            "mera4_ntp_energy_vs_sanitized_ratio_mean",
            "mera4_raw_energy_vs_original_ratio_mean",
        ):
            self.assertGreaterEqual(report["energy"][key], 0.0)
            self.assertLessEqual(report["energy"][key], 1.0 + 1e-9)
        self.assertEqual(set(report["mcnemar_vs_mera4_ntp_softmax"]), expected - {"mera4_ntp"})
        for comp in report["mcnemar_vs_mera4_ntp_softmax"].values():
            self.assertTrue(0.0 <= comp["p_value"] <= 1.0)
        # Well-separated synthetic classes should be easy with all 64 coordinates.
        self.assertGreater(report["results"]["full64"]["softmax"]["accuracy"], 0.8)
        # JSON serializable.
        json.dumps(report)

    def test_cli_writes_output_and_missing_dataset_fails_without_download(self):
        tr_x, tr_y = _synthetic_split(8, 12)
        te_x, te_y = _synthetic_split(9, 6)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tra = tmp_path / "train.tra"
            tes = tmp_path / "test.tes"
            out = tmp_path / "nested" / "report.json"
            _write_split(tra, tr_x, tr_y)
            _write_split(tes, te_x, te_y)
            rc = bench.main(
                [
                    "--train-file",
                    str(tra),
                    "--test-file",
                    str(tes),
                    "--output",
                    str(out),
                ]
            )
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["dataset"]["train_samples"], 120)
            with self.assertRaises(FileNotFoundError):
                bench.ensure_optdigits(tmp_path / "absent", download=False)


if __name__ == "__main__":
    unittest.main()
