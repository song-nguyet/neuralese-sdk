#!/usr/bin/env python3
"""Downstream-task benchmark for the NTP 4-float MERA bulk payload.

Question: if a receiver is trained on the four floats that NTP v0.1-v0.4
actually carry on the wire (``bulk_ir`` computed from the SSPJ-sanitized
64-coordinate vector), how well can it perform a real downstream task compared
with (a) a learned 4-float projection, (b) the full 64-coordinate vector, and
(c) a plain text serialization of the same vector?

Dataset: UCI Optical Recognition of Handwritten Digits (Alpaydin & Kaynak,
1998): 8x8 handwritten-digit bitmaps, i.e. 64 coordinates in 0..16, 10 classes.
The official writer-independent train/test split is used.

This script is an evaluation harness, not part of the SDK wire format. It
requires NumPy and is intentionally kept outside the pure-stdlib package.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import time
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

import numpy as np

from neuralese_sdk.ntp2 import mera_isometric_compress_16x, sspj_sanitize_vector

DATASET_URL = (
    "https://archive.ics.uci.edu/static/public/80/"
    "optical+recognition+of+handwritten+digits.zip"
)
DATASET_ZIP_SHA256 = "0d7b054fea010270e9b3f06411c654c5e59547732ad626381980baffe0a23fb0"
DATASET_NAME = "UCI Optical Recognition of Handwritten Digits"
DATASET_CITATION = (
    "E. Alpaydin and C. Kaynak, Optical Recognition of Handwritten Digits, "
    "Bogazici University, 1998. UCI Machine Learning Repository."
)
DEFAULT_DATA_DIR = Path.home() / ".cache" / "neuralese-sdk" / "optdigits"

SSPJ_R_CUT = 32
SSPJ_SIGMA_PERP = 0.02
SSPJ_SEED = 20261216
ASCII_CHARS = "0123456789ABCDEFG"  # dataset values are 0..16


# ---------------------------------------------------------------------------
# Dataset loading
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_optdigits(data_dir: Path, download: bool = True) -> Tuple[Path, Path]:
    """Return paths to ``optdigits.tra`` and ``optdigits.tes``, downloading if needed."""
    tra = data_dir / "optdigits.tra"
    tes = data_dir / "optdigits.tes"
    if tra.exists() and tes.exists():
        return tra, tes
    if not download:
        raise FileNotFoundError(f"dataset not present in {data_dir} (pass --download)")
    data_dir.mkdir(parents=True, exist_ok=True)
    zip_path = data_dir / "optdigits.zip"
    if not zip_path.exists() or _sha256_file(zip_path) != DATASET_ZIP_SHA256:
        with urllib.request.urlopen(DATASET_URL, timeout=60) as resp:
            payload = resp.read()
        zip_path.write_bytes(payload)
    got = _sha256_file(zip_path)
    if got != DATASET_ZIP_SHA256:
        raise ValueError(f"dataset zip sha256 mismatch: got {got}, expected {DATASET_ZIP_SHA256}")
    with zipfile.ZipFile(zip_path) as zf:
        for name in ("optdigits.tra", "optdigits.tes"):
            zf.extract(name, data_dir)
    return tra, tes


def parse_optdigits(path: Path) -> Tuple[np.ndarray, np.ndarray]:
    rows: List[List[int]] = []
    labels: List[int] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        parts = line.split(",")
        if len(parts) != 65:
            raise ValueError(f"{path}:{line_no}: expected 65 comma-separated values, got {len(parts)}")
        vals = [int(p) for p in parts]
        if any(v < 0 or v > 16 for v in vals[:64]):
            raise ValueError(f"{path}:{line_no}: pixel value outside 0..16")
        if vals[64] < 0 or vals[64] > 9:
            raise ValueError(f"{path}:{line_no}: label outside 0..9")
        rows.append(vals[:64])
        labels.append(vals[64])
    if not rows:
        raise ValueError(f"{path}: no rows")
    return np.asarray(rows, dtype=np.float64), np.asarray(labels, dtype=np.int64)


# ---------------------------------------------------------------------------
# NTP payload representations
# ---------------------------------------------------------------------------


def sanitize_sspj(x: np.ndarray) -> np.ndarray:
    """Apply the exact NTP v0.1-v0.4 SSPJ sanitizer row-wise."""
    out = np.empty_like(x)
    for i in range(x.shape[0]):
        out[i] = np.asarray(
            sspj_sanitize_vector(
                [float(v) for v in x[i]],
                r_cut=SSPJ_R_CUT,
                sigma_perp=SSPJ_SIGMA_PERP,
                seed=SSPJ_SEED,
            ),
            dtype=np.float64,
        )
    return out


def mera_bulk(x: np.ndarray) -> np.ndarray:
    """Apply the exact NTP v0.1-v0.4 MERA compressor row-wise, returning 4 floats."""
    out = np.empty((x.shape[0], 4), dtype=np.float64)
    for i in range(x.shape[0]):
        bulk, _ = mera_isometric_compress_16x([float(v) for v in x[i]])
        out[i] = bulk[:4]
    return out


# ---------------------------------------------------------------------------
# Learned projections (fit on train only)
# ---------------------------------------------------------------------------


def fit_pca_projection(x: np.ndarray, n_components: int = 4) -> np.ndarray:
    xc = x - x.mean(axis=0, keepdims=True)
    cov = (xc.T @ xc) / max(1, x.shape[0] - 1)
    vals, vecs = np.linalg.eigh(cov)
    order = np.argsort(vals)[::-1][:n_components]
    return vecs[:, order]


def fit_lda_projection(x: np.ndarray, y: np.ndarray, n_components: int = 4) -> np.ndarray:
    d = x.shape[1]
    global_mean = x.mean(axis=0)
    sw = np.zeros((d, d), dtype=np.float64)
    sb = np.zeros((d, d), dtype=np.float64)
    for c in np.unique(y):
        xc = x[y == c]
        if xc.shape[0] == 0:
            continue
        mu = xc.mean(axis=0)
        centered = xc - mu
        sw += centered.T @ centered
        diff = (mu - global_mean).reshape(d, 1)
        sb += xc.shape[0] * (diff @ diff.T)
    sw /= max(1, x.shape[0])
    sb /= max(1, x.shape[0])
    reg = 1e-4 * max(float(np.trace(sw)) / d, 1e-12)
    sw_reg = sw + reg * np.eye(d)
    vals, vecs = np.linalg.eigh(sw_reg)
    inv_sqrt = vecs @ np.diag(1.0 / np.sqrt(np.maximum(vals, 1e-12))) @ vecs.T
    a = inv_sqrt @ sb @ inv_sqrt
    avals, avecs = np.linalg.eigh(a)
    order = np.argsort(avals)[::-1][:n_components]
    return inv_sqrt @ avecs[:, order]


# ---------------------------------------------------------------------------
# Classifiers
# ---------------------------------------------------------------------------


def standardize(train: np.ndarray, test: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    mean = train.mean(axis=0, keepdims=True)
    std = train.std(axis=0, keepdims=True)
    std = np.where(std < 1e-8, 1.0, std)
    return (train - mean) / std, (test - mean) / std


def train_softmax(
    x: np.ndarray,
    y: np.ndarray,
    num_classes: int = 10,
    steps: int = 800,
    lr: float = 0.05,
    reg: float = 1e-4,
    seed: int = 0,
) -> Dict[str, np.ndarray]:
    """Full-batch multinomial logistic regression trained with Adam."""
    rng = np.random.default_rng(seed)
    n, d = x.shape
    w = rng.normal(0.0, 0.001, size=(d, num_classes))
    b = np.zeros(num_classes, dtype=np.float64)
    onehot = np.zeros((n, num_classes), dtype=np.float64)
    onehot[np.arange(n), y] = 1.0
    params = [w, b]
    m = [np.zeros_like(p) for p in params]
    v = [np.zeros_like(p) for p in params]
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    for t in range(1, steps + 1):
        logits = x @ w + b
        logits -= logits.max(axis=1, keepdims=True)
        exp = np.exp(logits)
        probs = exp / exp.sum(axis=1, keepdims=True)
        diff = (probs - onehot) / n
        gw = x.T @ diff + reg * w
        gb = diff.sum(axis=0)
        for idx, (p, g) in enumerate(zip(params, (gw, gb))):
            m[idx] = beta1 * m[idx] + (1.0 - beta1) * g
            v[idx] = beta2 * v[idx] + (1.0 - beta2) * (g * g)
            mhat = m[idx] / (1.0 - beta1 ** t)
            vhat = v[idx] / (1.0 - beta2 ** t)
            p -= lr * mhat / (np.sqrt(vhat) + eps)
    return {"w": w, "b": b}


def predict_softmax(model: Dict[str, np.ndarray], x: np.ndarray) -> np.ndarray:
    return np.argmax(x @ model["w"] + model["b"], axis=1)


def predict_knn(x_train: np.ndarray, y_train: np.ndarray, x_test: np.ndarray, k: int = 5) -> np.ndarray:
    preds = np.empty(x_test.shape[0], dtype=np.int64)
    tr_sq = np.sum(x_train * x_train, axis=1)
    for start in range(0, x_test.shape[0], 128):
        chunk = x_test[start : start + 128]
        te_sq = np.sum(chunk * chunk, axis=1, keepdims=True)
        dist2 = te_sq + tr_sq[None, :] - 2.0 * (chunk @ x_train.T)
        idx = np.argpartition(dist2, kth=k - 1, axis=1)[:, :k]
        for row in range(idx.shape[0]):
            votes = np.bincount(y_train[idx[row]], minlength=10)
            preds[start + row] = int(np.argmax(votes))
    return preds


# ---------------------------------------------------------------------------
# Text baseline: ASCII serialization of the vector + char n-gram Naive Bayes
# ---------------------------------------------------------------------------


def vector_to_ascii(row: np.ndarray, n_dims: int = 64) -> str:
    if n_dims % 8 != 0:
        raise ValueError("n_dims must be a multiple of 8")
    vals = [min(16, max(0, int(round(float(v))))) for v in row[:n_dims]]
    rows = ["".join(ASCII_CHARS[v] for v in vals[i : i + 8]) for i in range(0, n_dims, 8)]
    return "/".join(rows)


def text_ngram_counts(text: str) -> Counter:
    counts: Counter = Counter()
    counts.update(text)
    for i in range(len(text) - 1):
        counts[text[i : i + 2]] += 1
    return counts


def train_text_nb(texts: Sequence[str], y: np.ndarray, alpha: float = 1.0) -> Dict[str, object]:
    token_counts = [text_ngram_counts(t) for t in texts]
    vocab = sorted({tok for c in token_counts for tok in c})
    index = {tok: i for i, tok in enumerate(vocab)}
    num_classes = 10
    counts = np.zeros((num_classes, len(vocab)), dtype=np.float64)
    class_docs = np.bincount(y, minlength=num_classes).astype(np.float64)
    for doc, label in zip(token_counts, y):
        for tok, n in doc.items():
            counts[int(label), index[tok]] += n
    log_prior = np.log((class_docs + 1.0) / (class_docs.sum() + num_classes))
    row_sums = counts.sum(axis=1, keepdims=True)
    log_prob = np.log((counts + alpha) / (row_sums + alpha * max(1, len(vocab))))
    return {"index": index, "log_prior": log_prior, "log_prob": log_prob}


def predict_text_nb(model: Dict[str, object], texts: Sequence[str]) -> np.ndarray:
    index: Dict[str, int] = model["index"]  # type: ignore[assignment]
    log_prior: np.ndarray = model["log_prior"]  # type: ignore[assignment]
    log_prob: np.ndarray = model["log_prob"]  # type: ignore[assignment]
    preds = np.empty(len(texts), dtype=np.int64)
    for i, text in enumerate(texts):
        doc = text_ngram_counts(text)
        scores = log_prior.copy()
        for tok, n in doc.items():
            j = index.get(tok)
            if j is not None:
                scores += n * log_prob[:, j]
        preds[i] = int(np.argmax(scores))
    return preds


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def accuracy_block(preds: np.ndarray, labels: np.ndarray) -> Dict[str, object]:
    total = int(labels.shape[0])
    correct = int(np.sum(preds == labels))
    acc = correct / total if total else 0.0
    half = 1.96 * math.sqrt(max(acc * (1.0 - acc), 0.0) / max(1, total))
    return {
        "accuracy": round(acc, 6),
        "correct": correct,
        "total": total,
        "ci95_halfwidth": round(min(half, 1.0), 6),
    }


def mcnemar_exact(pred_a: np.ndarray, pred_b: np.ndarray, labels: np.ndarray) -> Dict[str, object]:
    """Two-sided exact McNemar test between classifiers A and B."""
    a_ok = pred_a == labels
    b_ok = pred_b == labels
    b = int(np.sum((~a_ok) & b_ok))  # A wrong, B right
    c = int(np.sum(a_ok & (~b_ok)))  # A right, B wrong
    n = b + c
    if n == 0:
        p = 1.0
    else:
        m = min(b, c)
        log_terms = []
        for i in range(m + 1):
            log_terms.append(
                math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) - n * math.log(2.0)
            )
        max_log = max(log_terms)
        tail = sum(math.exp(v - max_log) for v in log_terms)
        p = min(1.0, 2.0 * math.exp(max_log) * tail)
    return {"a_wrong_b_right": b, "a_right_b_wrong": c, "p_value": float(f"{p:.6g}")}


# ---------------------------------------------------------------------------
# Benchmark driver
# ---------------------------------------------------------------------------


def run_benchmark(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_test: np.ndarray,
    y_test: np.ndarray,
    dataset_meta: Dict[str, object],
) -> Dict[str, object]:
    started = time.perf_counter()
    if x_train.shape[1] != 64 or x_test.shape[1] != 64:
        raise ValueError("expected 64-coordinate vectors")

    san_train = sanitize_sspj(x_train)
    san_test = sanitize_sspj(x_test)

    representations: Dict[str, Tuple[np.ndarray, np.ndarray]] = {}
    representations["full64"] = (x_train, x_test)
    representations["full32"] = (x_train[:, :32], x_test[:, :32])
    representations["full64_sanitized"] = (san_train, san_test)
    representations["mera4_ntp"] = (mera_bulk(san_train), mera_bulk(san_test))
    representations["mera4_raw"] = (mera_bulk(x_train), mera_bulk(x_test))
    pca = fit_pca_projection(x_train, 4)
    representations["pca4_raw"] = (x_train @ pca, x_test @ pca)
    lda = fit_lda_projection(x_train, y_train, 4)
    representations["lda4_raw"] = (x_train @ lda, x_test @ lda)
    lda_san = fit_lda_projection(san_train, y_train, 4)
    representations["lda4_sanitized"] = (san_train @ lda_san, san_test @ lda_san)

    # Sanity: the wire payload reconstructed from all 64 coordinates of each row.
    results: Dict[str, Dict[str, object]] = {}
    all_preds: Dict[str, np.ndarray] = {}
    for name, (tr, te) in representations.items():
        tr_std, te_std = standardize(tr, te)
        model = train_softmax(tr_std, y_train)
        ps = predict_softmax(model, te_std)
        pk = predict_knn(tr_std, y_train, te_std, k=5)
        all_preds[name] = ps
        results[name] = {
            "softmax": accuracy_block(ps, y_test),
            "knn5": accuracy_block(pk, y_test),
        }

    # Text baselines: ASCII serialization of the raw 64 or retained 32 coords.
    for name, n_dims in (("text_ascii64", 64), ("text_ascii32", 32)):
        tr_texts = [vector_to_ascii(row, n_dims) for row in x_train]
        te_texts = [vector_to_ascii(row, n_dims) for row in x_test]
        nb = train_text_nb(tr_texts, y_train)
        preds = predict_text_nb(nb, te_texts)
        all_preds[name] = preds
        results[name] = {"char_ngram_nb": accuracy_block(preds, y_test)}

    energy = {
        "sspj_energy_retained_ratio_mean": float(
            np.mean(np.sum(san_train ** 2, axis=1) / np.maximum(np.sum(x_train ** 2, axis=1), 1e-12))
        ),
        "mera4_ntp_energy_vs_original_ratio_mean": float(
            np.mean(
                np.sum(representations["mera4_ntp"][0] ** 2, axis=1)
                / np.maximum(np.sum(x_train ** 2, axis=1), 1e-12)
            )
        ),
        "mera4_ntp_energy_vs_sanitized_ratio_mean": float(
            np.mean(
                np.sum(representations["mera4_ntp"][0] ** 2, axis=1)
                / np.maximum(np.sum(san_train ** 2, axis=1), 1e-12)
            )
        ),
        "mera4_raw_energy_vs_original_ratio_mean": float(
            np.mean(
                np.sum(representations["mera4_raw"][0] ** 2, axis=1)
                / np.maximum(np.sum(x_train ** 2, axis=1), 1e-12)
            )
        ),
    }
    energy = {k: round(v, 6) for k, v in energy.items()}

    comparisons = {}
    for other in results:
        if other == "mera4_ntp":
            continue
        comparisons[other] = mcnemar_exact(all_preds["mera4_ntp"], all_preds[other], y_test)

    return {
        "benchmark": "mera_downstream_benchmark_v1",
        "dataset": dataset_meta,
        "pipeline": {
            "sspj": {"r_cut": SSPJ_R_CUT, "sigma_perp": SSPJ_SIGMA_PERP, "seed": SSPJ_SEED},
            "mera": {"levels": 4, "theta": 0.42, "bulk_dim": 4},
            "classifiers": {
                "softmax": "multinomial logistic regression, Adam 800 steps, lr=0.05, L2=1e-4, features standardized on train",
                "knn5": "5-nearest-neighbour Euclidean, features standardized on train",
                "char_ngram_nb": "multinomial Naive Bayes over char unigrams+bigrams, alpha=1.0",
            },
            "text_baseline": "ASCII serialization of 64 (or first 32) integer pixel values, not an LLM caption.",
            "train_fit_only": "SSPJ noise seed fixed; PCA/LDA/standardization/classifiers fit on training split only.",
        },
        "energy": energy,
        "results": results,
        "mcnemar_vs_mera4_ntp_softmax": comparisons,
        "comparison_note": (
            "McNemar compares mera4_ntp softmax (its best classifier) against each "
            "representation's primary classifier: softmax for vector features, "
            "char_ngram_nb for text_ascii64/text_ascii32."
        ),
        "runtime_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--download", action="store_true", help="download dataset if missing")
    parser.add_argument("--train-file", type=Path, default=None, help="override optdigits.tra path")
    parser.add_argument("--test-file", type=Path, default=None, help="override optdigits.tes path")
    parser.add_argument("--output", type=Path, default=None, help="write JSON results here")
    args = parser.parse_args(argv)

    if args.train_file and args.test_file:
        train_path, test_path = args.train_file, args.test_file
    else:
        train_path, test_path = ensure_optdigits(args.data_dir, download=args.download)
    x_train, y_train = parse_optdigits(train_path)
    x_test, y_test = parse_optdigits(test_path)
    meta = {
        "name": DATASET_NAME,
        "citation": DATASET_CITATION,
        "url": DATASET_URL,
        "zip_sha256": DATASET_ZIP_SHA256,
        "train_samples": int(x_train.shape[0]),
        "test_samples": int(x_test.shape[0]),
        "dim": int(x_train.shape[1]),
        "classes": int(len(np.unique(y_train))),
        "official_split": "writer-independent optdigits.tra / optdigits.tes",
    }
    report = run_benchmark(x_train, y_train, x_test, y_test, meta)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
