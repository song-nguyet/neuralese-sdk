"""Training-free / neutral-corpus latent translator maps (`neuralese_sdk.translator`).

Pure-NumPy linear map fitting and a verifiable on-disk map artifact registry for
`DRAFT-UNIVERSAL-TRANSLATOR` (Big Bets 2027):

- Regime `R1`: weight-only / vocabulary-frozen embeddings (no paired sentences, no task data).
- Regime `R2`: neutral-corpus alignment (Procrustes / ridge / CCA; no task labels).
- Regime `R3`: task-fitted reference maps; recorded for diagnostics only and explicitly **not**
  deployment-claim eligible (`deployment_claim_allowed = False`).

This module is a development tool only: it makes no empirical claim until a frozen preregistration
and confirmatory run exist.
"""
from __future__ import annotations

import argparse
import copy
import dataclasses
import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import numpy as np

TRANSLATOR_SCHEMA_VERSION = "neuralese.translator.map.v1"
VALID_REGIMES: Tuple[str, ...] = ("R1", "R2", "R3")
VALID_FAMILIES: Tuple[str, ...] = ("orthogonal", "ridge", "cca")
_REGIME_SCOPES = {
    "R1": "weight-only/vocabulary-frozen embeddings; no paired sentences or task data",
    "R2": "neutral-corpus alignment; no task labels or task-pair tuning",
    "R3": "task-fitted reference map; diagnostic only, not deployment-claim eligible",
}
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_WEIGHTS_FILE = "weights.npz"


@dataclasses.dataclass
class MapFit:
    """Result of a low-level linear map fit (before artifact manifest wrapping)."""

    matrix: np.ndarray
    source_mean: np.ndarray
    target_mean: np.ndarray
    metadata: Dict[str, Any]

    def apply(self, vectors: np.ndarray) -> np.ndarray:
        x = _as_apply_input(vectors, self.matrix.shape[0])
        out = self.target_mean + (x - self.source_mean) @ self.matrix
        return out


def _canonical_json_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _arrays_sha256(matrix: np.ndarray, source_mean: np.ndarray, target_mean: np.ndarray, dtype: str) -> str:
    dt = np.dtype(dtype)
    h = hashlib.sha256()
    h.update(f"{np.dtype(dt).str}:{matrix.shape}:{source_mean.shape}:{target_mean.shape}".encode("ascii"))
    for arr in (matrix, source_mean, target_mean):
        h.update(np.ascontiguousarray(arr, dtype=dt).tobytes())
    return h.hexdigest()


def _fit_arrays_sha256(source: np.ndarray, target: np.ndarray) -> str:
    h = hashlib.sha256()
    for arr in (source, target):
        a = np.ascontiguousarray(arr, dtype="<f8")
        h.update(f"f64:{a.shape}:".encode("ascii"))
        h.update(a.tobytes())
    return h.hexdigest()


def _map_id_payload(manifest: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "regime": manifest.get("regime"),
        "family": manifest.get("family"),
        "source_model": manifest.get("source_model"),
        "target_model": manifest.get("target_model"),
        "basis_sha256": manifest.get("basis_sha256"),
        "fit_provenance": manifest.get("fit_provenance"),
        "matrix_sha256": manifest.get("matrix_sha256"),
        "fit_data_sha256": manifest.get("fit_data_sha256"),
    }


def _as_2d(name: str, arr: Any, *, min_rows: int = 2) -> np.ndarray:
    a = np.asarray(arr, dtype=np.float64)
    if a.ndim != 2:
        raise ValueError(f"{name} must be a 2D array, got shape {a.shape}")
    if a.shape[0] < min_rows or a.shape[1] < 1:
        raise ValueError(f"{name} needs at least {min_rows} rows and 1 column, got shape {a.shape}")
    if not np.all(np.isfinite(a)):
        raise ValueError(f"{name} contains non-finite values")
    return a


def _as_apply_input(vectors: Any, source_dim: int) -> np.ndarray:
    x = np.asarray(vectors, dtype=np.float64)
    if x.ndim == 1:
        if x.shape[0] != source_dim:
            raise ValueError(f"expected vector of dimension {source_dim}, got {x.shape[0]}")
        if not np.all(np.isfinite(x)):
            raise ValueError("input vector contains non-finite values")
        return x
    if x.ndim == 2:
        if x.shape[1] != source_dim:
            raise ValueError(f"expected vectors of dimension {source_dim}, got {x.shape[1]}")
        if not np.all(np.isfinite(x)):
            raise ValueError("input vectors contain non-finite values")
        return x
    raise ValueError(f"expected 1D or 2D input, got shape {x.shape}")


def _validate_pair(source: Any, target: Any) -> Tuple[np.ndarray, np.ndarray]:
    src = _as_2d("source", source)
    tgt = _as_2d("target", target)
    if src.shape[0] != tgt.shape[0]:
        raise ValueError(f"source and target must have the same row count, got {src.shape[0]} and {tgt.shape[0]}")
    return src, tgt


def _r2_and_cosine(y_true: np.ndarray, y_pred: np.ndarray) -> Tuple[float, float]:
    yt = y_true - y_true.mean(0, keepdims=True)
    yp = y_pred - y_pred.mean(0, keepdims=True)
    num = float(np.sum((yt - yp) ** 2))
    den = float(np.sum(yt * yt)) + 1e-12
    r2 = 1.0 - num / den
    yt_norm = np.linalg.norm(yt, axis=1) + 1e-12
    yp_norm = np.linalg.norm(yp, axis=1) + 1e-12
    cos = float(np.mean(np.sum(yt * yp, axis=1) / (yt_norm * yp_norm)))
    return r2, cos


def fit_orthogonal_map(
    source: Any,
    target: Any,
    *,
    allow_reflection: bool = False,
    center: bool = True,
    scale: bool = True,
) -> MapFit:
    """Fit an orthogonal Procrustes map `source -> target` with optional RMS scaling."""
    src, tgt = _validate_pair(source, target)
    if center:
        mu_s = src.mean(0, keepdims=True)
        mu_t = tgt.mean(0, keepdims=True)
    else:
        mu_s = np.zeros((1, src.shape[1]), dtype=np.float64)
        mu_t = np.zeros((1, tgt.shape[1]), dtype=np.float64)
    xc = src - mu_s
    yc = tgt - mu_t
    h = xc.T @ yc
    u, _s, vt = np.linalg.svd(h, full_matrices=False)
    w = u @ vt
    if not allow_reflection and w.shape[0] == w.shape[1] and np.linalg.det(w) < 0.0:
        u = u.copy()
        u[:, -1] *= -1.0
        w = u @ vt
    orth_err = float(np.linalg.norm(w.T @ w - np.eye(w.shape[1]), ord="fro"))
    rms_s = float(np.sqrt(np.mean(np.sum(xc * xc, axis=1))))
    rms_t = float(np.sqrt(np.mean(np.sum(yc * yc, axis=1))))
    scale_factor = rms_t / (rms_s + 1e-12) if scale else 1.0
    w_eff = w * scale_factor
    pred = xc @ w_eff
    r2, cos = _r2_and_cosine(yc, pred)
    meta = {
        "family": "orthogonal",
        "n_pairs": int(src.shape[0]),
        "allow_reflection": bool(allow_reflection),
        "center": bool(center),
        "scale": bool(scale),
        "scale_factor": float(scale_factor),
        "orthogonality_error": orth_err,
        "rms_source_centered": rms_s,
        "rms_target_centered": rms_t,
        "r2_centered": r2,
        "cosine_centered": cos,
    }
    return MapFit(w_eff, mu_s[0].copy(), mu_t[0].copy(), meta)


def fit_ridge_map(
    source: Any,
    target: Any,
    *,
    ridge_mult: float = 1.0,
    ridge_grid: Optional[Sequence[float]] = None,
    val_source: Any = None,
    val_target: Any = None,
    center: bool = True,
) -> MapFit:
    """Fit a centered ridge regression map matching CAUSAL-RELAY `W_ridge` scaling.

    Regularization is `ridge_mult * trace(Xc^T Xc) / d_source`. If `ridge_grid` is provided,
    validation arrays are required and the grid point maximizing centered validation R^2 is used.
    """
    src, tgt = _validate_pair(source, target)
    if not math.isfinite(float(ridge_mult)) or float(ridge_mult) <= 0.0:
        raise ValueError("ridge_mult must be finite and > 0")
    if center:
        mu_s = src.mean(0, keepdims=True)
        mu_t = tgt.mean(0, keepdims=True)
    else:
        mu_s = np.zeros((1, src.shape[1]), dtype=np.float64)
        mu_t = np.zeros((1, tgt.shape[1]), dtype=np.float64)
    xc = src - mu_s
    yc = tgt - mu_t
    xtx = xc.T @ xc
    xty = xc.T @ yc
    mean_var = float(np.trace(xtx) / xc.shape[1])
    if mean_var <= 0.0:
        raise ValueError("source activations have zero variance; cannot fit ridge map")
    eye = np.eye(xc.shape[1], dtype=np.float64)

    def _solve(mult: float) -> np.ndarray:
        return np.linalg.solve(xtx + float(mult) * mean_var * eye, xty)

    grid_rows: List[Dict[str, float]] = []
    chosen_mult = float(ridge_mult)
    w = _solve(chosen_mult)
    if ridge_grid is not None:
        grid = tuple(float(m) for m in ridge_grid)
        if not grid or any((not math.isfinite(m)) or m <= 0.0 for m in grid):
            raise ValueError("ridge_grid must be a non-empty sequence of finite positive floats")
        if val_source is None or val_target is None:
            raise ValueError("val_source and val_target are required when ridge_grid is provided")
        vsrc, vtgt = _validate_pair(val_source, val_target)
        if vsrc.shape[1] != src.shape[1] or vtgt.shape[1] != tgt.shape[1]:
            raise ValueError("validation dimensions do not match fit dimensions")
        vxc = vsrc - mu_s
        vyc = vtgt - mu_t
        best_r2 = -math.inf
        for m in grid:
            wm = _solve(m)
            r2_m, cos_m = _r2_and_cosine(vyc, vxc @ wm)
            grid_rows.append({"mult": m, "val_r2_centered": r2_m, "val_cosine_centered": cos_m})
            if r2_m > best_r2:
                best_r2 = r2_m
                chosen_mult = m
                w = wm
        pred = vxc @ w
        r2, cos = _r2_and_cosine(vyc, pred)
    else:
        if val_source is not None or val_target is not None:
            raise ValueError("provide both val_source and val_target with ridge_grid, or neither")
        pred = xc @ w
        r2, cos = _r2_and_cosine(yc, pred)
    meta = {
        "family": "ridge",
        "n_pairs": int(src.shape[0]),
        "center": bool(center),
        "ridge_mult": float(chosen_mult),
        "mean_var": mean_var,
        "ridge_grid": grid_rows,
        "r2_centered": r2,
        "cosine_centered": cos,
    }
    return MapFit(w, mu_s[0].copy(), mu_t[0].copy(), meta)


def fit_cca_map(
    source: Any,
    target: Any,
    *,
    ridge: float = 1e-3,
    n_components: Optional[int] = None,
    center: bool = True,
) -> MapFit:
    """Fit a regularized CCA regression-style map `source -> target` (pure NumPy eig/SVD)."""
    src, tgt = _validate_pair(source, target)
    if not math.isfinite(float(ridge)) or float(ridge) <= 0.0:
        raise ValueError("ridge must be finite and > 0")
    if center:
        mu_s = src.mean(0, keepdims=True)
        mu_t = tgt.mean(0, keepdims=True)
    else:
        mu_s = np.zeros((1, src.shape[1]), dtype=np.float64)
        mu_t = np.zeros((1, tgt.shape[1]), dtype=np.float64)
    xc = src - mu_s
    yc = tgt - mu_t
    n = float(src.shape[0] - 1)
    cxx = (xc.T @ xc) / n
    cyy = (yc.T @ yc) / n
    cxy = (xc.T @ yc) / n

    def _sqrt_inv(cov: np.ndarray, name: str) -> Tuple[np.ndarray, np.ndarray]:
        reg = float(ridge) * max(float(np.trace(cov) / cov.shape[0]), 1e-12)
        eigvals, eigvecs = np.linalg.eigh(cov + reg * np.eye(cov.shape[0]))
        if np.any(eigvals <= 0.0):
            raise ValueError(f"{name} covariance is not positive definite after ridge")
        return eigvecs @ np.diag(eigvals ** -0.5) @ eigvecs.T, eigvecs @ np.diag(eigvals ** 0.5) @ eigvecs.T

    invsqrt_x, _sqrt_x = _sqrt_inv(cxx, "source")
    invsqrt_y, sqrt_y = _sqrt_inv(cyy, "target")
    middle = invsqrt_x @ cxy @ invsqrt_y
    u, s, vt = np.linalg.svd(middle, full_matrices=False)
    max_k = min(src.shape[1], tgt.shape[1])
    k = max_k if n_components is None else int(n_components)
    if k < 1 or k > max_k:
        raise ValueError(f"n_components must be in [1, {max_k}], got {n_components!r}")
    s_top = np.clip(s[:k], 0.0, 1.0)
    w = invsqrt_x @ u[:, :k] @ np.diag(s_top) @ vt[:k, :] @ sqrt_y
    pred = xc @ w
    r2, cos = _r2_and_cosine(yc, pred)
    meta = {
        "family": "cca",
        "n_pairs": int(src.shape[0]),
        "center": bool(center),
        "ridge": float(ridge),
        "n_components": int(k),
        "canonical_correlations": [float(x) for x in s_top],
        "r2_centered": r2,
        "cosine_centered": cos,
    }
    return MapFit(w, mu_s[0].copy(), mu_t[0].copy(), meta)


def _validate_model_descriptor(name: str, value: Any) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be a dict with id/revision/layer/hidden_dim")
    required = ("id", "revision", "layer", "hidden_dim")
    for key in required:
        if key not in value:
            raise ValueError(f"{name} missing required key {key!r}")
    if not isinstance(value["id"], str) or not value["id"]:
        raise ValueError(f"{name}.id must be a non-empty string")
    if not isinstance(value["revision"], str) or not value["revision"]:
        raise ValueError(f"{name}.revision must be a non-empty string")
    if not isinstance(value["layer"], int) or isinstance(value["layer"], bool) or value["layer"] < 0:
        raise ValueError(f"{name}.layer must be a non-negative int")
    if not isinstance(value["hidden_dim"], int) or isinstance(value["hidden_dim"], bool) or value["hidden_dim"] < 1:
        raise ValueError(f"{name}.hidden_dim must be a positive int")
    return copy.deepcopy(dict(value))


def _validate_hex64(name: str, value: Any) -> str:
    if not isinstance(value, str) or not _HEX64_RE.match(value.lower()):
        raise ValueError(f"{name} must be a 64-character lowercase hex digest")
    return value.lower()


def _validate_provenance(regime: str, provenance: Any) -> Dict[str, Any]:
    if not isinstance(provenance, Mapping):
        raise ValueError("fit_provenance must be a dict")
    prov = copy.deepcopy(dict(provenance))
    _validate_hex64("fit_provenance.data_sha256", prov.get("data_sha256"))
    if not isinstance(prov.get("n_pairs"), int) or isinstance(prov.get("n_pairs"), bool) or prov["n_pairs"] < 1:
        raise ValueError("fit_provenance.n_pairs must be a positive int")
    if not isinstance(prov.get("seed"), int) or isinstance(prov.get("seed"), bool):
        raise ValueError("fit_provenance.seed must be an int")
    labels_used = prov.get("task_labels_used", False)
    if not isinstance(labels_used, bool):
        raise ValueError("fit_provenance.task_labels_used must be a bool")
    data_kind = prov.get("data_kind")
    if not isinstance(data_kind, str) or not data_kind:
        raise ValueError("fit_provenance.data_kind must be a non-empty string")
    if regime == "R1":
        if data_kind != "vocabulary_frozen_embeddings":
            raise ValueError(
                "regime R1 requires fit_provenance.data_kind='vocabulary_frozen_embeddings' "
                "(shared-vocabulary embedding rows, no paired sentences/task data)"
            )
        if labels_used:
            raise ValueError("regime R1 forbids task labels in fit_provenance")
        _validate_hex64("fit_provenance.vocabulary_sha256", prov.get("vocabulary_sha256"))
    elif regime == "R2":
        if data_kind != "neutral_corpus":
            raise ValueError("regime R2 requires fit_provenance.data_kind='neutral_corpus'")
        if labels_used:
            raise ValueError("regime R2 forbids task labels in fit_provenance")
    elif regime == "R3":
        if not labels_used:
            raise ValueError("regime R3 must record task_labels_used=True")
    else:
        raise ValueError(f"unknown translator regime {regime!r}")
    prov["task_labels_used"] = labels_used
    return prov


@dataclasses.dataclass
class TranslatorMap:
    """A manifest-backed translator map artifact."""

    matrix: np.ndarray
    source_mean: np.ndarray
    target_mean: np.ndarray
    manifest: Dict[str, Any]

    @property
    def map_id(self) -> str:
        return str(self.manifest["map_id"])

    def apply(self, vectors: Any, *, require_deployable: bool = False) -> np.ndarray:
        if require_deployable:
            self.assert_deployable()
        x = _as_apply_input(vectors, self.matrix.shape[0])
        out = self.target_mean + (x - self.source_mean) @ self.matrix
        if out.ndim == 1:
            return out
        return out

    def assert_deployable(self) -> None:
        if not self.manifest.get("deployment_claim_allowed", False):
            raise ValueError(
                f"map {self.manifest.get('map_id')!r} regime {self.manifest.get('regime')!r} "
                "is not eligible for deployment claims (R3 task-fitted maps are diagnostic only)"
            )

    def save(self, directory: Path | str) -> Path:
        out_dir = Path(directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        dtype = str(self.manifest.get("dtype", "float32"))
        if dtype not in ("float32", "float64"):
            raise ValueError(f"unsupported artifact dtype {dtype!r}")
        dt = np.dtype(dtype)
        matrix = np.asarray(self.matrix, dtype=dt)
        source_mean = np.asarray(self.source_mean, dtype=dt)
        target_mean = np.asarray(self.target_mean, dtype=dt)
        weights_path = out_dir / _WEIGHTS_FILE
        np.savez_compressed(weights_path, matrix=matrix, source_mean=source_mean, target_mean=target_mean)
        manifest = copy.deepcopy(self.manifest)
        manifest["schema_version"] = TRANSLATOR_SCHEMA_VERSION
        manifest["dtype"] = dtype
        manifest["weights_file"] = _WEIGHTS_FILE
        manifest["weights_sha256"] = _file_sha256(weights_path)
        manifest["matrix_sha256"] = _arrays_sha256(matrix, source_mean, target_mean, dtype)
        manifest.pop("integrity_sha256", None)
        manifest["integrity_sha256"] = _canonical_json_sha256(manifest)
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        self.manifest = manifest
        return out_dir

    @classmethod
    def load(cls, directory: Path | str) -> "TranslatorMap":
        in_dir = Path(directory)
        manifest_path = in_dir / "manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"cannot read translator manifest {manifest_path}: {exc}") from exc
        if not isinstance(manifest, dict) or manifest.get("schema_version") != TRANSLATOR_SCHEMA_VERSION:
            raise ValueError("translator manifest schema mismatch")
        integrity = manifest.get("integrity_sha256")
        _validate_hex64("integrity_sha256", integrity)
        manifest_core = {k: v for k, v in manifest.items() if k != "integrity_sha256"}
        if _canonical_json_sha256(manifest_core) != integrity:
            raise ValueError("translator manifest integrity_sha256 mismatch (manifest tampered or corrupted)")
        regime = manifest.get("regime")
        if regime not in VALID_REGIMES:
            raise ValueError(f"invalid manifest regime {regime!r}")
        if manifest.get("family") not in VALID_FAMILIES:
            raise ValueError(f"invalid manifest family {manifest.get('family')!r}")
        expected_deployable = regime in ("R1", "R2")
        deployable = manifest.get("deployment_claim_allowed")
        if not isinstance(deployable, bool) or deployable != expected_deployable:
            raise ValueError("deployment_claim_allowed inconsistent with manifest regime")
        src_desc = _validate_model_descriptor("source_model", manifest.get("source_model"))
        tgt_desc = _validate_model_descriptor("target_model", manifest.get("target_model"))
        _validate_hex64("basis_sha256", manifest.get("basis_sha256"))
        prov = _validate_provenance(regime, manifest.get("fit_provenance"))
        _validate_hex64("fit_data_sha256", manifest.get("fit_data_sha256"))
        _validate_hex64("matrix_sha256", manifest.get("matrix_sha256"))
        expected_map_id = "tr-" + _canonical_json_sha256(_map_id_payload(manifest))[:16]
        if manifest.get("map_id") != expected_map_id:
            raise ValueError("translator manifest map_id does not match canonical metadata")
        weights_file = manifest.get("weights_file", _WEIGHTS_FILE)
        if not isinstance(weights_file, str) or Path(weights_file).name != weights_file or weights_file in ("", ".", ".."):
            raise ValueError("unsafe weights_file path in manifest")
        weights_path = in_dir / weights_file
        if not weights_path.is_file():
            raise ValueError(f"missing translator weights file {weights_path}")
        expected_file_sha = _validate_hex64("weights_sha256", manifest.get("weights_sha256"))
        actual_file_sha = _file_sha256(weights_path)
        if actual_file_sha != expected_file_sha:
            raise ValueError("translator weights_sha256 mismatch (artifact tampered or corrupted)")
        try:
            with np.load(weights_path, allow_pickle=False) as payload:
                matrix = np.asarray(payload["matrix"], dtype=np.float64)
                source_mean = np.asarray(payload["source_mean"], dtype=np.float64)
                target_mean = np.asarray(payload["target_mean"], dtype=np.float64)
        except Exception as exc:
            raise ValueError(f"cannot load translator weights {weights_path}: {exc}") from exc
        dtype = str(manifest.get("dtype", "float32"))
        if dtype not in ("float32", "float64"):
            raise ValueError(f"unsupported artifact dtype {dtype!r}")
        dims = manifest.get("dimensions", {})
        try:
            src_dim = int(dims["source"])
            tgt_dim = int(dims["target"])
            dims_n_pairs = int(dims["n_pairs"])
        except Exception as exc:
            raise ValueError("manifest dimensions missing or invalid") from exc
        if dims_n_pairs != prov["n_pairs"]:
            raise ValueError("manifest dimensions.n_pairs does not match fit_provenance.n_pairs")
        if src_dim != src_desc["hidden_dim"] or tgt_dim != tgt_desc["hidden_dim"]:
            raise ValueError("manifest model descriptors do not match dimensions")
        if matrix.shape != (src_dim, tgt_dim):
            raise ValueError(f"matrix shape {matrix.shape} != ({src_dim}, {tgt_dim})")
        if source_mean.shape != (src_dim,) or target_mean.shape != (tgt_dim,):
            raise ValueError("mean vector shape mismatch in translator artifact")
        expected_arr_sha = manifest["matrix_sha256"]
        if _arrays_sha256(matrix, source_mean, target_mean, dtype) != expected_arr_sha:
            raise ValueError("translator matrix_sha256 mismatch")
        return cls(matrix=matrix, source_mean=source_mean, target_mean=target_mean, manifest=manifest)


def fit_translator_map(
    *,
    regime: str,
    family: str,
    source: Any,
    target: Any,
    source_model: Mapping[str, Any],
    target_model: Mapping[str, Any],
    basis_sha256: str,
    fit_provenance: Mapping[str, Any],
    dtype: str = "float32",
    **fit_kwargs: Any,
) -> TranslatorMap:
    """Fit and wrap a translator map with provenance manifest and deployment gate."""
    if regime not in VALID_REGIMES:
        raise ValueError(f"unknown translator regime {regime!r}; expected one of {VALID_REGIMES}")
    if family not in VALID_FAMILIES:
        raise ValueError(f"unknown map family {family!r}; expected one of {VALID_FAMILIES}")
    if dtype not in ("float32", "float64"):
        raise ValueError(f"unsupported dtype {dtype!r}")
    src_desc = _validate_model_descriptor("source_model", source_model)
    tgt_desc = _validate_model_descriptor("target_model", target_model)
    basis = _validate_hex64("basis_sha256", basis_sha256)
    prov = _validate_provenance(regime, fit_provenance)
    src, tgt = _validate_pair(source, target)
    if prov["n_pairs"] != int(src.shape[0]):
        raise ValueError(
            f"fit_provenance.n_pairs={prov['n_pairs']} does not match actual fit rows {src.shape[0]}"
        )
    if src_desc["hidden_dim"] != src.shape[1]:
        raise ValueError("source_model.hidden_dim does not match source feature dimension")
    if tgt_desc["hidden_dim"] != tgt.shape[1]:
        raise ValueError("target_model.hidden_dim does not match target feature dimension")

    if family == "orthogonal":
        fit = fit_orthogonal_map(src, tgt, **fit_kwargs)
    elif family == "ridge":
        fit = fit_ridge_map(src, tgt, **fit_kwargs)
    else:
        fit = fit_cca_map(src, tgt, **fit_kwargs)

    dt = np.dtype(dtype)
    matrix = np.asarray(fit.matrix, dtype=dt).astype(np.float64)
    source_mean = np.asarray(fit.source_mean, dtype=dt).astype(np.float64)
    target_mean = np.asarray(fit.target_mean, dtype=dt).astype(np.float64)
    matrix_sha = _arrays_sha256(matrix, source_mean, target_mean, dtype)
    fit_data_sha = _fit_arrays_sha256(src, tgt)
    manifest: Dict[str, Any] = {
        "schema_version": TRANSLATOR_SCHEMA_VERSION,
        "regime": regime,
        "regime_scope": _REGIME_SCOPES[regime],
        "family": family,
        "source_model": src_desc,
        "target_model": tgt_desc,
        "basis_sha256": basis,
        "dimensions": {"source": int(src.shape[1]), "target": int(tgt.shape[1]), "n_pairs": int(src.shape[0])},
        "dtype": dtype,
        "fit_provenance": prov,
        "hyperparameters": copy.deepcopy(fit.metadata),
        "deployment_claim_allowed": regime in ("R1", "R2"),
        "matrix_sha256": matrix_sha,
        "fit_data_sha256": fit_data_sha,
        "created_by": "neuralese_sdk.translator",
    }
    manifest["map_id"] = "tr-" + _canonical_json_sha256(_map_id_payload(manifest))[:16]
    return TranslatorMap(matrix=matrix, source_mean=source_mean, target_mean=target_mean, manifest=manifest)


class TranslatorRegistry:
    """Small in-memory map registry with duplicate-id rejection and deployment-gated apply."""

    def __init__(self) -> None:
        self._maps: Dict[str, TranslatorMap] = {}

    def register(self, tmap: TranslatorMap) -> None:
        map_id = tmap.map_id
        if map_id in self._maps:
            raise ValueError(f"duplicate translator map_id {map_id!r}")
        self._maps[map_id] = tmap

    def load_dir(self, directory: Path | str) -> TranslatorMap:
        tmap = TranslatorMap.load(directory)
        self.register(tmap)
        return tmap

    def get(self, map_id: str) -> TranslatorMap:
        if map_id not in self._maps:
            raise KeyError(f"unknown translator map_id {map_id!r}")
        return self._maps[map_id]

    def map_ids(self) -> List[str]:
        return sorted(self._maps)

    def apply(self, map_id: str, vectors: Any, *, require_deployable: bool = True) -> np.ndarray:
        return self.get(map_id).apply(vectors, require_deployable=require_deployable)


def retention_ratio(m_r2: float, m_raw: float, m_r3: float) -> float:
    """Retention ratio R = (M_R2 - M_raw) / (M_R3 - M_raw) with denominator guard."""
    num = float(m_r2) - float(m_raw)
    den = float(m_r3) - float(m_raw)
    if not math.isfinite(num) or not math.isfinite(den):
        raise ValueError("retention_ratio inputs must be finite")
    if abs(den) < 1e-12:
        raise ValueError("retention_ratio denominator M_R3 - M_raw is zero")
    return num / den


def _cmd_inspect(args: argparse.Namespace) -> int:
    tmap = TranslatorMap.load(args.map_dir)
    summary = {
        "map_id": tmap.map_id,
        "regime": tmap.manifest.get("regime"),
        "family": tmap.manifest.get("family"),
        "dimensions": tmap.manifest.get("dimensions"),
        "deployment_claim_allowed": tmap.manifest.get("deployment_claim_allowed"),
        "basis_sha256": tmap.manifest.get("basis_sha256"),
        "source_model": tmap.manifest.get("source_model"),
        "target_model": tmap.manifest.get("target_model"),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def _cmd_apply(args: argparse.Namespace) -> int:
    tmap = TranslatorMap.load(args.map_dir)
    payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    vectors = payload["vectors"] if isinstance(payload, dict) and "vectors" in payload else payload
    out = tmap.apply(vectors, require_deployable=not args.allow_r3)
    print(json.dumps({"map_id": tmap.map_id, "output": out.tolist()}, indent=2))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Load and apply manifest-backed Neuralese translator maps.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_inspect = sub.add_parser("inspect", help="inspect a saved translator map")
    p_inspect.add_argument("map_dir", type=Path)
    p_inspect.set_defaults(func=_cmd_inspect)
    p_apply = sub.add_parser("apply", help="apply a saved translator map to JSON vectors")
    p_apply.add_argument("map_dir", type=Path)
    p_apply.add_argument("--input", required=True, type=Path, help="JSON list of vectors or {'vectors': [...]}")
    p_apply.add_argument("--allow-r3", action="store_true", help="permit diagnostic R3 map application")
    p_apply.set_defaults(func=_cmd_apply)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
