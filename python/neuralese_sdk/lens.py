"""Human-Readable Mechanistic Interpretability Lens for Continuous Neuralese Vectors (`neuralese_sdk.lens`):

1. `logit_lens_decode`: Projects an intermediate Transformer hidden state `h` (`[D]`) through
   `RMSNorm` + unembedding matrix `W_U` (`[V, D]`) into human-readable Top-K words, probabilities,
   and Shannon entropy `H(p)` in bits.
2. `trace_layer_trajectory`: Decodes a list/dict of layer states (`L0..L29`) into a human-readable
   evolution table showing how continuous vectors sharpen into discrete concepts across depth.
3. `decompose_concept_mixture`: Uses non-negative orthogonal matching pursuit over a normalized
   vocabulary bank to translate a continuous superposition vector (e.g. `0.6*France + 0.4*Germany`)
   into explicit human-readable concept weights and explained variance `%`.
"""
from __future__ import annotations

import argparse
import json
import math
from typing import Any, Dict, List, Mapping, Optional, Sequence

import numpy as np


def rmsnorm_vec(h: np.ndarray, weight: Optional[np.ndarray] = None, eps: float = 1e-5) -> np.ndarray:
    x = np.asarray(h, dtype=np.float64).reshape(-1)
    rms = math.sqrt(float(np.mean(x * x)) + eps)
    normed = x / rms
    if weight is not None:
        normed = normed * np.asarray(weight, dtype=np.float64).reshape(-1)
    return normed


def logit_lens_decode(
    hidden_vec: np.ndarray,
    unembed_matrix: np.ndarray,
    id_to_token: Mapping[int, str] | Sequence[str],
    rms_weight: Optional[np.ndarray] = None,
    eps: float = 1e-5,
    top_k: int = 5,
) -> Dict[str, Any]:
    """Translates a single continuous hidden vector `[D]` into Top-K human-readable tokens & entropy."""
    h_norm = rmsnorm_vec(hidden_vec, rms_weight, eps=eps).astype(np.float32)
    logits = np.asarray(unembed_matrix, dtype=np.float32) @ h_norm
    logits64 = logits.astype(np.float64)
    logits64 -= float(np.max(logits64))
    ex = np.exp(logits64)
    probs = ex / float(np.sum(ex))

    # Shannon entropy in bits: -sum p log2 p
    nz = probs[probs > 1e-15]
    entropy_bits = float(-np.sum(nz * np.log2(nz)))

    k = min(max(1, top_k), len(probs))
    top_ids = np.argsort(probs)[-k:][::-1]
    top_tokens = []
    for tid in top_ids:
        idx = int(tid)
        raw_tok = id_to_token[idx] if isinstance(id_to_token, Sequence) else id_to_token.get(idx, f"#{idx}")
        clean_tok = str(raw_tok).replace("Ġ", " ").replace("▁", " ")
        top_tokens.append({
            "token_id": idx,
            "token": clean_tok,
            "prob_pct": round(float(probs[idx]) * 100.0, 2),
        })

    return {
        "entropy_bits": round(entropy_bits, 3),
        "top1_token": top_tokens[0]["token"],
        "top1_prob_pct": top_tokens[0]["prob_pct"],
        "top_k": top_tokens,
    }


def trace_layer_trajectory(
    layer_states: Mapping[int, np.ndarray],
    unembed_matrix: np.ndarray,
    id_to_token: Mapping[int, str] | Sequence[str],
    rms_weight: Optional[np.ndarray] = None,
    eps: float = 1e-5,
    top_k: int = 5,
) -> List[Dict[str, Any]]:
    """Decodes an ordered mapping `{layer_index: hidden_vec}` into a layer-by-layer Logit Lens waterfall."""
    rows: List[Dict[str, Any]] = []
    for layer_idx in sorted(layer_states.keys()):
        dec = logit_lens_decode(
            layer_states[layer_idx],
            unembed_matrix=unembed_matrix,
            id_to_token=id_to_token,
            rms_weight=rms_weight,
            eps=eps,
            top_k=top_k,
        )
        rows.append({"layer": int(layer_idx), **dec})
    return rows


def decompose_concept_mixture(
    vec: np.ndarray,
    vocab_bank_unit: np.ndarray,
    vocab_words: Sequence[str],
    max_atoms: int = 3,
    min_residual_gain: float = 0.03,
) -> Dict[str, Any]:
    """Decomposes a continuous vector into a sparse non-negative linear combination of human words."""
    v = np.asarray(vec, dtype=np.float64).reshape(-1)
    v_norm = float(np.linalg.norm(v))
    if v_norm < 1e-12:
        return {"components": [], "explained_energy_pct": 0.0, "residual_energy_pct": 100.0}
    u = v / v_norm
    bank = np.asarray(vocab_bank_unit, dtype=np.float64)

    selected_indices: List[int] = []
    residual = u.copy()
    for _ in range(max(1, max_atoms)):
        sims = bank @ residual
        for prev in selected_indices:
            sims[prev] = -1e9
        best_idx = int(np.argmax(sims))
        if float(sims[best_idx]) < min_residual_gain:
            break
        selected_indices.append(best_idx)
        A = bank[selected_indices].T  # [D, K]
        # Non-negative least-squares via projected normal equations
        coeffs, _, _, _ = np.linalg.lstsq(A, u, rcond=None)
        coeffs = np.maximum(0.0, coeffs)
        residual = u - (A @ coeffs)

    if not selected_indices:
        return {"components": [], "explained_energy_pct": 0.0, "residual_energy_pct": 100.0}

    A = bank[selected_indices].T
    coeffs, _, _, _ = np.linalg.lstsq(A, u, rcond=None)
    coeffs = np.maximum(0.0, coeffs)
    recon = A @ coeffs
    res_norm_sq = float(np.sum((u - recon) ** 2))
    explained_pct = max(0.0, min(100.0, (1.0 - res_norm_sq) * 100.0))
    total_w = float(np.sum(coeffs)) + 1e-12

    comps = []
    for idx, w_raw in zip(selected_indices, coeffs):
        comps.append({
            "word": str(vocab_words[idx]),
            "mixture_share_pct": round(float(w_raw / total_w) * 100.0, 2),
            "raw_coeff": round(float(w_raw), 4),
            "direct_cosine": round(float(np.dot(bank[idx], u)), 4),
        })
    comps.sort(key=lambda r: r["mixture_share_pct"], reverse=True)
    return {
        "components": comps,
        "explained_energy_pct": round(explained_pct, 2),
        "residual_energy_pct": round(100.0 - explained_pct, 2),
    }


def _demo_cli() -> int:
    parser = argparse.ArgumentParser(description="Human-readable Concept Mixture & Logit Lens demo")
    parser.add_argument("--alpha", type=float, default=0.60, help="Mixture weight on first concept (0..1)")
    args = parser.parse_args()

    rng = np.random.default_rng(20261216)
    words = ["Paris", "Berlin", "Moscow", "London", "summer", "winter", "server", "client"]
    bank = rng.normal(0.0, 1.0, size=(len(words), 64))
    bank /= np.linalg.norm(bank, axis=1, keepdims=True)
    a = max(0.0, min(1.0, args.alpha))
    mixed = a * bank[0] + (1.0 - a) * bank[1]
    rep = decompose_concept_mixture(mixed, bank, words, max_atoms=3)
    print(json.dumps({"synthetic_demo_mixture": f"{a:.2f}*Paris + {1-a:.2f}*Berlin", **rep}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_demo_cli())
