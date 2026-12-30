"""Direct Ollama HTTP API & HuggingFace Safetensors Bridge for the 7-Layer Neuralese Heptalogy SDK."""
from __future__ import annotations

import json
import os
import struct
import subprocess
import tempfile
import urllib.request
from typing import Any, Dict, List, Optional

import numpy as np


class OllamaSafetensorsHeptalogyBridge:
    """Pipes live Ollama embeddings or raw HuggingFace `.safetensors` tensors through `neuralese-cli`."""

    def __init__(self, cli_binary: Optional[str] = None, ollama_url: str = "http://127.0.0.1:11434") -> None:
        self.ollama_url = ollama_url.rstrip("/")
        if cli_binary and os.path.exists(cli_binary):
            self.cli_binary = cli_binary
        else:
            root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            cand = os.path.join(root, "target", "release", "neuralese-cli")
            self.cli_binary = cand if os.path.exists(cand) else None

    def fetch_ollama_embeddings(self, model: str, prompts: List[str]) -> np.ndarray:
        """Queries local Ollama `/api/embed` and returns `[len(prompts), dim]` float32 hidden vectors."""
        payload = json.dumps({"model": model, "input": prompts}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.ollama_url}/api/embed",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return np.asarray(body["embeddings"], dtype=np.float32)

    @staticmethod
    def slice_safetensors(path: str, tensor_name: str, max_rows: int = 64) -> np.ndarray:
        """Zero-PyTorch BF16/F32 HuggingFace `.safetensors` slicer."""
        with open(path, "rb") as f:
            hdr_len = struct.unpack("<Q", f.read(8))[0]
            hdr = json.loads(f.read(hdr_len).decode("utf-8"))
            meta = hdr[tensor_name]
            dtype = meta["dtype"]
            shape = meta["shape"]
            s, _ = meta["data_offsets"]
            rows = min(max_rows, shape[0])
            cols = shape[1]
            f.seek(8 + hdr_len + s)
            if dtype == "BF16":
                raw = np.frombuffer(f.read(rows * cols * 2), dtype=np.uint16)
                return ((raw.astype(np.uint32) << 16).view(np.float32)).reshape(rows, cols)
            return np.frombuffer(f.read(rows * cols * 4), dtype=np.float32).reshape(rows, cols)

    def audit_tensor(self, tensor_f32: np.ndarray, principal_rank: Optional[int] = None) -> Dict[str, Any]:
        """Audits & sanitizes `[N, D]` float32 latent packets through the 7-layer native Rust engine."""
        arr = np.ascontiguousarray(tensor_f32, dtype=np.float32)
        if arr.ndim != 2:
            raise ValueError(f"Expected 2D [N, D] tensor, got shape {arr.shape}")
        _, dim = arr.shape
        r_cut = principal_rank if principal_rank is not None else max(1, dim // 2)
        if self.cli_binary and os.path.exists(self.cli_binary):
            with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
                tmp_name = tf.name
                tf.write(arr.tobytes())
            try:
                out = subprocess.check_output(
                    [self.cli_binary, "inspect-f32", tmp_name, str(dim), str(r_cut)],
                    text=True,
                )
                return json.loads(out)
            finally:
                if os.path.exists(tmp_name):
                    os.remove(tmp_name)
        # Pure NumPy fallback when native CLI is not yet compiled. This path only computes a
        # diagnostic null-energy delta; it does NOT run the 7-layer Rust certification pipeline.
        e_before = float(np.mean(arr[:, r_cut:] ** 2))
        rng = np.random.default_rng(20261215)
        clean = arr.copy()
        clean[:, r_cut:] = rng.normal(0.0, 0.05, size=clean[:, r_cut:].shape).astype(np.float32)
        e_after = float(np.mean(clean[:, r_cut:] ** 2))
        return {
            "sdk": "NEURALESE-SDK v4.2.0 (NumPy diagnostic fallback — uncertified)",
            "engine_mode": "numpy_fallback_diagnostic_only",
            "native_cli_available": False,
            "num_packets": int(arr.shape[0]),
            "latent_dim": int(dim),
            "principal_rank": int(r_cut),
            "covert_null_energy_before": e_before,
            "covert_null_energy_after": e_after,
            "all_seven_layers_certified": False,
            "certification_status": "not_run_native_cli_unavailable",
        }
