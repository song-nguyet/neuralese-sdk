"""Pure-Python deterministic helpers for NTP v0.8 (`0x09`) quantized-MERA payload binding.

v0.8 keeps the v0.6 SSPJ-mask proof and binds a four-word field-canonical payload to a fixed-point
quantization of the actual 4x64 MERA linear matrix: matrix words are
``round(MERA_matrix[j][i] * 2^30) mod p``. The STARK prover/verifier remains in Rust.
"""
from __future__ import annotations

from typing import Sequence, Tuple

from .ntp05 import BABYBEAR_PRIME, canonical_words
from .ntp2 import mera_isometric_compress_16x

NTP08_WIRE_VERSION = 0x09
NTP08_FLAGS = 0x1F
_MERA_SCALE = 1 << 30
_MATRIX_CACHE = None


def mera_matrix() -> Tuple[Tuple[int, ...], ...]:
    """Return the 4x64 quantized MERA linear matrix words mod p (computed from unit bases)."""
    global _MATRIX_CACHE
    if _MATRIX_CACHE is None:
        rows = [[0] * 64 for _ in range(4)]
        for i in range(64):
            basis = [0.0] * 64
            basis[i] = 1.0
            bulk, _ = mera_isometric_compress_16x(basis)
            for j in range(4):
                rows[j][i] = round(bulk[j] * _MERA_SCALE) % BABYBEAR_PRIME
        _MATRIX_CACHE = tuple(tuple(r) for r in rows)
    return _MATRIX_CACHE


def payload_words_from_words(words: Sequence[int]) -> Tuple[int, int, int, int]:
    if len(words) != 64:
        raise ValueError("expected 64 canonical words")
    matrix = mera_matrix()
    signed = [w if w < 0x80000000 else w - 0x100000000 for w in words]
    out = []
    for j in range(4):
        acc = 0
        for i in range(64):
            acc = (acc + matrix[j][i] * signed[i]) % BABYBEAR_PRIME
        out.append(acc)
    return tuple(out)  # type: ignore[return-value]


def payload_words(vector: Sequence[float]) -> Tuple[int, int, int, int]:
    return payload_words_from_words(canonical_words(vector))
