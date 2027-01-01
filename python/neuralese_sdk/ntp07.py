"""Pure-Python deterministic helpers for NTP v0.7 (`0x08`) linear-payload proof frames.

v0.7 uses the v0.6 SSPJ-mask proof and replaces the four f32 MERA payload values with four
canonical BabyBear field words equal to public linear projections of the hidden signed coordinate
words. The STARK prover/verifier remains in Rust; this module provides the public projection
matrix and payload computation for interop checks.
"""
from __future__ import annotations

from typing import Sequence, Tuple

from .ntp05 import BABYBEAR_PRIME, canonical_words

NTP07_WIRE_VERSION = 0x08
NTP07_FLAGS = 0x1F
MASK64 = (1 << 64) - 1


def _rotl64(x: int, k: int) -> int:
    x &= MASK64
    return ((x << k) | (x >> (64 - k))) & MASK64


def linear_projection_matrix() -> Tuple[Tuple[int, ...], ...]:
    rows = []
    for j in range(4):
        row = []
        for i in range(64):
            idx = j * 64 + i + 1
            x = _rotl64((0x9E3779B9 * idx + 0x7F4A7C15) & MASK64, 13)
            row.append(x % BABYBEAR_PRIME)
        rows.append(tuple(row))
    return tuple(rows)


def payload_words_from_words(words: Sequence[int]) -> Tuple[int, int, int, int]:
    if len(words) != 64:
        raise ValueError("expected 64 canonical words")
    matrix = linear_projection_matrix()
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
