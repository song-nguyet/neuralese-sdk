"""Pure-Python deterministic helpers for NTP v0.6 (`0x07`) SSPJ-mask proof frames.

v0.6 uses the same Poseidon2 commitment/header layout and AEAD framing as v0.5; the STARK proof
adds fixed-limb constraints for the public SSPJ mask on coordinates 32..63. The STARK prover and
verifier live in the Rust Plonky3 backend; this module provides independent canonical mask words,
commitment helpers, and bounded frame-header parsing.
"""
from __future__ import annotations

import dataclasses
from typing import Optional, Sequence, Tuple

from .ntp05 import (
    BABYBEAR_PRIME,
    NTP05_FRAME_HEADER_LEN,
    NTP05_MAX_PROOF_BYTES,
    NTP05_TRAILER_LEN,
    Ntp05Context,
    Ntp05FrameHeader,
    coordinate_to_f64,
    ntp05_commitment,
    ntp05_commitment_words,
    parse_frame_header as parse_ntp05_frame_header,
)

NTP06_WIRE_VERSION = 0x07
NTP06_FLAGS = 0x1F
NTP06_MAX_PROOF_BYTES = NTP05_MAX_PROOF_BYTES
NTP06_FRAME_HEADER_LEN = NTP05_FRAME_HEADER_LEN
NTP06_TRAILER_LEN = NTP05_TRAILER_LEN

# Canonical 2^-28-grid words for sspj_sanitize_vector(zero64, r_cut=32, sigma=0.02, seed=20261216)[32..64].
NTP06_SSPJ_MASK_WORDS: Tuple[int, ...] = (
    6852173, 9498775, 4289239067, 4291065249, 4291241876, 4292206420, 1897271, 4292921137,
    4294199835, 4290372545, 4286418728, 4282936929, 4292369287, 4293330404, 4293196708, 6615797,
    5329845, 4290874999, 4291139851, 4290346444, 4293670984, 7978511, 4290825543, 6196154,
    4290783889, 4291853065, 1459753, 4293502254, 1824528, 4294329955, 4940969, 2463218,
)


def sspj_mask_f64() -> Tuple[float, ...]:
    return tuple(coordinate_to_f64(w) for w in NTP06_SSPJ_MASK_WORDS)


def canonical_sspj_vector() -> list[float]:
    """Satisfies the v0.6 SSPJ contract: zero first half + fixed quantized mask tail."""
    return [0.0] * 32 + list(sspj_mask_f64())


def ntp06_commitment_words(vector: Sequence[float], context: Ntp05Context) -> Tuple[int, ...]:
    return ntp05_commitment_words(vector, context)


def ntp06_commitment(vector: Sequence[float], context: Ntp05Context) -> bytes:
    return ntp05_commitment(vector, context)


def parse_frame_header(frame: bytes) -> Ntp05FrameHeader:
    """Validate a bounded v0.6 frame header (version 0x07, exact flags 0x1f) and public fields."""
    if len(frame) < NTP06_FRAME_HEADER_LEN + NTP06_TRAILER_LEN:
        raise ValueError(f"NTP v0.6 frame too short: {len(frame)} bytes")
    if frame[:4] != b"NTP2":
        raise ValueError("Invalid NTP magic bytes")
    if frame[4] != NTP06_WIRE_VERSION:
        raise ValueError(f"Unsupported NTP v0.6 wire version 0x{frame[4]:02x}")
    if frame[5] != NTP06_FLAGS:
        raise ValueError(f"NTP v0.6 flags mismatch: got 0x{frame[5]:02x}, expected 0x{NTP06_FLAGS:02x}")
    # Reuse the v0.5 bounded parser after substituting the known v0.5 version/flags bytes.
    patched = bytes(frame[:4]) + bytes([0x06, 0x1E]) + bytes(frame[6:])
    header = parse_ntp05_frame_header(patched)
    return dataclasses.replace(header, version=NTP06_WIRE_VERSION, flags=NTP06_FLAGS)
