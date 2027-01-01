"""Pure-Python deterministic helpers for NTP v0.7 (`0x08`) linear-payload proof frames.

v0.7 uses the v0.6 SSPJ-mask proof and replaces the four f32 MERA payload values with four
canonical BabyBear field words equal to public linear projections of the hidden signed coordinate
words. The STARK prover/verifier remains in Rust; this module provides the public projection
matrix and payload computation for interop checks.
"""
from __future__ import annotations

import dataclasses
import math
import struct
from typing import Callable, Sequence, Tuple

from .ntp03 import chacha20_poly1305_open, chacha20_poly1305_seal
from .ntp05 import (
    BABYBEAR_PRIME,
    NTP05_FRAME_HEADER_LEN,
    NTP05_MAX_PROOF_BYTES,
    NTP05_TRAILER_LEN,
    Ntp05Context,
    Ntp05FrameHeader,
    canonical_words,
    ntp05_commitment_words,
    parse_frame_header as parse_ntp05_frame_header,
)
from .ntp06 import sspj_mask_f64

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


def parse_frame_header(frame: bytes) -> Ntp05FrameHeader:
    """Validate a bounded v0.7 frame header (version 0x08, exact flags 0x1f)."""
    if len(frame) < NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN:
        raise ValueError("NTP v0.7 frame too short")
    if frame[:4] != b"NTP2":
        raise ValueError("Invalid NTP magic bytes")
    if frame[4] != NTP07_WIRE_VERSION:
        raise ValueError(f"Unsupported NTP v0.7 wire version 0x{frame[4]:02x}")
    if frame[5] != NTP07_FLAGS:
        raise ValueError(f"NTP v0.7 flags mismatch: got 0x{frame[5]:02x}, expected 0x{NTP07_FLAGS:02x}")
    patched = bytes(frame[:4]) + bytes([0x06, 0x1E]) + bytes(frame[6:])
    header = parse_ntp05_frame_header(patched)
    return dataclasses.replace(header, version=NTP07_WIRE_VERSION, flags=NTP07_FLAGS)


@dataclasses.dataclass(frozen=True)
class Ntp07UnpackedFrame:
    version: int
    flags: int
    context: Ntp05Context
    commitment: Tuple[int, ...]
    bulk_projection: Tuple[int, int, int, int]


def _make_nonce(iv12: bytes, epoch_seq: int) -> bytes:
    seq_b = struct.pack("<Q", epoch_seq & ((1 << 64) - 1))
    return iv12[:4] + bytes(a ^ b for a, b in zip(iv12[4:], seq_b))


def pack_v07_frame(session, vector: Sequence[float], proof: bytes) -> bytes:
    """Build an AEAD-protected v0.7 frame using an Ntp04Session-like directional session.

    The STARK proof is supplied by the caller (Python cannot generate one); this helper applies
    the fixed SSPJ tail mask, computes the canonical linear projection payload, seals the frame,
    and advances ``session.send_seq`` only after sealing succeeds.
    """
    if not isinstance(proof, (bytes, bytearray)) or len(proof) == 0:
        raise ValueError("v0.7 proof is empty")
    proof = bytes(proof)
    if len(proof) > NTP05_MAX_PROOF_BYTES:
        raise ValueError("v0.7 proof exceeds cap")
    if session.send_seq >= (1 << 48) - 1:
        raise ValueError("NTP v0.7 send_seq exhausted for epoch; call rotate()")
    if len(vector) != 64:
        raise ValueError("NTP v0.7 requires exactly 64 coordinates")
    for idx, value in enumerate(vector):
        if not math.isfinite(float(value)):
            raise ValueError(f"NTP v0.7 non-finite input value at index {idx}")
    sanitized = [float(v) for v in vector[:32]] + list(sspj_mask_f64())
    words = canonical_words(sanitized)
    next_seq = session.send_seq + 1
    context = Ntp05Context(session.session_id, session.basis_id, session.epoch, next_seq)
    commitment = ntp05_commitment_words(sanitized, context)
    payload = payload_words_from_words(words)
    epoch_seq = ((session.epoch & 0xFFFF) << 48) | next_seq
    header = (
        b"NTP2"
        + bytes([NTP07_WIRE_VERSION, NTP07_FLAGS])
        + struct.pack("<HHHQ", session.session_id, 64, 4, epoch_seq)
        + struct.pack("<Q", session.basis_id & ((1 << 64) - 1))
        + struct.pack("<8I", *(int(w) & 0xFFFFFFFF for w in commitment))
        + struct.pack("<I", len(proof))
    )
    if len(header) != NTP05_FRAME_HEADER_LEN:
        raise ValueError("internal v0.7 header length mismatch")
    prefix = header + proof
    pt = struct.pack("<4I", *payload)
    aead_key, nonce_iv, _ = session._send_keys
    ct, tag = chacha20_poly1305_seal(aead_key, _make_nonce(nonce_iv, epoch_seq), prefix, pt)
    session.send_seq = next_seq
    return prefix + ct + tag


def verify_v07_frame(
    session,
    frame: bytes,
    verify_proof: Callable[[Tuple[int, ...], Ntp05Context, bytes, Tuple[int, int, int, int]], bool],
) -> Ntp07UnpackedFrame:
    """Parse/decrypt a v0.7 frame and verify its proof+payload callback before replay mutation."""
    if not callable(verify_proof):
        raise TypeError("verify_proof callback is required for NTP v0.7")
    header = parse_frame_header(frame)
    if header.context.session_id != session.session_id:
        raise ValueError("NTP v0.7 session_id mismatch")
    if header.context.epoch != session.epoch:
        raise ValueError("NTP v0.7 epoch mismatch")
    if header.context.basis_id != session.basis_id:
        raise ValueError("NTP v0.7 basis_id mismatch")
    aad_end = NTP05_FRAME_HEADER_LEN + header.proof_len
    aead_key, nonce_iv, _ = session._recv_keys
    pt = chacha20_poly1305_open(
        aead_key,
        _make_nonce(nonce_iv, header.epoch_seq),
        frame[:aad_end],
        header.ciphertext,
        header.tag,
    )
    payload = struct.unpack("<4I", pt)
    if any(word >= BABYBEAR_PRIME for word in payload):
        raise ValueError("NTP v0.7 payload field word is not canonical BabyBear")
    if not verify_proof(header.commitment, header.context, header.proof, payload):
        raise ValueError("NTP v0.7 proof/payload verification failed")
    session.recv_window.check_fresh(header.context.seq)
    session.recv_window.accept(header.context.seq)
    return Ntp07UnpackedFrame(
        version=header.version,
        flags=header.flags,
        context=header.context,
        commitment=header.commitment,
        bulk_projection=payload,  # type: ignore[arg-type]
    )
