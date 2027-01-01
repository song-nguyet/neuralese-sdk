"""Pure-Python deterministic helpers for NTP v0.8 (`0x09`) quantized-MERA payload binding.

v0.8 keeps the v0.6 SSPJ-mask proof and binds a four-word field-canonical payload to a fixed-point
quantization of the actual 4x64 MERA linear matrix: matrix words are
``round(MERA_matrix[j][i] * 2^30) mod p``. The STARK prover/verifier remains in Rust.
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
    parse_frame_header as parse_ntp05_frame_header,
)
from .ntp06 import sspj_mask_f64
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


def parse_frame_header(frame: bytes) -> Ntp05FrameHeader:
    """Validate a bounded v0.8 frame header (version 0x09, exact flags 0x1f)."""
    if len(frame) < NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN:
        raise ValueError("NTP v0.8 frame too short")
    if frame[:4] != b"NTP2":
        raise ValueError("Invalid NTP magic bytes")
    if frame[4] != NTP08_WIRE_VERSION:
        raise ValueError(f"Unsupported NTP v0.8 wire version 0x{frame[4]:02x}")
    if frame[5] != NTP08_FLAGS:
        raise ValueError(f"NTP v0.8 flags mismatch: got 0x{frame[5]:02x}, expected 0x{NTP08_FLAGS:02x}")
    patched = bytes(frame[:4]) + bytes([0x06, 0x1E]) + bytes(frame[6:])
    header = parse_ntp05_frame_header(patched)
    return dataclasses.replace(header, version=NTP08_WIRE_VERSION, flags=NTP08_FLAGS)


@dataclasses.dataclass(frozen=True)
class Ntp08UnpackedFrame:
    version: int
    flags: int
    context: Ntp05Context
    commitment: Tuple[int, ...]
    bulk_projection: Tuple[int, int, int, int]


def _make_nonce(iv12: bytes, epoch_seq: int) -> bytes:
    seq_b = struct.pack("<Q", epoch_seq & ((1 << 64) - 1))
    return iv12[:4] + bytes(a ^ b for a, b in zip(iv12[4:], seq_b))


def pack_v08_frame(session, vector: Sequence[float], proof: bytes) -> bytes:
    """Build an AEAD-protected v0.8 frame using an Ntp04Session-like directional session."""
    if not isinstance(proof, (bytes, bytearray)) or len(proof) == 0:
        raise ValueError("v0.8 proof is empty")
    proof = bytes(proof)
    if len(proof) > NTP05_MAX_PROOF_BYTES:
        raise ValueError("v0.8 proof exceeds cap")
    if session.send_seq >= (1 << 48) - 1:
        raise ValueError("NTP v0.8 send_seq exhausted for epoch; call rotate()")
    if len(vector) != 64:
        raise ValueError("NTP v0.8 requires exactly 64 coordinates")
    for idx, value in enumerate(vector):
        if not math.isfinite(float(value)):
            raise ValueError(f"NTP v0.8 non-finite input value at index {idx}")
    sanitized = [float(v) for v in vector[:32]] + list(sspj_mask_f64())
    words = canonical_words(sanitized)
    next_seq = session.send_seq + 1
    context = Ntp05Context(session.session_id, session.basis_id, session.epoch, next_seq)
    from .ntp05 import ntp05_commitment_words
    commitment = ntp05_commitment_words(sanitized, context)
    payload = payload_words_from_words(words)
    epoch_seq = ((session.epoch & 0xFFFF) << 48) | next_seq
    header = (
        b"NTP2"
        + bytes([NTP08_WIRE_VERSION, NTP08_FLAGS])
        + struct.pack("<HHHQ", session.session_id, 64, 4, epoch_seq)
        + struct.pack("<Q", session.basis_id & ((1 << 64) - 1))
        + struct.pack("<8I", *(int(w) & 0xFFFFFFFF for w in commitment))
        + struct.pack("<I", len(proof))
    )
    if len(header) != NTP05_FRAME_HEADER_LEN:
        raise ValueError("internal v0.8 header length mismatch")
    prefix = header + proof
    pt = struct.pack("<4I", *payload)
    aead_key, nonce_iv, _ = session._send_keys
    ct, tag = chacha20_poly1305_seal(aead_key, _make_nonce(nonce_iv, epoch_seq), prefix, pt)
    session.send_seq = next_seq
    return prefix + ct + tag


def verify_v08_frame(
    session,
    frame: bytes,
    verify_proof: Callable[[Tuple[int, ...], Ntp05Context, bytes, Tuple[int, int, int, int]], bool],
) -> Ntp08UnpackedFrame:
    """Parse/decrypt a v0.8 frame and verify its proof+payload callback before replay mutation."""
    if not callable(verify_proof):
        raise TypeError("verify_proof callback is required for NTP v0.8")
    header = parse_frame_header(frame)
    if header.context.session_id != session.session_id:
        raise ValueError("NTP v0.8 session_id mismatch")
    if header.context.epoch != session.epoch:
        raise ValueError("NTP v0.8 epoch mismatch")
    if header.context.basis_id != session.basis_id:
        raise ValueError("NTP v0.8 basis_id mismatch")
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
        raise ValueError("NTP v0.8 payload field word is not canonical BabyBear")
    if not verify_proof(header.commitment, header.context, header.proof, payload):
        raise ValueError("NTP v0.8 proof/payload verification failed")
    session.recv_window.check_fresh(header.context.seq)
    session.recv_window.accept(header.context.seq)
    return Ntp08UnpackedFrame(
        version=header.version,
        flags=header.flags,
        context=header.context,
        commitment=header.commitment,
        bulk_projection=payload,  # type: ignore[arg-type]
    )
