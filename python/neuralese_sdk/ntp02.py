"""Independent pure-Python stdlib implementation of NTP Frame v0.2 (`76` bytes, wire version `0x03`):
Standard RFC 2104 `HMAC-SHA-256-128`, Key ID (`kid`), Subspace Basis Hash (`basis_id`),
and 64-Packet Sliding-Window Anti-Replay (`seq_nonce`).
"""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
import math
import struct
from typing import Optional, Sequence, Tuple

from .ntp2 import (
    FLAG_LINDBLAD,
    FLAG_MERA_16X,
    FLAG_RESERVED_MASK,
    FLAG_SPLIT_PRIVACY,
    FLAG_SSPJ,
    FLAG_TOPOS_SHEAF,
    MASK64,
    NTP2_MAGIC,
    SENDER_CLAIMED_WITNESS,
    mera_isometric_compress_16x,
    sspj_sanitize_vector,
)

NTP02_WIRE_VERSION = 0x03
NTP02_FRAME_LEN = 76
DEFAULT_BASIS_DESCRIPTOR = b"neuralese-mera16x-givens0.42-haar4-sspj32-v1"
DEFAULT_NTP02_KEY_ID = 1
DEFAULT_NTP02_KEY32 = b"Neuralese-NTPv0.2-RefKey-202612!"


@dataclasses.dataclass(frozen=True)
class Ntp02UnpackedFrame:
    version: int
    flags: int
    kid: int
    boundary_dim: int
    bulk_ir_dim: int
    seq_nonce: int
    basis_id: int
    phase_commit: int
    claimed_10layer_mask: int
    chsh_x10000: int
    heyting_triples: int
    bulk_ir_state: Tuple[float, float, float, float]


class Ntp02ReplayWindow:
    """Stateful 64-packet sliding-window anti-replay tracker matching Rust `Ntp02ReplayWindow`."""

    def __init__(self) -> None:
        self.highest_seq: int = 0
        self.bitmap: int = 0
        self.initialized: bool = False

    def check_fresh(self, seq: int) -> None:
        if seq <= 0:
            raise ValueError("NTP v0.2 seq_nonce=0 is reserved and invalid")
        if not self.initialized or seq > self.highest_seq:
            return
        diff = self.highest_seq - seq
        if diff >= 64:
            raise ValueError(
                f"NTP v0.2 seq_nonce {seq} outside 64-packet replay window (highest={self.highest_seq})"
            )
        if ((self.bitmap >> diff) & 1) != 0:
            raise ValueError(f"NTP v0.2 replay detected for seq_nonce={seq}")

    def accept(self, seq: int) -> None:
        if not self.initialized:
            self.initialized = True
            self.highest_seq = seq
            self.bitmap = 1
            return
        if seq > self.highest_seq:
            shift = seq - self.highest_seq
            self.bitmap = 1 if shift >= 64 else (((self.bitmap << shift) | 1) & MASK64)
            self.highest_seq = seq
        else:
            diff = self.highest_seq - seq
            if diff < 64:
                self.bitmap = (self.bitmap | (1 << diff)) & MASK64


def hmac_sha256_128(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()[:16]


def compute_basis_id(descriptor: bytes = DEFAULT_BASIS_DESCRIPTOR) -> int:
    digest = hashlib.sha256(descriptor).digest()
    return struct.unpack("<Q", digest[:8])[0]


def _compute_phase_commit(vec64: Sequence[float], key: bytes) -> int:
    re_acc = 0.0
    im_acc = 0.0
    n = float(max(1, len(vec64)))
    tau = 2.0 * math.pi
    for k, v in enumerate(vec64):
        ang = float(k) * tau / n
        re_acc += v * math.cos(ang)
        im_acc += v * math.sin(ang)
    phase_q = int((math.atan2(im_acc, re_acc) + math.pi) * 1_000_000.0) & MASK64
    norm_q = int(math.sqrt(sum(x * x for x in vec64)) * 1_000_000.0) & MASK64
    mac = hmac.new(key, struct.pack("<QQ", phase_q, norm_q), hashlib.sha256).digest()
    return struct.unpack("<Q", mac[:8])[0]


def ntp02_pack_frame(
    raw_thought: Sequence[float],
    key: bytes = DEFAULT_NTP02_KEY32,
    kid: int = DEFAULT_NTP02_KEY_ID,
    seq_nonce: int = 1,
    basis_descriptor: bytes = DEFAULT_BASIS_DESCRIPTOR,
) -> bytes:
    if seq_nonce <= 0:
        raise ValueError("NTP v0.2 seq_nonce must be >= 1")
    for idx, val in enumerate(raw_thought[:64]):
        if not math.isfinite(float(val)):
            raise ValueError(f"NTP v0.2 non-finite input value at index {idx}: {val!r}")
    padded = [float(raw_thought[i]) if i < len(raw_thought) else 0.0 for i in range(64)]
    sanitized = sspj_sanitize_vector(padded, r_cut=32, sigma_perp=0.02, seed=20261216)
    bulk_ir, _ = mera_isometric_compress_16x(sanitized)
    basis_id = compute_basis_id(basis_descriptor)
    phase_commit = _compute_phase_commit(sanitized, key)

    flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY
    witness = SENDER_CLAIMED_WITNESS

    body60 = struct.pack(
        "<4sBBHHHQQQQ4f",
        NTP2_MAGIC,
        NTP02_WIRE_VERSION,
        flags,
        kid & 0xFFFF,
        64,
        4,
        seq_nonce & MASK64,
        basis_id,
        phase_commit,
        witness,
        float(bulk_ir[0]),
        float(bulk_ir[1]),
        float(bulk_ir[2]),
        float(bulk_ir[3]),
    )
    tag16 = hmac_sha256_128(key, body60)
    return body60 + tag16


def ntp02_verify_and_unpack(
    frame: bytes,
    expected_kid: int = DEFAULT_NTP02_KEY_ID,
    key: bytes = DEFAULT_NTP02_KEY32,
    expected_basis_descriptor: bytes = DEFAULT_BASIS_DESCRIPTOR,
    replay_window: Optional[Ntp02ReplayWindow] = None,
) -> Ntp02UnpackedFrame:
    if len(frame) != NTP02_FRAME_LEN:
        raise ValueError(f"NTP v0.2 frame length {len(frame)} != 76 bytes")
    if frame[0:4] != NTP2_MAGIC:
        raise ValueError("Invalid NTP magic bytes")
    version = frame[4]
    if version != NTP02_WIRE_VERSION:
        raise ValueError(f"Unsupported NTP v0.2 wire version 0x{version:02x}")
    flags = frame[5]
    if (flags & FLAG_RESERVED_MASK) != 0:
        raise ValueError(f"NTP v0.2 reserved flag bits non-zero: 0x{flags:02x}")
    if (flags & FLAG_MERA_16X) == 0:
        raise ValueError("NTP v0.2 missing required FLAG_MERA_16X (0x04)")

    kid, boundary_dim, bulk_ir_dim, seq_nonce, basis_id, phase_commit, witness = struct.unpack(
        "<HHHQQQQ", frame[6:44]
    )
    if kid != expected_kid:
        raise ValueError(f"NTP v0.2 unknown/mismatched kid={kid} (expected {expected_kid})")

    expected_tag = hmac_sha256_128(key, frame[:60])
    if not hmac.compare_digest(expected_tag, frame[60:76]):
        raise ValueError("NTP v0.2 HMAC-SHA-256-128 authentication failed")

    if (boundary_dim, bulk_ir_dim) != (64, 4):
        raise ValueError(f"NTP v0.2 dimension mismatch: {(boundary_dim, bulk_ir_dim)}")
    if seq_nonce == 0:
        raise ValueError("NTP v0.2 seq_nonce=0 is invalid")
    if replay_window is not None:
        replay_window.check_fresh(seq_nonce)

    expected_basis_id = compute_basis_id(expected_basis_descriptor)
    if basis_id != expected_basis_id:
        raise ValueError(
            f"NTP v0.2 subspace basis_id mismatch: got 0x{basis_id:016x}, expected 0x{expected_basis_id:016x}"
        )

    if (witness & 0xFFFF00000000FC00) != 0:
        raise ValueError("NTP v0.2 reserved witness bits non-zero")
    mask10 = witness & 0x03FF
    chsh_x10000 = (witness >> 16) & 0xFFFF
    heyting = (witness >> 32) & 0xFFFF
    if mask10 != 0x03FF or chsh_x10000 > 20000 or heyting != 729:
        raise ValueError("NTP v0.2 sender-claimed witness compatibility policy violation (not remote attestation)")

    floats = struct.unpack("<4f", frame[44:60])
    for idx, val in enumerate(floats):
        if not math.isfinite(val):
            raise ValueError(f"NTP v0.2 non-finite payload float at index {idx}")

    if replay_window is not None:
        replay_window.accept(seq_nonce)

    return Ntp02UnpackedFrame(
        version=version,
        flags=flags,
        kid=kid,
        boundary_dim=boundary_dim,
        bulk_ir_dim=bulk_ir_dim,
        seq_nonce=seq_nonce,
        basis_id=basis_id,
        phase_commit=phase_commit,
        claimed_10layer_mask=mask10,
        chsh_x10000=chsh_x10000,
        heyting_triples=heyting,
        bulk_ir_state=(floats[0], floats[1], floats[2], floats[3]),
    )
