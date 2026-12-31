"""Independent pure-Python stdlib implementation of the NTP v0.5 (`0x06`) canonical
coordinate encoding, context-bound Poseidon2 commitment, and bounded frame-header parser.

The zero-knowledge proof itself is produced/verified by the Plonky3 backend in the Rust crate;
this module is an independent bit-for-bit check of the deterministic commitment and wire header
validation rules, using only the Python standard library.
"""
from __future__ import annotations

import dataclasses
import math
import struct
from typing import Dict, Optional, Sequence, Tuple

from .ntp2 import (
    FLAG_LINDBLAD,
    FLAG_MERA_16X,
    FLAG_RESERVED_MASK,
    FLAG_SPLIT_PRIVACY,
    FLAG_TOPOS_SHEAF,
    MASK64,
    NTP2_MAGIC,
    mera_isometric_compress_16x,
)
from .ntp03 import chacha20_poly1305_open, chacha20_poly1305_seal

NTP05_WIRE_VERSION = 0x06
NTP05_FLAGS = FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY
NTP05_FRAME_HEADER_LEN = 64
NTP05_TRAILER_LEN = 32
NTP05_FRAME_OVERHEAD = NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN
NTP05_MAX_PROOF_BYTES = 256 * 1024
NTP05_COORDS = 64
NTP05_POSEIDON2_WIDTH = 16
NTP05_SPONGE_BLOCKS = 25
NTP05_COMMIT_DOMAIN = b"NTPv0.5-Poseidon2-Commit-v1"
NTP05_HEADER_LEN = 1 + len(NTP05_COMMIT_DOMAIN) + 18

BABYBEAR_PRIME = 0x78000001
COORD_SCALE_BITS = 28
COORD_UNIT = 1.0 / float(1 << COORD_SCALE_BITS)
COORD_MAX = 4.0
_SEQ48_MASK = (1 << 48) - 1


@dataclasses.dataclass(frozen=True)
class Ntp05Context:
    session_id: int
    basis_id: int
    epoch: int
    seq: int


@dataclasses.dataclass(frozen=True)
class Ntp05FrameHeader:
    version: int
    flags: int
    context: Ntp05Context
    epoch_seq: int
    commitment: Tuple[int, ...]
    proof_len: int
    proof: bytes
    ciphertext: bytes
    tag: bytes


@dataclasses.dataclass(frozen=True)
class Ntp05UnpackedFrame:
    version: int
    flags: int
    context: Ntp05Context
    commitment: Tuple[int, ...]
    bulk_ir_state: Tuple[float, float, float, float]


def _mod(x: int) -> int:
    return x % BABYBEAR_PRIME


RC_INITIAL = [
    [0x69cbb6af, 0x46ad93f9, 0x60a00f4e, 0x6b1297cd, 0x23189afe, 0x732e7bef, 0x72c246de, 0x2c941900, 0x0557eede, 0x1580496f, 0x3a3ea77b, 0x54f3f271, 0x0f49b029, 0x47872fe1, 0x221e2e36, 0x1ab7202e],
    [0x487779a6, 0x3851c9d8, 0x38dc17c0, 0x209f8849, 0x268dcee8, 0x350c48da, 0x5b9ad32e, 0x0523272b, 0x3f89055b, 0x01e894b2, 0x13ddedde, 0x1b2ef334, 0x7507d8b4, 0x6ceeb94e, 0x52eb6ba2, 0x50642905],
    [0x05453f3f, 0x06349efc, 0x6922787c, 0x04bfff9c, 0x768c714a, 0x3e9ff21a, 0x15737c9c, 0x2229c807, 0x0d47f88c, 0x097e0ecc, 0x27eadba0, 0x2d7d29e4, 0x3502aaa0, 0x0f475fd7, 0x29fbda49, 0x018afffd],
    [0x0315b618, 0x6d4497d1, 0x1b171d9e, 0x52861abd, 0x2e5d0501, 0x3ec8646c, 0x6e5f250a, 0x148ae8e6, 0x17f5fa4a, 0x3e66d284, 0x0051aa3b, 0x483f7913, 0x2cfe5f15, 0x023427ca, 0x2cc78315, 0x1e36ea47],
]

RC_FINAL = [
    [0x7290a80d, 0x6f7e5329, 0x598ec8a8, 0x76a859a0, 0x6559e868, 0x657b83af, 0x13271d3f, 0x1f876063, 0x0aeeae37, 0x706e9ca6, 0x46400cee, 0x72a05c26, 0x2c589c9e, 0x20bd37a7, 0x6a2d3d10, 0x20523767],
    [0x5b8fe9c4, 0x2aa501d6, 0x1e01ac3e, 0x1448bc54, 0x5ce5ad1c, 0x4918a14d, 0x2c46a83f, 0x4fcf6876, 0x61d8d5c8, 0x6ddf4ff9, 0x11fda4d3, 0x02933a8f, 0x170eaf81, 0x5a9c314f, 0x49a12590, 0x35ec52a1],
    [0x58eb1611, 0x5e481e65, 0x367125c9, 0x0eba33ba, 0x1fc28ded, 0x066399ad, 0x0cbec0ea, 0x75fd1af0, 0x50f5bf4e, 0x643d5f41, 0x6f4fe718, 0x5b3cbbde, 0x1e3afb3e, 0x296fb027, 0x45e1547b, 0x4a8db2ab],
    [0x59986d19, 0x30bcdfa3, 0x1db63932, 0x1d7c2824, 0x53b33681, 0x0673b747, 0x038a98a3, 0x2c5bce60, 0x351979cd, 0x5008fb73, 0x547bca78, 0x711af481, 0x3f93bf64, 0x644d987b, 0x3c8bcd87, 0x608758b8],
]

RC_INTERNAL = [
    0x5a8053c0, 0x693be639, 0x3858867d, 0x19334f6b, 0x128f0fd8, 0x4e2b1ccb, 0x61210ce0, 0x3c318939, 0x0b5b2f22, 0x2edb11d5, 0x213effdf, 0x0cac4606, 0x241af16d,
]


_INV2 = pow(2, -1, BABYBEAR_PRIME)
_INV4 = pow(4, -1, BABYBEAR_PRIME)
_INV8 = pow(8, -1, BABYBEAR_PRIME)
_INV16 = pow(16, -1, BABYBEAR_PRIME)
_INV256 = pow(256, -1, BABYBEAR_PRIME)
_INV2_27 = pow(1 << 27, -1, BABYBEAR_PRIME)

_INTERNAL_V = (
    BABYBEAR_PRIME - 2,
    1,
    2,
    _INV2,
    3,
    4,
    BABYBEAR_PRIME - _INV2,
    BABYBEAR_PRIME - 3,
    BABYBEAR_PRIME - 4,
    _INV256,
    _INV4,
    _INV8,
    _INV2_27,
    BABYBEAR_PRIME - _INV256,
    BABYBEAR_PRIME - _INV16,
    BABYBEAR_PRIME - _INV2_27,
)


def _sbox(x: int) -> int:
    x %= BABYBEAR_PRIME
    x2 = x * x % BABYBEAR_PRIME
    x3 = x2 * x % BABYBEAR_PRIME
    x6 = x3 * x3 % BABYBEAR_PRIME
    return x6 * x % BABYBEAR_PRIME


def _external_linear(state: Sequence[int]) -> list[int]:
    y = [v % BABYBEAR_PRIME for v in state]
    for base in range(0, NTP05_POSEIDON2_WIDTH, 4):
        x0, x1, x2, x3 = y[base : base + 4]
        t01 = x0 + x1
        t23 = x2 + x3
        t0123 = t01 + t23
        t01123 = t0123 + x1
        t01233 = t0123 + x3
        y[base + 3] = (t01233 + 2 * x0) % BABYBEAR_PRIME
        y[base + 1] = (t01123 + 2 * x2) % BABYBEAR_PRIME
        y[base] = (t01123 + t01) % BABYBEAR_PRIME
        y[base + 2] = (t01233 + t23) % BABYBEAR_PRIME
    sums = [sum(y[k::4]) % BABYBEAR_PRIME for k in range(4)]
    for i in range(NTP05_POSEIDON2_WIDTH):
        y[i] = (y[i] + sums[i % 4]) % BABYBEAR_PRIME
    return y


def _internal_linear(state: Sequence[int]) -> list[int]:
    s = [v % BABYBEAR_PRIME for v in state]
    part_sum = sum(s[1:]) % BABYBEAR_PRIME
    full_sum = (part_sum + s[0]) % BABYBEAR_PRIME
    out = [0] * NTP05_POSEIDON2_WIDTH
    out[0] = (part_sum - s[0]) % BABYBEAR_PRIME
    for i in range(1, NTP05_POSEIDON2_WIDTH):
        out[i] = (full_sum + _INTERNAL_V[i] * s[i]) % BABYBEAR_PRIME
    return out


def poseidon2_permute(state: Sequence[int]) -> list[int]:
    """Width-16 Poseidon2 over BabyBear: 4 initial external + 13 internal + 4 final external."""
    if len(state) != NTP05_POSEIDON2_WIDTH:
        raise ValueError("Poseidon2 width must be 16")
    s = [v % BABYBEAR_PRIME for v in state]
    s = _external_linear(s)
    for rc in RC_INITIAL:
        s = [_sbox(s[i] + rc[i]) for i in range(NTP05_POSEIDON2_WIDTH)]
        s = _external_linear(s)
    for rc in RC_INTERNAL:
        s[0] = _sbox(s[0] + rc)
        s = _internal_linear(s)
    for rc in RC_FINAL:
        s = [_sbox(s[i] + rc[i]) for i in range(NTP05_POSEIDON2_WIDTH)]
        s = _external_linear(s)
    return s


def canonical_coordinate(x: float) -> Optional[int]:
    """Return the canonical u32 word for `x`, or None if off-grid/out-of-range/non-finite."""
    if not math.isfinite(x) or abs(x) > COORD_MAX:
        return None
    scaled = x * float(1 << COORD_SCALE_BITS)
    rounded = int(math.floor(scaled + 0.5)) if scaled >= 0 else int(math.ceil(scaled - 0.5))
    if abs(scaled - rounded) > 1e-9:
        return None
    if rounded < -(1 << 30) or rounded > (1 << 30):
        return None
    return rounded & 0xFFFFFFFF


def coordinate_to_f64(word: int) -> float:
    signed = word & 0xFFFFFFFF
    if signed & 0x80000000:
        signed -= 1 << 32
    return float(signed) * COORD_UNIT


def coordinate_limbs(word: int) -> Tuple[int, int, int, int]:
    data = struct.pack("<I", word & 0xFFFFFFFF)
    return tuple(b if b < 128 else b - 256 for b in data)  # type: ignore[return-value]


def limb_field(limb: int) -> int:
    return limb % BABYBEAR_PRIME


def canonical_words(vector: Sequence[float]) -> Tuple[int, ...]:
    if len(vector) != NTP05_COORDS:
        raise ValueError(f"NTP v0.5 requires exactly {NTP05_COORDS} coordinates, got {len(vector)}")
    words = []
    for index, value in enumerate(vector):
        word = canonical_coordinate(float(value))
        if word is None:
            raise ValueError(
                f"coordinate {index} is off the canonical 2^-28 grid in "
                f"[{-COORD_MAX}, {COORD_MAX}]: {value!r}"
            )
        words.append(word)
    return tuple(words)


def ntp05_header(context: Ntp05Context) -> Tuple[int, ...]:
    if not (0 <= context.session_id <= 0xFFFF):
        raise ValueError("session_id out of u16 range")
    if not (0 <= context.epoch <= 0xFFFF):
        raise ValueError("epoch out of u16 range")
    if not (0 <= context.basis_id <= MASK64):
        raise ValueError("basis_id out of u64 range")
    if not (0 <= context.seq <= MASK64):
        raise ValueError("seq out of u64 range")
    out = [len(NTP05_COMMIT_DOMAIN)]
    out.extend(NTP05_COMMIT_DOMAIN)
    for value, limb_count in (
        (context.session_id, 4),
        (context.basis_id, 5),
        (context.epoch, 4),
        (context.seq, 5),
    ):
        for limb in range(limb_count):
            out.append((value >> (15 * limb)) & 0x7FFF)
    assert len(out) == NTP05_HEADER_LEN
    return tuple(out)


def ntp05_absorb_blocks(
    words: Sequence[int], context: Ntp05Context
) -> Tuple[Tuple[int, ...], ...]:
    if len(words) != NTP05_COORDS:
        raise ValueError("expected 64 canonical words")
    header = ntp05_header(context)
    blocks = [[0] * 15 for _ in range(NTP05_SPONGE_BLOCKS)]
    for lane in range(15):
        blocks[0][lane] = header[lane]
        blocks[1][lane] = header[15 + lane]
        blocks[2][lane] = header[30 + lane]
    blocks[3][14] = header[45]
    for limb, value in enumerate(coordinate_limbs(words[0])):
        blocks[3][limb] = limb_field(value)
    for index in range(21):
        block = 4 + index
        for coordinate in range(3):
            word = words[1 + index * 3 + coordinate]
            for limb, value in enumerate(coordinate_limbs(word)):
                blocks[block][coordinate * 4 + limb] = limb_field(value)
    return tuple(tuple(row) for row in blocks)


def ntp05_commitment_words(vector: Sequence[float], context: Ntp05Context) -> Tuple[int, ...]:
    words = canonical_words(vector)
    blocks = ntp05_absorb_blocks(words, context)
    state = [0] * NTP05_POSEIDON2_WIDTH
    for block in blocks:
        for lane in range(15):
            state[lane] = (state[lane] + block[lane]) % BABYBEAR_PRIME
        state = poseidon2_permute(state)
    return tuple(state[:8])


def ntp05_commitment(vector: Sequence[float], context: Ntp05Context) -> bytes:
    """Return the 32-byte little-endian commitment for the 64 canonical coordinates."""
    return b"".join(struct.pack("<I", word) for word in ntp05_commitment_words(vector, context))


def commitment_hex(vector: Sequence[float], context: Ntp05Context) -> str:
    return ntp05_commitment(vector, context).hex()


def parse_frame_header(frame: bytes) -> Ntp05FrameHeader:
    """Validate the bounded v0.5 frame layout and return its public fields.

    This validates framing, commitments, and canonical word encodings. It does not verify the
    STARK proof or AEAD tag; those are performed by the Rust verifier.
    """
    if len(frame) < NTP05_FRAME_OVERHEAD:
        raise ValueError(f"NTP v0.5 frame too short: {len(frame)} bytes")
    if frame[:4] != NTP2_MAGIC:
        raise ValueError("Invalid NTP magic bytes")
    version = frame[4]
    if version != NTP05_WIRE_VERSION:
        raise ValueError(f"Unsupported NTP v0.5 wire version 0x{version:02x}")
    flags = frame[5]
    if flags & FLAG_RESERVED_MASK:
        raise ValueError(f"NTP v0.5 reserved flag bits non-zero: 0x{flags:02x}")
    if not (flags & FLAG_MERA_16X):
        raise ValueError("NTP v0.5 missing required FLAG_MERA_16X (0x04)")
    if flags != NTP05_FLAGS:
        raise ValueError(
            f"NTP v0.5 flags mismatch: got 0x{flags:02x}, expected 0x{NTP05_FLAGS:02x}"
        )
    session_id, boundary_dim, bulk_ir_dim, epoch_seq, basis_id = struct.unpack_from(
        "<HHHQ Q".replace(" ", ""), frame, 6
    )
    if (boundary_dim, bulk_ir_dim) != (64, 4):
        raise ValueError(f"NTP v0.5 dimension mismatch ({boundary_dim}, {bulk_ir_dim})")
    epoch = (epoch_seq >> 48) & 0xFFFF
    seq = epoch_seq & _SEQ48_MASK
    if seq == 0:
        raise ValueError("NTP v0.5 seq=0 is invalid")
    commitment = struct.unpack_from("<8I", frame, 28)
    if any(word >= BABYBEAR_PRIME for word in commitment):
        raise ValueError("NTP v0.5 commitment word is not canonical BabyBear")
    proof_len = struct.unpack_from("<I", frame, 60)[0]
    if proof_len == 0:
        raise ValueError("NTP v0.5 proof is empty")
    if proof_len > NTP05_MAX_PROOF_BYTES:
        raise ValueError(
            f"v0.5 proof length {proof_len} exceeds the {NTP05_MAX_PROOF_BYTES}-byte cap"
        )
    expected_len = NTP05_FRAME_HEADER_LEN + proof_len + NTP05_TRAILER_LEN
    if len(frame) != expected_len:
        raise ValueError(
            f"NTP v0.5 frame length {len(frame)} != {expected_len} for proof_len {proof_len}"
        )
    aad_end = NTP05_FRAME_HEADER_LEN + proof_len
    return Ntp05FrameHeader(
        version=version,
        flags=flags,
        context=Ntp05Context(session_id, basis_id, epoch, seq),
        epoch_seq=epoch_seq,
        commitment=commitment,
        proof_len=proof_len,
        proof=bytes(frame[NTP05_FRAME_HEADER_LEN:aad_end]),
        ciphertext=bytes(frame[aad_end:aad_end + 16]),
        tag=bytes(frame[aad_end + 16:aad_end + 32]),
    )


def build_frame_prefix(
    context: Ntp05Context,
    commitment: Sequence[int],
    proof: bytes,
) -> bytes:
    """Build the authenticated v0.5 prefix (header + proof) for a frame."""
    if len(commitment) != 8:
        raise ValueError("commitment must have 8 words")
    if any(not (0 <= word < BABYBEAR_PRIME) for word in commitment):
        raise ValueError("commitment words must be canonical BabyBear")
    if not proof:
        raise ValueError("v0.5 proof is empty")
    if len(proof) > NTP05_MAX_PROOF_BYTES:
        raise ValueError(
            f"v0.5 proof is {len(proof)} bytes, exceeding the {NTP05_MAX_PROOF_BYTES}-byte cap"
        )
    if not (0 <= context.session_id <= 0xFFFF) or not (0 <= context.epoch <= 0xFFFF):
        raise ValueError("session_id/epoch out of u16 range")
    if not (0 <= context.basis_id <= MASK64) or not (0 <= context.seq <= _SEQ48_MASK):
        raise ValueError("basis_id/seq out of range")
    if context.seq == 0:
        raise ValueError("seq=0 is invalid")
    epoch_seq = ((context.epoch & 0xFFFF) << 48) | context.seq
    header = (
        bytes(NTP2_MAGIC)
        + bytes([NTP05_WIRE_VERSION, NTP05_FLAGS])
        + struct.pack("<HHHQ", context.session_id, 64, 4, epoch_seq)
        + struct.pack("<Q", context.basis_id)
        + struct.pack("<8I", *(int(word) & 0xFFFFFFFF for word in commitment))
        + struct.pack("<I", len(proof))
    )
    assert len(header) == NTP05_FRAME_HEADER_LEN
    return header + proof

def _make_nonce(iv12: bytes, epoch_seq: int) -> bytes:
    seq_b = struct.pack("<Q", epoch_seq & MASK64)
    return iv12[:4] + bytes(a ^ b for a, b in zip(iv12[4:], seq_b))


def pack_v05_frame(session, vector: Sequence[float], proof: bytes) -> bytes:
    """Build an AEAD-protected v0.5 frame using an Ntp04Session's directional keys.

    The STARK proof is supplied by the caller (Python cannot generate one); this helper computes
    the canonical commitment and MERA payload, seals the frame, and advances `session.send_seq`
    only after sealing succeeds.
    """
    if not isinstance(proof, (bytes, bytearray)) or len(proof) == 0:
        raise ValueError("v0.5 proof is empty")
    proof = bytes(proof)
    if len(proof) > NTP05_MAX_PROOF_BYTES:
        raise ValueError(
            f"v0.5 proof is {len(proof)} bytes, exceeding the {NTP05_MAX_PROOF_BYTES}-byte cap"
        )
    if session.send_seq >= _SEQ48_MASK:
        raise ValueError("NTP v0.5 send_seq exhausted for epoch; call rotate()")
    if not hasattr(session, "_send_keys"):
        raise TypeError("session must be an Ntp04Session-like object with directional keys")
    next_seq = session.send_seq + 1
    context = Ntp05Context(session.session_id, session.basis_id, session.epoch, next_seq)
    words = canonical_words(vector)
    commitment = ntp05_commitment_words(vector, context)
    prefix = build_frame_prefix(context, commitment, proof)
    bulk_ir, _ = mera_isometric_compress_16x(list(vector))
    pt = struct.pack("<4f", *[float(v) for v in bulk_ir[:4]])
    floats = struct.unpack("<4f", pt)
    if any(not math.isfinite(v) for v in floats):
        raise ValueError("v0.5 MERA compression produced non-finite value")
    epoch_seq = ((session.epoch & 0xFFFF) << 48) | next_seq
    aead_key, nonce_iv, _ = session._send_keys
    ct, tag = chacha20_poly1305_seal(
        aead_key, _make_nonce(nonce_iv, epoch_seq), prefix, pt
    )
    session.send_seq = next_seq
    del words
    return prefix + ct + tag


def verify_v05_frame(session, frame: bytes, verify_proof) -> Ntp05UnpackedFrame:
    """Parse, AEAD-open, and verify a v0.5 frame using a caller-provided proof callback.

    `verify_proof(commitment_tuple, context, proof_bytes)` must return truthy or raise. It runs
    before replay-window mutation; failure (or AEAD/header/finiteness failure) leaves session
    state unchanged. This lets the pure-Python stdlib path validate framing/AEAD/commitment while
    the STARK verifier can be supplied by Rust or another backend.
    """
    if not callable(verify_proof):
        raise TypeError("verify_proof callback is required for NTP v0.5")
    header = parse_frame_header(frame)
    if header.context.session_id != session.session_id:
        raise ValueError(
            f"NTP v0.5 session_id mismatch: got {header.context.session_id}, expected {session.session_id}"
        )
    if header.context.epoch != session.epoch:
        raise ValueError(
            f"NTP v0.5 epoch mismatch: got {header.context.epoch}, active {session.epoch}"
        )
    if header.context.basis_id != session.basis_id:
        raise ValueError("NTP v0.5 basis_id mismatch")
    aad_end = NTP05_FRAME_HEADER_LEN + header.proof_len
    aead_key, nonce_iv, _ = session._recv_keys
    pt = chacha20_poly1305_open(
        aead_key,
        _make_nonce(nonce_iv, header.epoch_seq),
        frame[:aad_end],
        header.ciphertext,
        header.tag,
    )
    floats = struct.unpack("<4f", pt)
    if any(not math.isfinite(v) for v in floats):
        raise ValueError("NTP v0.5 decrypted non-finite payload float")
    if not verify_proof(header.commitment, header.context, header.proof):
        raise ValueError("NTP v0.5 proof verification failed")
    session.recv_window.check_fresh(header.context.seq)
    session.recv_window.accept(header.context.seq)
    return Ntp05UnpackedFrame(
        version=header.version,
        flags=header.flags,
        context=header.context,
        commitment=header.commitment,
        bulk_ir_state=(floats[0], floats[1], floats[2], floats[3]),
    )
