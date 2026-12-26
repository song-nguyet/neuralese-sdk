"""Independent pure-Python stdlib implementation of NTP Frame v0.3 (`76` bytes, wire version `0x04`):

- RFC 8439 `ChaCha20-Poly1305` AEAD: the 16-byte MERA payload is **encrypted**; the 44-byte header is
  authenticated as AAD; the 16-byte Poly1305 tag replaces the v0.2 HMAC tag.
- RFC 5869 `HKDF-SHA-256` derives domain-separated AEAD key, 96-bit IV and phase-commit key, salted
  with `kid || basis_id`.
- TLS 1.3-style per-frame nonce `IV XOR (0^32 || seq_nonce_le64)` + 64-packet sliding anti-replay window.

This module deliberately does not call the Rust implementation and uses only the Python standard
library, so the two can be compared byte-for-byte.
"""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
import math
import struct
from typing import Optional, Sequence, Tuple

from .ntp02 import DEFAULT_BASIS_DESCRIPTOR, Ntp02ReplayWindow, compute_basis_id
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

NTP03_WIRE_VERSION = 0x04
NTP03_FRAME_LEN = 76
DEFAULT_NTP03_KEY_ID = 1
DEFAULT_NTP03_IKM32 = b"Neuralese-NTPv0.3-AEADKey-202612"

_M32 = 0xFFFFFFFF
_P1305 = (1 << 130) - 5


# ----------------------------------------------------------------------------- HKDF (RFC 5869)
def hkdf_extract_sha256(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()


def hkdf_expand_sha256(prk: bytes, info: bytes, length: int) -> bytes:
    if length > 255 * 32:
        raise ValueError("HKDF-SHA-256 length too large")
    okm, prev, counter = b"", b"", 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        okm += prev
        counter += 1
    return okm[:length]


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand_sha256(hkdf_extract_sha256(salt, ikm), info, length)


# ----------------------------------------------------------------------------- ChaCha20 (RFC 8439 §2.3)
def _rotl32(v: int, c: int) -> int:
    return ((v << c) & _M32) | (v >> (32 - c))


def _qr(s: list, a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & _M32; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M32; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _M32; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M32; s[b] = _rotl32(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 needs a 32-byte key and 12-byte nonce")
    init = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    init += list(struct.unpack("<8I", key))
    init += [counter & _M32]
    init += list(struct.unpack("<3I", nonce))
    w = list(init)
    for _ in range(10):
        _qr(w, 0, 4, 8, 12); _qr(w, 1, 5, 9, 13); _qr(w, 2, 6, 10, 14); _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15); _qr(w, 1, 6, 11, 12); _qr(w, 2, 7, 8, 13); _qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + init[i]) & _M32 for i in range(16)])


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for blk in range(0, len(data), 64):
        ks = chacha20_block(key, counter + blk // 64, nonce)
        chunk = data[blk : blk + 64]
        out += bytes(x ^ y for x, y in zip(chunk, ks))
    return bytes(out)


# ----------------------------------------------------------------------------- Poly1305 (RFC 8439 §2.5)
def poly1305_mac(otk: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(otk[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(otk[16:32], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i : i + 16] + b"\x01", "little")
        acc = ((acc + n) * r) % _P1305
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _aead_tag(key: bytes, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    pad = lambda b: b + b"\x00" * ((16 - len(b) % 16) % 16)  # noqa: E731
    mac_data = pad(aad) + pad(ct) + struct.pack("<QQ", len(aad), len(ct))
    return poly1305_mac(otk, mac_data)


def chacha20_poly1305_seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> Tuple[bytes, bytes]:
    ct = chacha20_xor(key, 1, nonce, plaintext)
    return ct, _aead_tag(key, nonce, aad, ct)


def chacha20_poly1305_open(key: bytes, nonce: bytes, aad: bytes, ct: bytes, tag: bytes) -> bytes:
    if not hmac.compare_digest(_aead_tag(key, nonce, aad, ct), tag):
        raise ValueError("NTP v0.3 ChaCha20-Poly1305 AEAD tag authentication failed")
    return chacha20_xor(key, 1, nonce, ct)


# ----------------------------------------------------------------------------- NTP v0.3 framing
@dataclasses.dataclass(frozen=True)
class Ntp03DerivedKeys:
    aead_key: bytes
    nonce_iv: bytes
    commit_key: bytes


def derive_ntp03_subkeys(ikm: bytes, kid: int, basis_id: int) -> Ntp03DerivedKeys:
    prk = hkdf_extract_sha256(struct.pack("<HQ", kid & 0xFFFF, basis_id & MASK64), ikm)
    return Ntp03DerivedKeys(
        aead_key=hkdf_expand_sha256(prk, b"NTPv0.3-ChaCha20Poly1305-Key", 32),
        nonce_iv=hkdf_expand_sha256(prk, b"NTPv0.3-ChaCha20Poly1305-IV12", 12),
        commit_key=hkdf_expand_sha256(prk, b"NTPv0.3-PhaseCommit-HMAC", 32),
    )


def make_ntp03_nonce(nonce_iv: bytes, seq_nonce: int) -> bytes:
    seq = struct.pack("<Q", seq_nonce & MASK64)
    return nonce_iv[:4] + bytes(a ^ b for a, b in zip(nonce_iv[4:], seq))


def _phase_commit(vec64: Sequence[float], commit_key: bytes) -> int:
    re_acc = im_acc = 0.0
    n = float(max(1, len(vec64)))
    for k, v in enumerate(vec64):
        ang = float(k) * 2.0 * math.pi / n
        re_acc += v * math.cos(ang)
        im_acc += v * math.sin(ang)
    phase_q = int((math.atan2(im_acc, re_acc) + math.pi) * 1_000_000.0) & MASK64
    norm_q = int(math.sqrt(sum(x * x for x in vec64)) * 1_000_000.0) & MASK64
    mac = hmac.new(commit_key, struct.pack("<QQ", phase_q, norm_q), hashlib.sha256).digest()
    return struct.unpack("<Q", mac[:8])[0]


@dataclasses.dataclass(frozen=True)
class Ntp03UnpackedFrame:
    version: int
    flags: int
    kid: int
    seq_nonce: int
    basis_id: int
    phase_commit: int
    claimed_10layer_mask: int
    chsh_x10000: int
    heyting_triples: int
    bulk_ir_state: Tuple[float, float, float, float]


def ntp03_pack_frame(
    raw_thought: Sequence[float],
    ikm: bytes = DEFAULT_NTP03_IKM32,
    kid: int = DEFAULT_NTP03_KEY_ID,
    seq_nonce: int = 1,
    basis_descriptor: bytes = DEFAULT_BASIS_DESCRIPTOR,
) -> bytes:
    if seq_nonce <= 0:
        raise ValueError("NTP v0.3 seq_nonce must be >= 1")
    for idx, val in enumerate(raw_thought[:64]):
        if not math.isfinite(float(val)):
            raise ValueError(f"NTP v0.3 non-finite input value at index {idx}")
    padded = [float(raw_thought[i]) if i < len(raw_thought) else 0.0 for i in range(64)]
    sanitized = sspj_sanitize_vector(padded, r_cut=32, sigma_perp=0.02, seed=20261216)
    bulk_ir, _ = mera_isometric_compress_16x(sanitized)
    basis_id = compute_basis_id(basis_descriptor)
    keys = derive_ntp03_subkeys(ikm, kid, basis_id)
    flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY
    witness = SENDER_CLAIMED_WITNESS
    aad = struct.pack(
        "<4sBBHHHQQQQ",
        NTP2_MAGIC, NTP03_WIRE_VERSION, flags, kid & 0xFFFF, 64, 4,
        seq_nonce & MASK64, basis_id, _phase_commit(sanitized, keys.commit_key), witness,
    )
    pt = struct.pack("<4f", *[float(v) for v in bulk_ir[:4]])
    ct, tag = chacha20_poly1305_seal(keys.aead_key, make_ntp03_nonce(keys.nonce_iv, seq_nonce), aad, pt)
    return aad + ct + tag


def ntp03_verify_and_unpack(
    frame: bytes,
    expected_kid: int = DEFAULT_NTP03_KEY_ID,
    ikm: bytes = DEFAULT_NTP03_IKM32,
    expected_basis_descriptor: bytes = DEFAULT_BASIS_DESCRIPTOR,
    replay_window: Optional[Ntp02ReplayWindow] = None,
) -> Ntp03UnpackedFrame:
    if len(frame) != NTP03_FRAME_LEN:
        raise ValueError(f"NTP v0.3 frame length {len(frame)} != 76 bytes")
    if frame[0:4] != NTP2_MAGIC:
        raise ValueError("Invalid NTP magic bytes")
    version, flags = frame[4], frame[5]
    if version != NTP03_WIRE_VERSION:
        raise ValueError(f"Unsupported NTP v0.3 wire version 0x{version:02x}")
    if flags & FLAG_RESERVED_MASK:
        raise ValueError(f"NTP v0.3 reserved flag bits non-zero: 0x{flags:02x}")
    if not flags & FLAG_MERA_16X:
        raise ValueError("NTP v0.3 missing required FLAG_MERA_16X (0x04)")
    kid, bdim, irdim, seq_nonce, basis_id, phase_commit, witness = struct.unpack("<HHHQQQQ", frame[6:44])
    if kid != expected_kid:
        raise ValueError(f"NTP v0.3 unknown/mismatched kid={kid} (expected {expected_kid})")
    if (bdim, irdim) != (64, 4):
        raise ValueError(f"NTP v0.3 dimension mismatch: {(bdim, irdim)}")
    if seq_nonce == 0:
        raise ValueError("NTP v0.3 seq_nonce=0 is invalid")
    expected_basis = compute_basis_id(expected_basis_descriptor)
    if basis_id != expected_basis:
        raise ValueError(f"NTP v0.3 subspace basis_id mismatch: got 0x{basis_id:016x}")
    keys = derive_ntp03_subkeys(ikm, kid, basis_id)
    pt = chacha20_poly1305_open(
        keys.aead_key, make_ntp03_nonce(keys.nonce_iv, seq_nonce), frame[0:44], frame[44:60], frame[60:76]
    )
    if replay_window is not None:
        replay_window.check_fresh(seq_nonce)
    if witness & 0xFFFF00000000FC00:
        raise ValueError("NTP v0.3 reserved witness bits non-zero")
    mask10, chsh, heyting = witness & 0x03FF, (witness >> 16) & 0xFFFF, (witness >> 32) & 0xFFFF
    if mask10 != 0x03FF or chsh > 20000 or heyting != 729:
        raise ValueError("NTP v0.3 sender-claimed witness compatibility policy violation (not remote attestation)")
    floats = struct.unpack("<4f", pt)
    for idx, val in enumerate(floats):
        if not math.isfinite(val):
            raise ValueError(f"NTP v0.3 decrypted non-finite payload float at index {idx}")
    if replay_window is not None:
        replay_window.accept(seq_nonce)
    return Ntp03UnpackedFrame(
        version=version, flags=flags, kid=kid, seq_nonce=seq_nonce, basis_id=basis_id,
        phase_commit=phase_commit, claimed_10layer_mask=mask10, chsh_x10000=chsh,
        heyting_triples=heyting, bulk_ir_state=(floats[0], floats[1], floats[2], floats[3]),
    )


def _self_test_rfc_vectors() -> None:
    """RFC 5869 A.1, RFC 8439 §2.5.2 and §2.8.2 known-answer tests."""
    okm = hkdf_sha256(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    tag = poly1305_mac(bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"), b"Cryptographic Forum Research Group")
    assert tag.hex() == "a8061dc1305136c6c22b8baf0c0127a9"
    key = bytes(range(0x80, 0xA0))
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    ct, tg = chacha20_poly1305_seal(key, nonce, aad, pt)
    assert tg.hex() == "1ae10b594f09e26a7e902ecbd0600691", tg.hex()
    assert ct.hex().startswith("d31a8d34648e60db7b86afbc53ef7ec2")
    assert chacha20_poly1305_open(key, nonce, aad, ct, tg) == pt


if __name__ == "__main__":
    _self_test_rfc_vectors()
    f = ntp03_pack_frame([math.cos(0.23 * i) for i in range(64)])
    print(f.hex())
