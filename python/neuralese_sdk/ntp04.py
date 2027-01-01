"""Independent pure-Python stdlib implementation of NTP Frame v0.4 (`76` bytes, wire version `0x05`):

- Ephemeral RFC 7748 `X25519` session handshake with transcript binding & optional PSK auth
- Domain-separated bidirectional `ChaCha20-Poly1305` AEAD keys (`C2S` vs `S2C`, prevents reflection)
- Forward-ratcheting `epoch` key rotation (`epoch_u16 << 48 | seq_48`)
- Optional atomic disk-persisted sender counter / replay window state
- Zero Rust subprocess calls, Python standard library only.
"""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import math
import os
import struct
from pathlib import Path
from typing import Optional, Sequence, Tuple

from .ntp02 import DEFAULT_BASIS_DESCRIPTOR, Ntp02ReplayWindow, compute_basis_id
from .ntp03 import chacha20_poly1305_open, chacha20_poly1305_seal, hkdf_expand_sha256, hkdf_extract_sha256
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
from .x25519 import x25519_diffie_hellman, x25519_public_key

NTP04_WIRE_VERSION = 0x05
NTP04_FRAME_LEN = 76
_SEQ48_MASK = (1 << 48) - 1


@dataclasses.dataclass(frozen=True)
class HandshakeTranscript:
    basis_id: int
    c_pub: bytes
    s_pub: bytes
    c_nonce: bytes
    s_nonce: bytes
    auth_mode: int
    transcript_hash: bytes
    session_id: int
    s_confirm: bytes
    c_confirm: bytes


@dataclasses.dataclass(frozen=True)
class Ntp04UnpackedFrame:
    version: int
    flags: int
    session_id: int
    epoch: int
    seq: int
    basis_id: int
    phase_commit: int
    claimed_10layer_mask: int
    chsh_x10000: int
    heyting_triples: int
    bulk_ir_state: Tuple[float, float, float, float]


def compute_transcript_hash(
    basis_id: int,
    c_pub: bytes,
    s_pub: bytes,
    c_nonce: bytes,
    s_nonce: bytes,
    auth_mode: int,
) -> bytes:
    return hashlib.sha256(
        b"NTPv0.4-X25519-Handshake-v1"
        + struct.pack("<Q", basis_id & MASK64)
        + c_pub
        + s_pub
        + c_nonce
        + s_nonce
        + bytes([auth_mode & 0xFF])
    ).digest()


def _derive_dir_keys(epoch_secret: bytes, direction: str) -> Tuple[bytes, bytes, bytes]:
    assert direction in ("C2S", "S2C")
    return (
        hkdf_expand_sha256(epoch_secret, f"NTPv0.4-AEAD-Key-{direction}".encode(), 32),
        hkdf_expand_sha256(epoch_secret, f"NTPv0.4-AEAD-IV12-{direction}".encode(), 12),
        hkdf_expand_sha256(epoch_secret, f"NTPv0.4-Commit-{direction}".encode(), 32),
    )


def _make_nonce(iv12: bytes, epoch_seq: int) -> bytes:
    seq_b = struct.pack("<Q", epoch_seq & MASK64)
    return iv12[:4] + bytes(a ^ b for a, b in zip(iv12[4:], seq_b))


def _phase_commit(vec64: Sequence[float], commit_key: bytes) -> int:
    re_acc = im_acc = 0.0
    n = float(max(1, len(vec64)))
    for k, v in enumerate(vec64):
        ang = float(k) * 2.0 * math.pi / n
        re_acc += v * math.cos(ang)
        im_acc += v * math.sin(ang)
    phase_q = int((math.atan2(im_acc, re_acc) + math.pi) * 1_000_000.0) & MASK64
    norm_q = int(math.sqrt(sum(x * x for x in vec64)) * 1_000_000.0) & MASK64
    return struct.unpack("<Q", hmac.new(commit_key, struct.pack("<QQ", phase_q, norm_q), hashlib.sha256).digest()[:8])[0]


def load_psk_from_env() -> bytes:
    val = os.environ.get("NEURALESE_PSK_HEX", "").strip()
    return bytes.fromhex(val) if val else b""


class Ntp04Session:
    def __init__(
        self,
        role: str,
        session_id: int,
        basis_id: int,
        auth_mode: int,
        epoch_secret: bytes,
    ) -> None:
        if role not in ("client", "server"):
            raise ValueError(f"role must be 'client' or 'server', got {role!r}")
        self.role = role
        self.session_id = session_id
        self.basis_id = basis_id
        self.auth_mode = auth_mode
        self.epoch = 0
        self.send_seq = 0
        self.recv_window = Ntp02ReplayWindow()
        self._epoch_secret = epoch_secret
        s_dir, r_dir = ("C2S", "S2C") if role == "client" else ("S2C", "C2S")
        self._send_keys = _derive_dir_keys(epoch_secret, s_dir)
        self._recv_keys = _derive_dir_keys(epoch_secret, r_dir)

    @classmethod
    def from_handshake(
        cls,
        role: str,
        my_priv: bytes,
        peer_pub: bytes,
        c_nonce: bytes,
        s_nonce: bytes,
        basis_descriptor: bytes = DEFAULT_BASIS_DESCRIPTOR,
        psk: bytes = b"",
    ) -> Tuple["Ntp04Session", HandshakeTranscript]:
        if role not in ("client", "server"):
            raise ValueError(f"role must be 'client' or 'server', got {role!r}")
        my_pub = x25519_public_key(my_priv)
        c_pub, s_pub = (my_pub, peer_pub) if role == "client" else (peer_pub, my_pub)
        dh = x25519_diffie_hellman(my_priv, peer_pub)
        basis_id = compute_basis_id(basis_descriptor)
        auth_mode = 0x01 if psk else 0x00
        th = compute_transcript_hash(basis_id, c_pub, s_pub, c_nonce, s_nonce, auth_mode)
        master = hkdf_extract_sha256(th, dh + psk)
        sid = struct.unpack("<H", hkdf_expand_sha256(master, b"NTPv0.4-SessionID", 2))[0]
        c_confirm = hmac.new(hkdf_expand_sha256(master, b"NTPv0.4-Confirm-C2S", 32), th, hashlib.sha256).digest()
        s_confirm = hmac.new(hkdf_expand_sha256(master, b"NTPv0.4-Confirm-S2C", 32), th, hashlib.sha256).digest()
        ep0 = hkdf_expand_sha256(master, b"NTPv0.4-Epoch-0", 32)
        tr = HandshakeTranscript(
            basis_id=basis_id, c_pub=c_pub, s_pub=s_pub, c_nonce=c_nonce, s_nonce=s_nonce,
            auth_mode=auth_mode, transcript_hash=th, session_id=sid, s_confirm=s_confirm, c_confirm=c_confirm,
        )
        return cls(role, sid, basis_id, auth_mode, ep0), tr

    @staticmethod
    def verify_peer_confirm(expected: bytes, received: bytes) -> None:
        if not hmac.compare_digest(expected, received):
            raise ValueError("NTP v0.4 handshake peer confirmation HMAC failed")

    def rotate(self) -> int:
        if self.epoch >= 0xFFFF:
            raise ValueError("NTP v0.4 epoch exhausted; run a fresh X25519 handshake")
        nxt = self.epoch + 1
        self._epoch_secret = hkdf_expand_sha256(
            self._epoch_secret, b"NTPv0.4-Epoch-Rotate" + struct.pack("<I", nxt), 32
        )
        s_dir, r_dir = ("C2S", "S2C") if self.role == "client" else ("S2C", "C2S")
        self._send_keys = _derive_dir_keys(self._epoch_secret, s_dir)
        self._recv_keys = _derive_dir_keys(self._epoch_secret, r_dir)
        self.epoch = nxt
        self.send_seq = 0
        self.recv_window = Ntp02ReplayWindow()
        return nxt

    def pack_frame(self, raw_thought: Sequence[float]) -> bytes:
        if self.send_seq >= _SEQ48_MASK:
            raise ValueError("NTP v0.4 send_seq exhausted for epoch; call rotate()")
        for idx, val in enumerate(raw_thought[:64]):
            if not math.isfinite(float(val)):
                raise ValueError(f"NTP v0.4 non-finite input value at index {idx}")
        next_seq = self.send_seq + 1
        epoch_seq = ((self.epoch & 0xFFFF) << 48) | next_seq
        padded = [float(raw_thought[i]) if i < len(raw_thought) else 0.0 for i in range(64)]
        sanitized = sspj_sanitize_vector(padded, r_cut=32, sigma_perp=0.02, seed=20261216)
        bulk_ir, _ = mera_isometric_compress_16x(sanitized)
        flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY
        witness = SENDER_CLAIMED_WITNESS
        aead_key, nonce_iv, commit_key = self._send_keys
        aad = struct.pack(
            "<4sBBHHHQQQQ",
            NTP2_MAGIC, NTP04_WIRE_VERSION, flags, self.session_id, 64, 4,
            epoch_seq, self.basis_id, _phase_commit(sanitized, commit_key), witness,
        )
        pt = struct.pack("<4f", *[float(v) for v in bulk_ir[:4]])
        ct, tag = chacha20_poly1305_seal(aead_key, _make_nonce(nonce_iv, epoch_seq), aad, pt)
        self.send_seq = next_seq
        return aad + ct + tag

    def verify_and_unpack(self, frame: bytes) -> Ntp04UnpackedFrame:
        if len(frame) != NTP04_FRAME_LEN:
            raise ValueError(f"NTP v0.4 frame length {len(frame)} != 76 bytes")
        if frame[0:4] != NTP2_MAGIC:
            raise ValueError("Invalid NTP magic bytes")
        version, flags = frame[4], frame[5]
        if version != NTP04_WIRE_VERSION:
            raise ValueError(f"Unsupported NTP v0.4 wire version 0x{version:02x}")
        if flags & FLAG_RESERVED_MASK:
            raise ValueError(f"NTP v0.4 reserved flag bits non-zero: 0x{flags:02x}")
        if not flags & FLAG_MERA_16X:
            raise ValueError("NTP v0.4 missing required FLAG_MERA_16X (0x04)")
        sid, bdim, irdim, epoch_seq, basis_id, phase_commit, witness = struct.unpack("<HHHQQQQ", frame[6:44])
        if sid != self.session_id:
            raise ValueError(f"NTP v0.4 session_id mismatch: got {sid}, expected {self.session_id}")
        if (bdim, irdim) != (64, 4):
            raise ValueError(f"NTP v0.4 dimension mismatch: {(bdim, irdim)}")
        epoch, seq = (epoch_seq >> 48) & 0xFFFF, epoch_seq & _SEQ48_MASK
        if epoch != self.epoch:
            raise ValueError(f"NTP v0.4 epoch mismatch: got {epoch}, active {self.epoch}")
        if seq == 0:
            raise ValueError("NTP v0.4 seq=0 is invalid")
        if basis_id != self.basis_id:
            raise ValueError("NTP v0.4 basis_id mismatch")
        aead_key, nonce_iv, _ = self._recv_keys
        pt = chacha20_poly1305_open(aead_key, _make_nonce(nonce_iv, epoch_seq), frame[0:44], frame[44:60], frame[60:76])
        self.recv_window.check_fresh(seq)
        if witness & 0xFFFF00000000FC00:
            raise ValueError("NTP v0.4 reserved witness bits non-zero")
        mask10, chsh, heyting = witness & 0x03FF, (witness >> 16) & 0xFFFF, (witness >> 32) & 0xFFFF
        if mask10 != 0x03FF or chsh > 20000 or heyting != 729:
            raise ValueError("NTP v0.4 sender-claimed witness compatibility policy violation (not remote attestation)")
        floats = struct.unpack("<4f", pt)
        for idx, val in enumerate(floats):
            if not math.isfinite(val):
                raise ValueError(f"NTP v0.4 decrypted non-finite payload float at index {idx}")
        self.recv_window.accept(seq)
        return Ntp04UnpackedFrame(
            version=version, flags=flags, session_id=sid, epoch=epoch, seq=seq, basis_id=basis_id,
            phase_commit=phase_commit, claimed_10layer_mask=mask10, chsh_x10000=chsh,
            heyting_triples=heyting, bulk_ir_state=(floats[0], floats[1], floats[2], floats[3]),
        )

    def _counter_state_mac(self, data: dict) -> bytes:
        payload = (
            f"session_id={int(data['session_id'])}\nepoch={int(data['epoch'])}\n"
            f"send_seq={int(data['send_seq'])}\nrecv_highest={int(data['recv_highest'])}\n"
            f"recv_bitmap={int(data['recv_bitmap'])}\nrecv_init={bool(data['recv_init'])}\n"
        )
        key = hkdf_expand_sha256(self._epoch_secret, b"NTPv0.4-CounterState-MAC-v1", 32)
        return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).digest()

    def save_counter_state(self, path: Path) -> None:
        data = {
            "session_id": self.session_id, "epoch": self.epoch, "send_seq": self.send_seq,
            "recv_highest": self.recv_window.highest_seq, "recv_bitmap": self.recv_window.bitmap,
            "recv_init": self.recv_window.initialized,
        }
        data["mac_hex"] = self._counter_state_mac(data).hex()
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data) + "\n", encoding="utf-8")
        os.replace(tmp, path)

    def load_counter_state(self, path: Path) -> None:
        data = json.loads(path.read_text(encoding="utf-8"))
        if int(data["session_id"]) != self.session_id or int(data["epoch"]) != self.epoch:
            raise ValueError("State mismatch: session_id or epoch differs")
        mac_hex = data.get("mac_hex")
        if not isinstance(mac_hex, str):
            raise ValueError("counter state missing mac_hex")
        try:
            received_mac = bytes.fromhex(mac_hex)
        except ValueError as exc:
            raise ValueError("counter state malformed mac_hex") from exc
        if len(received_mac) != 32 or not hmac.compare_digest(received_mac, self._counter_state_mac(data)):
            raise ValueError("counter state MAC verification failed")
        self.send_seq = max(self.send_seq, int(data["send_seq"]))
        self.recv_window.highest_seq = int(data["recv_highest"])
        self.recv_window.bitmap = int(data["recv_bitmap"])
        self.recv_window.initialized = bool(data["recv_init"])
