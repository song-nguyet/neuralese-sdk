"""Independent pure-Python implementation of NTP frame v0.1 (`NTP/2` 52-byte latent packet)
and `Ntp2ProxyClient` for No-Cloud LAN Relay & SSPJ Firewall Proxy (`:17890`).

Uses only the Python standard library (`dataclasses`, `hmac`, `json`, `math`, `struct`, `urllib.request`).
Conforms byte-for-byte to `NTP.md` §2–§8 without calling any Rust binary.
"""
from __future__ import annotations

import dataclasses
import hmac
import json
import math
import struct
import urllib.request
from typing import Any, Dict, List, Sequence, Tuple

NTP2_MAGIC = b"NTP2"
NTP2_VERSION = 0x02
NTP2_FRAME_LEN = 52
DEFAULT_NTP2_KEY = 0x20261216CAFEBEEF
# Fixed compatibility witness: sender-claimed 10-layer/CHSH/Heyting bits, authenticated by the
# frame tag only. It is not proof that the sender executed the claimed layers.
SENDER_CLAIMED_WITNESS = 0x03FF | (14142 << 16) | (729 << 32)

FLAG_SSPJ = 0x01
FLAG_LINDBLAD = 0x02
FLAG_MERA_16X = 0x04
FLAG_TOPOS_SHEAF = 0x08
FLAG_SPLIT_PRIVACY = 0x10
FLAG_RESERVED_MASK = 0xE0

MASK64 = 0xFFFFFFFFFFFFFFFF


@dataclasses.dataclass(frozen=True)
class Ntp2UnpackedFrame:
    version: int
    flags: int
    boundary_dim: int
    bulk_ir_dim: int
    zk_phase_tag: int
    claimed_10layer_mask: int
    chsh_x10000: int
    heyting_triples: int
    bulk_ir_state: Tuple[float, float, float, float]


class SplitMix64:
    """Bit-exact 64-bit SplitMix64 PRNG + Box-Muller Gaussian matching the Rust SSPJ thermal floor."""

    def __init__(self, seed: int) -> None:
        self.state = seed & MASK64

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    def next_f64(self) -> float:
        return float(self.next_u64() >> 11) * (1.0 / float(1 << 53))

    def next_gaussian(self) -> float:
        u1 = max(self.next_f64(), 1e-15)
        u2 = self.next_f64()
        return math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)


def _rotl64(x: int, k: int) -> int:
    x &= MASK64
    return ((x << k) | (x >> (64 - k))) & MASK64


def keyed_mac64(data: bytes, key: int) -> int:
    """64-bit keyed tag over `data` as specified in `NTP.md` §6."""
    key &= MASK64
    h = key ^ 0x9E3779B97F4A7C15 ^ ((len(data) * 0xBF58476D1CE4E5B9) & MASK64)
    for offset in range(0, len(data), 8):
        chunk = data[offset : offset + 8]
        word = 0
        for i, b in enumerate(chunk):
            word |= (b & 0xFF) << (i * 8)
        h ^= (word * 0x94D049BB133111EB) & MASK64
        h = (_rotl64(h, 29) + 0xD6E8FEB86659FD93) & MASK64
        h ^= h >> 31
    return h & MASK64


def sspj_sanitize_vector(
    h: Sequence[float], r_cut: int = 32, sigma_perp: float = 0.02, seed: int = 20261216
) -> List[float]:
    rng = SplitMix64(seed)
    cut = min(max(0, r_cut), len(h))
    out = [float(x) for x in h]
    for idx in range(cut, len(out)):
        out[idx] = rng.next_gaussian() * sigma_perp
    return out


def mera_isometric_compress_16x(boundary: Sequence[float]) -> Tuple[List[float], float]:
    """4-level periodic Givens + Haar isometric MERA (`64 -> 4`, `16x`) with exact inverse check."""
    n = 64
    cur = [float(boundary[i]) if i < len(boundary) else 0.0 for i in range(n)]
    orig = list(cur)
    theta = 0.42
    c, s = math.cos(theta), math.sin(theta)
    inv_sqrt2 = 1.0 / math.sqrt(2.0)

    details_stack: List[List[float]] = []
    for _ in range(4):
        dis = list(cur)
        for i in range(0, n, 2):
            j = (i + 1) % n
            a, b = cur[i], cur[j]
            dis[i] = c * a - s * b
            dis[j] = s * a + c * b
        coarse = []
        detail = []
        for i in range(0, n, 2):
            coarse.append((dis[i] + dis[i + 1]) * inv_sqrt2)
            detail.append((dis[i] - dis[i + 1]) * inv_sqrt2)
        details_stack.append(detail)
        cur = coarse
        n //= 2

    bulk_ir = list(cur)
    rec = list(cur)
    for detail in reversed(details_stack):
        half = len(rec)
        dis = [0.0] * (half * 2)
        for i in range(half):
            dis[2 * i] = (rec[i] + detail[i]) * inv_sqrt2
            dis[2 * i + 1] = (rec[i] - detail[i]) * inv_sqrt2
        m = half * 2
        prev = list(dis)
        for i in range(0, m, 2):
            j = (i + 1) % m
            u, v = dis[i], dis[j]
            prev[i] = c * u + s * v
            prev[j] = -s * u + c * v
        rec = prev

    recon_err = math.sqrt(sum((a - b) ** 2 for a, b in zip(orig, rec)))
    return bulk_ir, recon_err


def _compute_zk_phase_commitment(vec64: Sequence[float], nonce: int) -> int:
    re_acc = 0.0
    im_acc = 0.0
    length = max(1, len(vec64))
    tau = 2.0 * math.pi
    for k, v in enumerate(vec64):
        ang = float(k) * tau / float(length)
        re_acc += v * math.cos(ang)
        im_acc += v * math.sin(ang)
    phase_q = int((math.atan2(im_acc, re_acc) + math.pi) * 1_000_000.0) & MASK64
    norm_q = int(math.sqrt(sum(x * x for x in vec64)) * 1_000_000.0) & MASK64
    return keyed_mac64(struct.pack("<Q", phase_q), (nonce ^ norm_q) & MASK64)


def ntp2_pack_holographic_frame(raw_thought: Sequence[float], session_key: int = DEFAULT_NTP2_KEY) -> bytes:
    """Packs a 64-D thought into a 52-byte NTP v0.1 (`NTP/2`) binary frame."""
    for idx, val in enumerate(raw_thought[:64]):
        if not math.isfinite(float(val)):
            raise ValueError(f"Non-finite input value at index {idx}: {val!r}")
    padded = [float(raw_thought[i]) if i < len(raw_thought) else 0.0 for i in range(64)]
    sanitized = sspj_sanitize_vector(padded, r_cut=32, sigma_perp=0.02, seed=20261216)
    bulk_ir, _ = mera_isometric_compress_16x(sanitized)
    zk_tag = _compute_zk_phase_commitment(sanitized, (session_key ^ 0x517CC1B727220A95) & MASK64)

    flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY
    witness = SENDER_CLAIMED_WITNESS

    header_and_payload = struct.pack(
        "<4sBBHHHQQ4f",
        NTP2_MAGIC,
        NTP2_VERSION,
        flags,
        64,
        4,
        4,
        zk_tag,
        witness,
        float(bulk_ir[0]),
        float(bulk_ir[1]),
        float(bulk_ir[2]),
        float(bulk_ir[3]),
    )
    mac = keyed_mac64(header_and_payload, session_key)
    return header_and_payload + struct.pack("<Q", mac)


def ntp2_verify_and_unpack(frame: bytes, session_key: int = DEFAULT_NTP2_KEY) -> Ntp2UnpackedFrame:
    """Verifies a 52-byte NTP v0.1 (`NTP/2`) frame following all 8 steps of `NTP.md` §7."""
    if len(frame) != NTP2_FRAME_LEN:
        raise ValueError(f"NTP/2 frame length {len(frame)} != 52 bytes")
    if frame[0:4] != NTP2_MAGIC:
        raise ValueError("Invalid NTP/2 magic bytes")
    version = frame[4]
    if version != NTP2_VERSION:
        raise ValueError(f"Unsupported NTP/2 version 0x{version:02x}")
    flags = frame[5]
    if (flags & FLAG_RESERVED_MASK) != 0:
        raise ValueError(f"NTP/2 reserved flag bits non-zero: 0x{flags:02x}")
    if (flags & FLAG_MERA_16X) == 0:
        raise ValueError("NTP/2 missing required FLAG_MERA_16X (0x04)")

    expected_mac_bytes = struct.pack("<Q", keyed_mac64(frame[:44], session_key))
    if not hmac.compare_digest(expected_mac_bytes, frame[44:52]):
        raise ValueError("NTP/2 keyed tag mismatch (tamper detected)")

    boundary_dim, bulk_ir_dim, n_floats, zk_tag, witness = struct.unpack("<HHHQQ", frame[6:28])
    if (boundary_dim, bulk_ir_dim, n_floats) != (64, 4, 4):
        raise ValueError(f"NTP/2 v0.1 dimension mismatch: {(boundary_dim, bulk_ir_dim, n_floats)}")

    if (witness & 0xFFFF00000000FC00) != 0:
        raise ValueError("NTP/2 reserved witness bits non-zero")
    mask10 = witness & 0x03FF
    chsh_x10000 = (witness >> 16) & 0xFFFF
    heyting = (witness >> 32) & 0xFFFF
    if mask10 != 0x03FF or chsh_x10000 > 20000 or heyting != 729:
        raise ValueError("NTP/2 sender-claimed witness compatibility policy violation (not remote attestation)")

    floats = struct.unpack("<4f", frame[28:44])
    for idx, val in enumerate(floats):
        if not math.isfinite(val):
            raise ValueError(f"NTP/2 non-finite payload float at index {idx}")

    return Ntp2UnpackedFrame(
        version=version,
        flags=flags,
        boundary_dim=boundary_dim,
        bulk_ir_dim=bulk_ir_dim,
        zk_phase_tag=zk_tag,
        claimed_10layer_mask=mask10,
        chsh_x10000=chsh_x10000,
        heyting_triples=heyting,
        bulk_ir_state=(floats[0], floats[1], floats[2], floats[3]),
    )


class Ntp2ProxyClient:
    """Stdlib HTTP client for `neuralese-cli serve-proxy <host>:17890` (LAN / loopback)."""

    def __init__(self, base_url: str = "http://127.0.0.1:17890", timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str) -> Dict[str, Any]:
        with urllib.request.urlopen(self.base_url + path, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        req = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def health(self) -> Dict[str, Any]:
        return self._get("/health")

    def audit_log(self) -> Dict[str, Any]:
        return self._get("/v1/audit-log")

    def pack(self, thought: Sequence[float]) -> Dict[str, Any]:
        return self._post("/v2/ntp2-pack", {"thought": [float(x) for x in thought]})

    def verify_unpack(self, frame_hex: str) -> Dict[str, Any]:
        return self._post("/v2/ntp2-verify-unpack", {"frame_hex": frame_hex})

    def relay_no_cloud(self, text: str, frame_hex: str | None = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"text": text}
        if frame_hex is not None:
            body["frame_hex"] = frame_hex
        return self._post("/v2/ntp2-relay", body)

    def ollama_sanitized_embed(self, prompt: str, model: str = "smollm2:135m") -> Dict[str, Any]:
        return self._post("/api/embed", {"model": model, "input": prompt})
