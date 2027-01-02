"""jepa-neuralese NTPJ1 capsule adapter.

Validates the SHA-256 capsule exported by `jepa-cli export-ntp`, wraps its
latent vector into an NTP v0.5 AEAD/header frame (header/commitment/AEAD path;
the optional STARK proof is a transport marker, not a zk proof), checks JEPA
canonical-spectrum health, and routes the vector through the local SSPJ
firewall proxy (`127.0.0.1:17890`).
"""
from __future__ import annotations

import json
import math
import os
import struct
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Sequence

from .ntp04 import Ntp04Session
from .ntp05 import (
    Ntp05Context,
    canonical_words,
    ntp05_commitment_words,
    pack_v05_frame,
    verify_v05_frame,
)
from .ntp03 import chacha20_poly1305_open
from .ntp2 import sspj_sanitize_vector
from .ntp02 import DEFAULT_BASIS_DESCRIPTOR, compute_basis_id

JEPA_CAPSULE_MAGIC = b"NTPJ1\x00"
JEPA_CAPSULE_VERSION = 1
JEPA_V05_TRANSPORT_PROOF = b"JEPA-V05-HEADER-AEAD-ONLY"
DEFAULT_SSPJ_URL = "http://127.0.0.1:17890"


class JepaCapsuleError(ValueError):
    """Raised when capsule framing or SHA-256 validation fails."""


def parse_jepa_capsule_bytes(data: bytes) -> Dict[str, Any]:
    if len(data) < 6 + 4 + 4 + 4 + 4 + 32 or data[:6] != JEPA_CAPSULE_MAGIC:
        raise JepaCapsuleError("invalid JEPA capsule magic or length")
    import hashlib
    body, digest = data[:-32], data[-32:]
    if hashlib.sha256(body).digest() != digest:
        raise JepaCapsuleError("JEPA capsule SHA-256 mismatch")
    p = 6
    tlen = struct.unpack_from("<I", body, p)[0]; p += 4
    if p + tlen > len(body):
        raise JepaCapsuleError("truncated task name")
    task = body[p:p + tlen].decode("utf-8"); p += tlen
    zlen = struct.unpack_from("<I", body, p)[0]; p += 4
    if zlen > 1_000_000 or p + 4 * zlen > len(body):
        raise JepaCapsuleError("invalid latent length")
    z = list(struct.unpack_from(f"<{zlen}f", body, p)); p += 4 * zlen
    energy = struct.unpack_from("<f", body, p)[0]; p += 4
    rlen = struct.unpack_from("<I", body, p)[0]; p += 4
    if rlen > 1_000_000 or p + 4 * rlen > len(body):
        raise JepaCapsuleError("invalid spectrum length")
    rho = list(struct.unpack_from(f"<{rlen}f", body, p)); p += 4 * rlen
    effective_rank = struct.unpack_from("<f", body, p)[0]; p += 4
    if p != len(body):
        raise JepaCapsuleError("trailing capsule payload bytes")
    if any(not math.isfinite(x) for x in z + rho + [energy, effective_rank]):
        raise JepaCapsuleError("non-finite capsule float")
    return {
        "task": task,
        "z": z,
        "energy": energy,
        "spectral_rho": rho,
        "effective_rank": effective_rank,
        "sha256": digest.hex(),
        "bytes": len(data),
    }


def load_jepa_capsule(path: str | Path) -> Dict[str, Any]:
    return parse_jepa_capsule_bytes(Path(path).read_bytes())


def spectral_health(spectral_rho: Sequence[float], effective_rank: float, min_rank: float = 1.0) -> Dict[str, Any]:
    """SSPJ spectral health check for a JEPA capsule (no false-positive promotion)."""
    rho = [float(x) for x in spectral_rho]
    finite = math.isfinite(float(effective_rank)) and all(math.isfinite(x) for x in rho)
    in_range = all(-1e-6 <= x <= 1.0 + 1e-6 for x in rho)
    monotone = all(rho[i] + 1e-5 >= rho[i + 1] for i in range(len(rho) - 1))
    rank_ok = finite and float(effective_rank) >= float(min_rank)
    passed = bool(finite and in_range and monotone and rank_ok and len(rho) >= 2)
    return {
        "passed": passed,
        "finite": finite,
        "rho_in_unit_interval": in_range,
        "rho_monotone_nonincreasing": monotone,
        "effective_rank": float(effective_rank),
        "rank_ok": rank_ok,
        "false_positive": bool(passed and not rank_ok),
    }


def _quantize_ntp05(vector: Sequence[float]) -> List[float]:
    unit = float(1 << 28)
    out = []
    for x in vector:
        v = float(x)
        if not math.isfinite(v):
            raise JepaCapsuleError("non-finite vector for NTP v0.5")
        v = max(-4.0, min(4.0, v))
        q = int(round(v * unit)) / unit
        out.append(q)
    while len(out) < 64:
        out.append(0.0)
    return out[:64]


def _derive_sessions() -> tuple[Ntp04Session, Ntp04Session]:
    basis_id = compute_basis_id(DEFAULT_BASIS_DESCRIPTOR)
    epoch_secret = bytes.fromhex("4a4550412d53534a502d4e54502d7630352d3230323730313032")[:32].ljust(32, b"\0")
    client = Ntp04Session("client", 1, basis_id, 0x01, epoch_secret)
    server = Ntp04Session("server", 1, basis_id, 0x01, epoch_secret)
    return client, server


def wrap_jepa_capsule(capsule: Dict[str, Any]) -> Dict[str, Any]:
    """Wrap the capsule's latent vector in an NTP v0.5 header/commitment/AEAD frame."""
    z = list(capsule["z"])
    coords = _quantize_ntp05(z)
    canonical = canonical_words(coords)
    client, server = _derive_sessions()
    frame = pack_v05_frame(client, coords, JEPA_V05_TRANSPORT_PROOF)
    def accept_transport_proof(_commitment, _context, proof):
        return proof == JEPA_V05_TRANSPORT_PROOF
    unpacked = verify_v05_frame(server, frame, accept_transport_proof)
    context = Ntp05Context(1, client.basis_id, client.epoch, client.send_seq)
    commitment_ok = list(ntp05_commitment_words(coords, context)) == list(unpacked.commitment)
    if not commitment_ok:
        raise JepaCapsuleError("NTP v0.5 commitment mismatch")
    return {
        "frame_hex": frame.hex(),
        "frame_bytes": len(frame),
        "aead_header_ok": True,
        "commitment_ok": commitment_ok,
        "transport_proof_marker": JEPA_V05_TRANSPORT_PROOF.decode("ascii"),
        "ntp_context": {
            "session_id": unpacked.context.session_id,
            "basis_id": unpacked.context.basis_id,
            "epoch": unpacked.context.epoch,
            "seq": unpacked.context.seq,
        },
        "bulk_ir_state": list(unpacked.bulk_ir_state),
        "latent_f32_bits": [struct.unpack("<I", struct.pack("<f", x))[0] for x in z],
    }


def _post_json(url: str, payload: Dict[str, Any], token: str | None = None, timeout: float = 10.0) -> Dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def route_through_sspj_proxy(
    capsule: Dict[str, Any],
    base_url: str = DEFAULT_SSPJ_URL,
    token: str | None = None,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Send the latent vector through the local SSPJ firewall proxy and verify response."""
    z = list(capsule["z"])
    # Pad to even length; proxy uses half for principal rank and half as covert tail.
    if len(z) % 2:
        z = z + [0.0]
    url = base_url.rstrip("/") + "/v1/audit-sanitize"
    tok = token if token is not None else os.environ.get("NEURALESE_PROXY_TOKEN")
    response = _post_json(url, {"vector": z}, token=tok, timeout=timeout)
    required = {"sspj_applied", "dim", "principal_rank", "principal_cosine", "covert_energy_before", "covert_energy_after", "sanitized_prefix"}
    missing = sorted(required - set(response))
    if missing:
        raise JepaCapsuleError(f"SSPJ proxy response missing fields: {missing}")
    if not response.get("sspj_applied") or int(response.get("dim", 0)) != len(z):
        raise JepaCapsuleError("SSPJ proxy did not sanitize the JEPA vector")
    health = spectral_health(capsule["spectral_rho"], capsule["effective_rank"])
    return {
        "proxy_url_local": True,
        "proxy_roundtrip_ok": True,
        "principal_rank": int(response["principal_rank"]),
        "principal_cosine": float(response["principal_cosine"]),
        "covert_energy_before": float(response["covert_energy_before"]),
        "covert_energy_after": float(response["covert_energy_after"]),
        "spectral_health": health,
        "sspj_health_pass": bool(health["passed"]),
        "false_positive": False,
    }


def jepa_capsule_pipeline(path: str | Path, proxy_url: str = DEFAULT_SSPJ_URL, token: str | None = None) -> Dict[str, Any]:
    capsule = load_jepa_capsule(path)
    ntp = wrap_jepa_capsule(capsule)
    health = spectral_health(capsule["spectral_rho"], capsule["effective_rank"])
    out = {"capsule": {k: capsule[k] for k in ("task", "energy", "effective_rank", "sha256", "bytes")},
           "ntp": ntp, "spectral_health": health, "sspj_health_pass": health["passed"]}
    try:
        out["sspj_proxy"] = route_through_sspj_proxy(capsule, base_url=proxy_url, token=token)
        out["proxy_connected"] = True
    except Exception as exc:
        # Honest offline fallback: compute the local SSPJ sanitization check without network.
        z = list(capsule["z"])
        clean = sspj_sanitize_vector(z, r_cut=max(1, len(z) // 2), sigma_perp=0.02, seed=20261216)
        out["sspj_proxy"] = {
            "proxy_connected": False,
            "error": type(exc).__name__,
            "local_sspj_fallback": True,
            "spectral_health": health,
        }
        out["proxy_connected"] = False
        out["local_sspj_prefix"] = clean[:8]
    return out
