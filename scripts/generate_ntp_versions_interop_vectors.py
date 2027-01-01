#!/usr/bin/env python3
"""Generate the frozen deterministic interop corpus for NTP v0.5-v0.8 helpers."""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from neuralese_sdk import ntp06, ntp07, ntp08
from neuralese_sdk.ntp02 import DEFAULT_BASIS_DESCRIPTOR
from neuralese_sdk.ntp04 import Ntp04Session
from neuralese_sdk.ntp05 import Ntp05Context, ntp05_commitment, ntp05_commitment_words
from neuralese_sdk.ntp2 import sspj_sanitize_vector
from neuralese_sdk.x25519 import x25519_public_key

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "spec" / "ntp05plus_interop"


def sha256_json(payload) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    ).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def header(version: int, flags: int, context: dict, commitment_words, proof: bytes, sid: int = 0xC6A2) -> bytes:
    epoch_seq = ((context["epoch"] & 0xFFFF) << 48) | context["seq"]
    return (
        b"NTP2"
        + bytes([version, flags])
        + struct.pack("<HHHQ", sid, 64, 4, epoch_seq)
        + struct.pack("<Q", context["basis_id"])
        + struct.pack("<8I", *(int(w) & 0xFFFFFFFF for w in commitment_words))
        + struct.pack("<I", len(proof))
        + proof
        + b"\x00" * 32
    )


def main() -> int:
    ctx = {"session_id": 0xC6A2, "basis_id": 0x46275B69C8950CB6, "epoch": 3, "seq": 9}
    pyctx = Ntp05Context(**ctx)
    vector = [(i - 16) * 0.03125 for i in range(32)] + list(ntp06.sspj_mask_f64())
    words = ntp05_commitment_words(vector, pyctx)
    c_hex = ntp05_commitment(vector, pyctx).hex()
    payload07 = ntp07.payload_words(vector)
    payload08 = ntp08.payload_words(vector)

    m07 = ntp07.linear_projection_matrix()
    m08 = ntp08.mera_matrix()
    m07_list = [list(r) for r in m07]
    m08_list = [list(r) for r in m08]

    headers = []
    for proto, version, pfx in (("v0.6", 0x07, "v06"), ("v0.7", 0x08, "v07"), ("v0.8", 0x09, "v08")):
        frame = header(version, 0x1F, ctx, words, b"ab")
        headers.append({
            "id": f"{pfx}_header_accept",
            "protocol": proto,
            "version": version,
            "flags": 0x1F,
            "frame_hex": frame.hex(),
            "expect": {
                "accepted": True,
                "version": version,
                "flags": 0x1F,
                "session_id": ctx["session_id"],
                "basis_id": ctx["basis_id"],
                "epoch": ctx["epoch"],
                "seq": ctx["seq"],
                "commitment": list(words),
                "proof_hex": "6162",
            },
        })
        headers.append({
            "id": f"{pfx}_header_reject_flags",
            "protocol": proto,
            "version": version,
            "flags": 0x1E,
            "frame_hex": header(version, 0x1E, ctx, words, b"ab").hex(),
            "expect": {"accepted": False},
        })

    def aead_vector(proto: str, version: int, packer, payload, proof: bytes, keys, psk: bytes) -> dict:
        c_priv, s_priv, c_nonce, s_nonce = keys
        cli, _ = Ntp04Session.from_handshake(
            "client", c_priv, x25519_public_key(s_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        frame = packer(cli, vector, proof)
        actual_ctx = {
            "session_id": cli.session_id,
            "basis_id": cli.basis_id,
            "epoch": cli.epoch,
            "seq": cli.send_seq,
        }
        actual_words = ntp05_commitment_words(vector, Ntp05Context(**actual_ctx))
        actual_hex = ntp05_commitment(vector, Ntp05Context(**actual_ctx)).hex()
        return {
            "id": f"{proto}_frame_aead",
            "protocol": proto,
            "version": version,
            "handshake": {
                "client_priv_hex": c_priv.hex(),
                "server_priv_hex": s_priv.hex(),
                "client_nonce_hex": c_nonce.hex(),
                "server_nonce_hex": s_nonce.hex(),
                "psk": psk.decode(),
                "basis_descriptor": DEFAULT_BASIS_DESCRIPTOR.decode(),
                "proof_hex": proof.hex(),
            },
            "vector": vector,
            "expect": {
                "accepted": True,
                "frame_hex": frame.hex(),
                "context": actual_ctx,
                "commitment": list(actual_words),
                "commitment_hex": actual_hex,
                "payload": list(payload),
            },
        }

    frames = [
        aead_vector(
            "v0.7", 0x08, ntp07.pack_v07_frame, payload07, b"N7B1dummy",
            (bytes([0x71]) * 32, bytes([0x72]) * 32, bytes([0x73]) * 32, bytes([0x74]) * 32),
            b"ntp07-python-frame-psk",
        ),
        aead_vector(
            "v0.8", 0x09, ntp08.pack_v08_frame, payload08, b"N8B1dummy",
            (bytes([0x75]) * 32, bytes([0x76]) * 32, bytes([0x77]) * 32, bytes([0x78]) * 32),
            b"ntp08-python-frame-psk",
        ),
    ]

    payload = {
        "schema": "neuralese.ntp05plus-interop.vectors.v1",
        "corpus_version": "2027-01-01-v1",
        "status": "draft_corpus_not_frozen_no_claim",
        "sspj_mask_params": {"r_cut": 32, "sigma_perp": 0.02, "seed": 20261216},
        "sspj_mask_words": list(ntp06.NTP06_SSPJ_MASK_WORDS),
        "projection": {
            "v07_matrix": m07_list,
            "v07_matrix_sha256": sha256_json(m07_list),
            "v08_mera_matrix": m08_list,
            "v08_mera_matrix_sha256": sha256_json(m08_list),
        },
        "context": ctx,
        "commitment": {
            "vector": vector,
            "words": list(words),
            "hex": c_hex,
        },
        "payloads": {"v0.7": list(payload07), "v0.8": list(payload08)},
        "headers": headers,
        "aead_frames": frames,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    vpath = OUT / "vectors_v1.json"
    vpath.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest = {
        "schema": "neuralese.ntp05plus-interop.manifest.v1",
        "vectors_file": vpath.name,
        "vectors_file_sha256": sha256_file(vpath),
        "vectors_canonical_sha256": sha256_json(payload),
        "counts": {"total_headers": len(headers), "aead_frames": len(frames), "payload_vectors": 2},
    }
    (OUT / "manifest_v1.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("wrote", vpath)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
