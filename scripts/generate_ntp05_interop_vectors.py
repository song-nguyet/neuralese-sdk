#!/usr/bin/env python3
"""Generate the frozen NTP v0.5 canonical/commitment/frame-header interop corpus."""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

from neuralese_sdk.ntp02 import DEFAULT_BASIS_DESCRIPTOR  # noqa: E402
from neuralese_sdk.ntp04 import Ntp04Session  # noqa: E402
from neuralese_sdk.ntp05 import (  # noqa: E402
    COORD_UNIT,
    NTP05_FLAGS,
    NTP05_FRAME_HEADER_LEN,
    NTP05_MAX_PROOF_BYTES,
    Ntp05Context,
    build_frame_prefix,
    canonical_coordinate,
    ntp05_commitment,
    ntp05_commitment_words,
    pack_v05_frame,
    parse_frame_header,
    verify_v05_frame,
)
from neuralese_sdk.x25519 import x25519_public_key  # noqa: E402

SPEC_DIR = ROOT / "spec" / "ntp05_interop"
VECTORS_PATH = SPEC_DIR / "vectors_v1.json"
MANIFEST_PATH = SPEC_DIR / "manifest_v1.json"


def canonical_json_sha256(payload) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    ctx_docs = Ntp05Context(0xC6A2, 0x46275B69C8950CB6, 3, 9)
    ctx_alt = Ntp05Context(0x1234, 0x0102030405060708, 2, 7)
    vec_docs = [(i - 32) * 1024.0 * COORD_UNIT for i in range(64)]
    vec_alt = [(((i * 37) % 201) - 100) * 256.0 * COORD_UNIT for i in range(64)]

    vectors = []
    vectors.append(
        {
            "id": "v05_canonical_grid_boundaries",
            "operation": "canonical",
            "cases": [
                {"input": 0.0, "expect": {"accepted": True, "word": 0}},
                {"input": COORD_UNIT, "expect": {"accepted": True, "word": 1}},
                {"input": -COORD_UNIT, "expect": {"accepted": True, "word": 0xFFFFFFFF}},
                {"input": 4.0, "expect": {"accepted": True, "word": 0x40000000}},
                {"input": -4.0, "expect": {"accepted": True, "word": 0xC0000000}},
                {"input": 5.0, "expect": {"accepted": False}},
                {"input": -5.0, "expect": {"accepted": False}},
                {"input": COORD_UNIT * 0.5, "expect": {"accepted": False}},
                {"input": COORD_UNIT * 1.5, "expect": {"accepted": False}},
                {"input": "nan", "expect": {"accepted": False}},
                {"input": "inf", "expect": {"accepted": False}},
                {"input": "-inf", "expect": {"accepted": False}},
            ],
        }
    )
    ctx_high = Ntp05Context(0xFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFF, 0xFFFFFFFFFFFFFFFF)
    for vid, ctx, vec in (
        ("v05_commitment_docs", ctx_docs, vec_docs),
        ("v05_commitment_alt", ctx_alt, vec_alt),
        ("v05_commitment_high_u64_context", ctx_high, vec_docs),
    ):
        words = list(ntp05_commitment_words(vec, ctx))
        vectors.append(
            {
                "id": vid,
                "operation": "commitment",
                "context": {
                    "session_id": ctx.session_id,
                    "basis_id": ctx.basis_id,
                    "epoch": ctx.epoch,
                    "seq": ctx.seq,
                },
                "vector": vec,
                "expect": {
                    "accepted": True,
                    "words": words,
                    "commitment_hex": ntp05_commitment(vec, ctx).hex(),
                },
            }
        )

    good_commitment = (1, 2, 3, 4, 5, 6, 7, 8)
    proof = b"{}"
    prefix = build_frame_prefix(ctx_alt, good_commitment, proof)
    good_frame = prefix + bytes(16) + bytes([0x11]) * 16
    parsed = parse_frame_header(good_frame)
    assert parsed.context == ctx_alt
    vectors.append(
        {
            "id": "v05_frame_header_accept",
            "operation": "frame_header",
            "frame_hex": good_frame.hex(),
            "expect": {
                "accepted": True,
                "version": 0x06,
                "flags": NTP05_FLAGS,
                "session_id": ctx_alt.session_id,
                "basis_id": ctx_alt.basis_id,
                "epoch": ctx_alt.epoch,
                "seq": ctx_alt.seq,
                "commitment": list(good_commitment),
                "proof_hex": proof.hex(),
            },
        }
    )

    bad_variants = []
    def add_bad(vid, mutate):
        data = bytearray(good_frame)
        mutate(data)
        bad_variants.append(
            {
                "id": vid,
                "operation": "frame_header",
                "frame_hex": bytes(data).hex(),
                "expect": {"accepted": False},
            }
        )
    add_bad("v05_frame_bad_version", lambda b: b.__setitem__(4, 0x05))
    add_bad("v05_frame_bad_magic", lambda b: b.__setitem__(0, 0))
    add_bad("v05_frame_reserved_flag", lambda b: b.__setitem__(5, b[5] | 0x20))
    add_bad("v05_frame_missing_mera", lambda b: b.__setitem__(5, 0))
    add_bad("v05_frame_extra_sspj_flag", lambda b: b.__setitem__(5, b[5] | 0x01))
    add_bad("v05_frame_bad_dims", lambda b: b.__setitem__(slice(8, 10), struct.pack("<H", 63)))
    add_bad("v05_frame_noncanonical_commitment", lambda b: struct.pack_into("<I", b, 28, 0x78000001))
    add_bad("v05_frame_proof_over_cap", lambda b: struct.pack_into("<I", b, 60, NTP05_MAX_PROOF_BYTES + 1))
    add_bad("v05_frame_empty_proof", lambda b: struct.pack_into("<I", b, 60, 0))
    add_bad("v05_frame_truncated", lambda b: b.__delitem__(slice(len(b) - 1, None)))
    bad_variants.append(
        {
            "id": "v05_frame_trailing_byte",
            "operation": "frame_header",
            "frame_hex": (good_frame + b"\x00").hex(),
            "expect": {"accepted": False},
        }
    )
    vectors.extend(bad_variants)

    # Deterministic cross-language AEAD frame vector with opaque dummy proof bytes.
    hs = {
        "client_priv_hex": (bytes([0x11]) * 32).hex(),
        "server_priv_hex": (bytes([0x22]) * 32).hex(),
        "client_nonce_hex": (bytes([0x33]) * 32).hex(),
        "server_nonce_hex": (bytes([0x44]) * 32).hex(),
        "psk": "ntp05-frame-test-psk",
        "basis_descriptor_hex": DEFAULT_BASIS_DESCRIPTOR.hex(),
        "proof_hex": b"N5B1dummy".hex(),
    }
    c_priv = bytes.fromhex(hs["client_priv_hex"])
    s_priv = bytes.fromhex(hs["server_priv_hex"])
    c_nonce = bytes.fromhex(hs["client_nonce_hex"])
    s_nonce = bytes.fromhex(hs["server_nonce_hex"])
    psk = hs["psk"].encode()
    cli, _ = Ntp04Session.from_handshake(
        "client", c_priv, x25519_public_key(s_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
    )
    srv, _ = Ntp04Session.from_handshake(
        "server", s_priv, x25519_public_key(c_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
    )
    frame_bytes = pack_v05_frame(cli, vec_docs, bytes.fromhex(hs["proof_hex"]))
    frame_ctx = Ntp05Context(cli.session_id, cli.basis_id, cli.epoch, 1)
    frame_commitment = list(ntp05_commitment_words(vec_docs, frame_ctx))
    seen = {}
    unp = verify_v05_frame(
        srv,
        frame_bytes,
        lambda commitment, context, proof: (
            seen.update(commitment=commitment, context=context, proof=proof) or True
        ),
    )
    assert seen["commitment"] == tuple(frame_commitment)
    assert seen["context"] == frame_ctx
    assert seen["proof"] == bytes.fromhex(hs["proof_hex"])
    vectors.append(
        {
            "id": "v05_frame_aead_roundtrip",
            "operation": "frame_aead",
            "handshake": hs,
            "vector": vec_docs,
            "expect": {
                "accepted": True,
                "frame_hex": frame_bytes.hex(),
                "context": {
                    "session_id": frame_ctx.session_id,
                    "basis_id": frame_ctx.basis_id,
                    "epoch": frame_ctx.epoch,
                    "seq": frame_ctx.seq,
                },
                "commitment_hex": bytes.fromhex(ntp05_commitment(vec_docs, frame_ctx).hex()).hex(),
                "words": frame_commitment,
                "bulk_ir_state": list(unp.bulk_ir_state),
            },
        }
    )

    proof_vectors = []
    pv_words = list(ntp05_commitment_words(vec_docs, ctx_docs))
    proof_vectors.append(
        {
            "id": "v05_proof_docs_vector",
            "context": {
                "session_id": ctx_docs.session_id,
                "basis_id": ctx_docs.basis_id,
                "epoch": ctx_docs.epoch,
                "seq": ctx_docs.seq,
            },
            "vector": vec_docs,
            "expect": {
                "accepted": True,
                "words": pv_words,
                "commitment_hex": ntp05_commitment(vec_docs, ctx_docs).hex(),
                "proof_verified": True,
                "note": "Randomized proof bytes are not pinned; Rust Plonky3 verifier must prove and verify this vector.",
            },
        }
    )

    payload = {
        "schema": "neuralese.ntp05-interop.vectors.v1",
        "vectors": vectors,
        "proof_vectors": proof_vectors,
    }
    SPEC_DIR.mkdir(parents=True, exist_ok=True)
    VECTORS_PATH.write_text(json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")

    counts = {
        "total": len(vectors),
        "by_operation": {},
        "by_expect": {"accepted_true": 0, "accepted_false": 0},
        "proof_vectors": len(proof_vectors),
    }
    for vec in vectors:
        counts["by_operation"][vec["operation"]] = counts["by_operation"].get(vec["operation"], 0) + 1
        if vec["operation"] == "canonical":
            for case in vec["cases"]:
                key = "accepted_true" if case["expect"]["accepted"] else "accepted_false"
                counts["by_expect"][key] += 1
        else:
            key = "accepted_true" if vec["expect"]["accepted"] else "accepted_false"
            counts["by_expect"][key] += 1
    manifest = {
        "schema": "neuralese.ntp05-interop.manifest.v1",
        "vectors_file": VECTORS_PATH.name,
        "vectors_file_sha256": file_sha256(VECTORS_PATH),
        "vectors_canonical_sha256": canonical_json_sha256(payload),
        "counts": counts,
        "generator": "scripts/generate_ntp05_interop_vectors.py",
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, sort_keys=False, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(vectors)} vectors + {len(proof_vectors)} proof vectors")


if __name__ == "__main__":
    main()
