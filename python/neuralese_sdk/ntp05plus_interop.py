"""Frozen deterministic interop corpus runner for NTP v0.5-v0.8 helpers."""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any, Dict

from . import ntp06, ntp07, ntp08
from .ntp02 import DEFAULT_BASIS_DESCRIPTOR
from .ntp04 import Ntp04Session
from .ntp05 import Ntp05Context, ntp05_commitment, ntp05_commitment_words
from .ntp2 import sspj_sanitize_vector
from .x25519 import x25519_public_key

SCHEMA = "neuralese.ntp05plus-interop.vectors.v1"
MANIFEST_SCHEMA = "neuralese.ntp05plus-interop.manifest.v1"


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def load_corpus(vectors_path: Path, manifest_path: Path | None = None) -> Dict[str, Any]:
    vpath = Path(vectors_path)
    mpath = Path(manifest_path) if manifest_path else vpath.with_name("manifest_v1.json")
    payload = json.loads(vpath.read_text(encoding="utf-8"))
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    if payload.get("schema") != SCHEMA:
        raise ValueError("corpus schema mismatch")
    if manifest.get("schema") != MANIFEST_SCHEMA or manifest.get("vectors_file") != vpath.name:
        raise ValueError("manifest schema/file mismatch")
    if hashlib.sha256(vpath.read_bytes()).hexdigest() != manifest.get("vectors_file_sha256"):
        raise ValueError("corpus file SHA-256 mismatch")
    if hashlib.sha256(_canonical_json(payload).encode()).hexdigest() != manifest.get("vectors_canonical_sha256"):
        raise ValueError("corpus canonical SHA-256 mismatch")
    return payload


def _ctx(obj: Dict[str, Any]) -> Ntp05Context:
    return Ntp05Context(int(obj["session_id"]), int(obj["basis_id"]), int(obj["epoch"]), int(obj["seq"]))


def run_conformance(corpus: Dict[str, Any]) -> Dict[str, Any]:
    failures = []
    checks = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal checks
        checks += 1
        if not cond:
            failures.append({"check": name, "detail": detail})

    mask_words = tuple(corpus["sspj_mask_words"])
    check("sspj_mask_matches_sanitizer", mask_words == ntp06.NTP06_SSPJ_MASK_WORDS)
    san = sspj_sanitize_vector([0.0] * 64, r_cut=32, sigma_perp=0.02, seed=20261216)
    derived = tuple(
        (int(v * (1 << 28) + 0.5) if v >= 0 else int(v * (1 << 28) - 0.5)) & 0xFFFFFFFF
        for v in san[32:]
    )
    check("sspj_mask_derivation", derived == mask_words)

    proj = corpus["projection"]
    m07 = [list(r) for r in ntp07.linear_projection_matrix()]
    m08 = [list(r) for r in ntp08.mera_matrix()]
    check("v07_matrix_matches", proj["v07_matrix"] == m07)
    check("v07_matrix_hash", hashlib.sha256(_canonical_json(m07).encode()).hexdigest() == proj["v07_matrix_sha256"])
    check("v08_matrix_matches", proj["v08_mera_matrix"] == m08)
    check("v08_matrix_hash", hashlib.sha256(_canonical_json(m08).encode()).hexdigest() == proj["v08_mera_matrix_sha256"])

    ctx = _ctx(corpus["context"])
    vector = [float(v) for v in corpus["commitment"]["vector"]]
    words = ntp05_commitment_words(vector, ctx)
    check("commitment_words", list(words) == corpus["commitment"]["words"])
    check("commitment_hex", ntp05_commitment(vector, ctx).hex() == corpus["commitment"]["hex"])
    check("v07_payload", list(ntp07.payload_words(vector)) == corpus["payloads"]["v0.7"])
    check("v08_payload", list(ntp08.payload_words(vector)) == corpus["payloads"]["v0.8"])

    for hv in corpus["headers"]:
        proto = hv["protocol"]
        try:
            if proto == "v0.6":
                header = ntp06.parse_frame_header(bytes.fromhex(hv["frame_hex"]))
            elif proto == "v0.7":
                header = ntp07.parse_frame_header(bytes.fromhex(hv["frame_hex"]))
            else:
                header = ntp08.parse_frame_header(bytes.fromhex(hv["frame_hex"]))
            accepted = True
        except ValueError as exc:
            header = None
            accepted = False
        exp = hv["expect"]
        check(f"{hv['id']}_accepted", accepted == bool(exp["accepted"]), str(accepted))
        if accepted and exp.get("accepted"):
            assert header is not None
            check(f"{hv['id']}_version", header.version == exp["version"])
            check(f"{hv['id']}_flags", header.flags == exp["flags"])
            check(f"{hv['id']}_session", header.context.session_id == exp["session_id"])
            check(f"{hv['id']}_basis", header.context.basis_id == exp["basis_id"])
            check(f"{hv['id']}_epoch", header.context.epoch == exp["epoch"])
            check(f"{hv['id']}_seq", header.context.seq == exp["seq"])
            check(f"{hv['id']}_commitment", list(header.commitment) == exp["commitment"])
            check(f"{hv['id']}_proof", header.proof.hex() == exp["proof_hex"])

    for fv in corpus["aead_frames"]:
        hs = fv["handshake"]
        c_priv = bytes.fromhex(hs["client_priv_hex"])
        s_priv = bytes.fromhex(hs["server_priv_hex"])
        c_nonce = bytes.fromhex(hs["client_nonce_hex"])
        s_nonce = bytes.fromhex(hs["server_nonce_hex"])
        psk = str(hs["psk"]).encode()
        basis = str(hs.get("basis_descriptor", DEFAULT_BASIS_DESCRIPTOR.decode())).encode()
        proof = bytes.fromhex(hs["proof_hex"])
        cli, _ = Ntp04Session.from_handshake(
            "client", c_priv, x25519_public_key(s_priv), c_nonce, s_nonce, basis, psk
        )
        srv, _ = Ntp04Session.from_handshake(
            "server", s_priv, x25519_public_key(c_priv), c_nonce, s_nonce, basis, psk
        )
        vec = [float(v) for v in fv["vector"]]
        exp = fv["expect"]
        if fv["protocol"] == "v0.7":
            frame = ntp07.pack_v07_frame(cli, vec, proof)
            seen = {}
            def cb(commitment, context, raw_proof, payload, exp=exp, seen=seen):
                seen["payload"] = payload
                seen["context"] = context
                return list(payload) == exp["payload"]
            unp = ntp07.verify_v07_frame(srv, frame, cb)
        else:
            frame = ntp08.pack_v08_frame(cli, vec, proof)
            seen = {}
            def cb(commitment, context, raw_proof, payload, exp=exp, seen=seen):
                seen["payload"] = payload
                seen["context"] = context
                return list(payload) == exp["payload"]
            unp = ntp08.verify_v08_frame(srv, frame, cb)
        check(f"{fv['id']}_frame_hex", frame.hex() == exp["frame_hex"])
        check(f"{fv['id']}_payload", [int(x) for x in unp.bulk_projection] == exp["payload"])
        check(f"{fv['id']}_context", unp.context == _ctx(exp["context"]))
        check(f"{fv['id']}_commitment", list(unp.commitment) == exp["commitment"])
        check(f"{fv['id']}_proof_echo", seen["payload"] == tuple(exp["payload"]))

    return {
        "schema": "neuralese.ntp05plus-interop.report.v1",
        "all_passed": len(failures) == 0,
        "checks": checks,
        "failures": failures,
    }
