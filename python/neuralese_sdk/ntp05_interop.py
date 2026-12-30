"""Frozen NTP v0.5 interop corpus loader and pure-Python conformance runner.

Covers canonical coordinate encoding, the 25-block Poseidon2 commitment, bounded frame-header
parsing, and deterministic AEAD frame round-trip with opaque proof bytes. STARK proof
verification is a Rust/Plonky3 backend concern and is listed separately under `proof_vectors`.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import struct
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from .ntp02 import DEFAULT_BASIS_DESCRIPTOR
from .ntp04 import Ntp04Session
from .ntp05 import (
    NTP05_MAX_PROOF_BYTES,
    Ntp05Context,
    canonical_coordinate,
    ntp05_commitment,
    ntp05_commitment_words,
    pack_v05_frame,
    parse_frame_header,
    verify_v05_frame,
)

CORPUS_SCHEMA = "neuralese.ntp05-interop.vectors.v1"
MANIFEST_SCHEMA = "neuralese.ntp05-interop.manifest.v1"
REPORT_SCHEMA = "neuralese.ntp05-interop.report.v1"


def canonical_json_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_corpus(
    vectors_path: Path | str, manifest_path: Optional[Path | str] = None
) -> Dict[str, Any]:
    vpath = Path(vectors_path)
    mpath = Path(manifest_path) if manifest_path is not None else vpath.with_name("manifest_v1.json")
    if not vpath.is_file():
        raise ValueError(f"v0.5 vector corpus not found: {vpath}")
    if not mpath.is_file():
        raise ValueError(f"v0.5 vector manifest not found: {mpath}")
    try:
        payload = json.loads(vpath.read_text(encoding="utf-8"))
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError(f"invalid v0.5 corpus/manifest JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema") != CORPUS_SCHEMA:
        raise ValueError("v0.5 vector corpus schema mismatch")
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        raise ValueError("v0.5 vector manifest schema mismatch")
    if manifest.get("vectors_file") != vpath.name:
        raise ValueError("manifest vectors_file mismatch")
    actual_file_sha = file_sha256(vpath)
    if manifest.get("vectors_file_sha256") != actual_file_sha:
        raise ValueError("v0.5 vector corpus file SHA-256 mismatch")
    if manifest.get("vectors_canonical_sha256") != canonical_json_sha256(payload):
        raise ValueError("v0.5 vector corpus canonical SHA-256 mismatch")
    vectors = payload.get("vectors")
    proof_vectors = payload.get("proof_vectors")
    if not isinstance(vectors, list) or not vectors:
        raise ValueError("v0.5 corpus has no vectors")
    if not isinstance(proof_vectors, list):
        raise ValueError("v0.5 corpus proof_vectors must be a list")
    counts = manifest.get("counts")
    if not isinstance(counts, dict) or counts.get("total") != len(vectors):
        raise ValueError("v0.5 manifest total count mismatch")
    if counts.get("proof_vectors") != len(proof_vectors):
        raise ValueError("v0.5 manifest proof_vectors count mismatch")
    actual_ops: Dict[str, int] = {}
    actual_expect = {"accepted_true": 0, "accepted_false": 0}
    for vec in vectors:
        if not isinstance(vec, dict):
            raise ValueError("v0.5 vector entries must be objects")
        op = str(vec.get("operation"))
        actual_ops[op] = actual_ops.get(op, 0) + 1
        if op == "canonical":
            cases = vec.get("cases")
            if not isinstance(cases, list) or not cases:
                raise ValueError(f"{vec.get('id')}: missing canonical cases")
            for case in cases:
                exp = case.get("expect")
                if not isinstance(exp, dict) or not isinstance(exp.get("accepted"), bool):
                    raise ValueError(f"{vec.get('id')}: invalid canonical expectation")
                key = "accepted_true" if exp["accepted"] else "accepted_false"
                actual_expect[key] += 1
        else:
            exp = vec.get("expect")
            if not isinstance(exp, dict) or not isinstance(exp.get("accepted"), bool):
                raise ValueError(f"{vec.get('id')}: missing boolean expect.accepted")
            key = "accepted_true" if exp["accepted"] else "accepted_false"
            actual_expect[key] += 1
    if counts.get("by_operation") != actual_ops:
        raise ValueError("v0.5 manifest by_operation mismatch")
    if counts.get("by_expect") != actual_expect:
        raise ValueError("v0.5 manifest by_expect mismatch")
    payload["_verification"] = {
        "verified": True,
        "vectors_file": vpath.name,
        "vectors_file_sha256": actual_file_sha,
        "vectors_canonical_sha256": canonical_json_sha256(
            {k: v for k, v in payload.items() if k != "_verification"}
        ),
        "manifest_file": mpath.name,
        "manifest_sha256": file_sha256(mpath),
    }
    return payload


def _context(obj: Mapping[str, Any]) -> Ntp05Context:
    return Ntp05Context(
        int(obj["session_id"]),
        int(obj["basis_id"]),
        int(obj["epoch"]),
        int(obj["seq"]),
    )


def _canonical_value(raw: Any) -> float:
    if isinstance(raw, str):
        special = {"nan": math.nan, "inf": math.inf, "-inf": -math.inf}
        if raw not in special:
            raise ValueError(f"unknown special canonical input {raw!r}")
        return special[raw]
    return float(raw)


def _run_vector(vec: Mapping[str, Any]) -> Dict[str, Any]:
    op = str(vec["operation"])
    if op == "canonical":
        failures: List[str] = []
        for index, case in enumerate(vec["cases"]):
            value = _canonical_value(case["input"])
            word = canonical_coordinate(value)
            exp = case["expect"]
            accepted = word is not None
            if accepted != bool(exp["accepted"]):
                failures.append(f"case {index}: accepted {accepted}, expected {exp['accepted']}")
            elif accepted and int(word) != int(exp["word"]):
                failures.append(f"case {index}: word {word}, expected {exp['word']}")
        return {"accepted": not failures, "failures": failures}
    if op == "commitment":
        vector = [float(v) for v in vec["vector"]]
        ctx = _context(vec["context"])
        words = list(ntp05_commitment_words(vector, ctx))
        hex_value = ntp05_commitment(vector, ctx).hex()
        exp = vec["expect"]
        accepted = words == list(exp["words"]) and hex_value == exp["commitment_hex"]
        return {"accepted": accepted, "words": words, "commitment_hex": hex_value}
    if op == "frame_header":
        try:
            parsed = parse_frame_header(bytes.fromhex(str(vec["frame_hex"])))
            result = {
                "accepted": True,
                "version": parsed.version,
                "flags": parsed.flags,
                "session_id": parsed.context.session_id,
                "basis_id": parsed.context.basis_id,
                "epoch": parsed.context.epoch,
                "seq": parsed.context.seq,
                "commitment": list(parsed.commitment),
                "proof_hex": parsed.proof.hex(),
            }
        except ValueError as exc:
            return {"accepted": False, "error": str(exc)}
        exp = vec["expect"]
        if not exp["accepted"]:
            result["accepted"] = False
            result["error"] = "expected rejection"
        else:
            for key in (
                "version",
                "flags",
                "session_id",
                "basis_id",
                "epoch",
                "seq",
                "commitment",
                "proof_hex",
            ):
                if result.get(key) != exp.get(key):
                    result["accepted"] = False
                    result.setdefault("mismatches", []).append(
                        f"{key}: got {result.get(key)!r}, expected {exp.get(key)!r}"
                    )
        return result
    if op == "frame_aead":
        hs = vec["handshake"]
        c_priv = bytes.fromhex(hs["client_priv_hex"])
        s_priv = bytes.fromhex(hs["server_priv_hex"])
        c_nonce = bytes.fromhex(hs["client_nonce_hex"])
        s_nonce = bytes.fromhex(hs["server_nonce_hex"])
        psk = str(hs["psk"]).encode()
        basis = bytes.fromhex(hs["basis_descriptor_hex"])
        proof = bytes.fromhex(hs["proof_hex"])
        vector = [float(v) for v in vec["vector"]]
        # Use size-identical deterministic keys by deriving both handshake sessions.
        from .x25519 import x25519_public_key

        cli, _ = Ntp04Session.from_handshake(
            "client", c_priv, x25519_public_key(s_priv), c_nonce, s_nonce, basis, psk
        )
        srv, _ = Ntp04Session.from_handshake(
            "server", s_priv, x25519_public_key(c_priv), c_nonce, s_nonce, basis, psk
        )
        frame = pack_v05_frame(cli, vector, proof)
        seen: Dict[str, Any] = {}

        def check_proof(commitment, context, raw_proof):
            seen.update(commitment=commitment, context=context, proof=raw_proof)
            return True

        unp = verify_v05_frame(srv, frame, check_proof)
        exp = vec["expect"]
        expected_ctx = _context(exp["context"])
        ok = (
            frame.hex() == exp["frame_hex"]
            and unp.context == expected_ctx
            and list(unp.commitment) == list(exp["words"])
            and commitment_hex_matches(unp.commitment, exp["commitment_hex"])
            and seen["proof"] == proof
            and len(unp.bulk_ir_state) == 4
        )
        return {
            "accepted": ok,
            "frame_hex": frame.hex(),
            "context": dataclasses.asdict(unp.context),
            "words": list(unp.commitment),
            "commitment_hex": b"".join(struct.pack("<I", w) for w in unp.commitment).hex(),
            "bulk_ir_state": list(unp.bulk_ir_state),
        }
    raise ValueError(f"unsupported v0.5 corpus operation: {op}")


def commitment_hex_matches(words, expected_hex: str) -> bool:
    return b"".join(struct.pack("<I", int(w)) for w in words).hex() == expected_hex


def _compare_expected(result: Mapping[str, Any], expected: Mapping[str, Any], path: str = "$") -> List[str]:
    errors: List[str] = []
    if expected.get("accepted") != result.get("accepted"):
        errors.append(f"{path}.accepted: got {result.get('accepted')!r}, expected {expected.get('accepted')!r}")
    if expected.get("accepted") and result.get("accepted"):
        for key, value in expected.items():
            if key in ("accepted", "note"):
                continue
            actual = result.get(key)
            if isinstance(value, list):
                if not isinstance(actual, list) or len(actual) != len(value):
                    errors.append(f"{path}.{key}: sequence mismatch")
                elif any(not _close(a, e) for a, e in zip(actual, value)):
                    errors.append(f"{path}.{key}: got {actual!r}, expected {value!r}")
            elif not _close(actual, value):
                errors.append(f"{path}.{key}: got {actual!r}, expected {value!r}")
    return errors


def _close(actual: Any, expected: Any) -> bool:
    if isinstance(expected, float) or isinstance(actual, float):
        try:
            return math.isclose(float(actual), float(expected), rel_tol=1e-6, abs_tol=1e-6)
        except Exception:
            return False
    if isinstance(expected, dict) and isinstance(actual, dict):
        return all(key in actual and _close(actual[key], value) for key, value in expected.items())
    return actual == expected


def run_conformance(corpus: Mapping[str, Any]) -> Dict[str, Any]:
    verification = corpus.get("_verification")
    if not isinstance(verification, dict) or verification.get("verified") is not True:
        raise ValueError("corpus must be loaded via load_corpus()")
    counts = {"total": 0, "passed": 0, "failed": 0}
    failures = []
    for vec in corpus["vectors"]:
        counts["total"] += 1
        try:
            result = _run_vector(vec)
            if vec["operation"] == "canonical":
                mismatches = list(result.get("failures", []))
            else:
                mismatches = _compare_expected(result, vec["expect"])
        except Exception as exc:
            result = {"accepted": False, "error": f"{type(exc).__name__}: {exc}"}
            mismatches = [f"exception: {exc}"]
        if mismatches:
            counts["failed"] += 1
            failures.append(
                {
                    "id": vec["id"],
                    "operation": vec["operation"],
                    "mismatches": mismatches,
                    "result": result,
                }
            )
        else:
            counts["passed"] += 1
    proof_validation = []
    for vec in corpus["proof_vectors"]:
        ctx = _context(vec["context"])
        vector = [float(v) for v in vec["vector"]]
        words = list(ntp05_commitment_words(vector, ctx))
        proof_validation.append(
            {
                "id": vec["id"],
                "commitment_matches": words == list(vec["expect"]["words"])
                and ntp05_commitment(vector, ctx).hex() == vec["expect"]["commitment_hex"],
                "proof_verified": None,
                "requires_backend": "rust-plonky3-verifier",
                "expected_proof_verified": bool(vec["expect"]["proof_verified"]),
            }
        )
    all_passed = counts["failed"] == 0 and all(v["commitment_matches"] for v in proof_validation)
    return {
        "schema_version": REPORT_SCHEMA,
        "all_passed": all_passed,
        "counts": counts,
        "failures": failures,
        "proof_vectors": proof_validation,
        "corpus": {
            "verified": True,
            "vectors_file_sha256": verification["vectors_file_sha256"],
            "manifest_sha256": verification["manifest_sha256"],
        },
    }
