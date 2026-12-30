"""Frozen NTP v0.1-v0.4 interop vector loader + reference conformance runner (stdlib only).

This module executes the draft frozen vector corpus from `spec/ntp_interop/` against a target
adapter. The bundled `ReferencePythonTarget` is the author-written pure-Python SDK and therefore
`independent = False`: passing this runner is *self-conformance*, not an interoperability claim.
An external implementer must supply their own adapter executing the same corpus.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .ntp02 import (
    DEFAULT_BASIS_DESCRIPTOR,
    Ntp02ReplayWindow,
    ntp02_pack_frame,
    ntp02_verify_and_unpack,
)
from .ntp03 import ntp03_pack_frame, ntp03_verify_and_unpack
from .ntp04 import Ntp04Session
from .ntp2 import ntp2_pack_holographic_frame, ntp2_verify_and_unpack
from .x25519 import x25519_public_key

CORPUS_SCHEMA = "neuralese.ntp-interop.vectors.v1"
MANIFEST_SCHEMA = "neuralese.ntp-interop.manifest.v1"
REPORT_SCHEMA = "neuralese.ntp-interop.report.v1"
SUPPORTED_VERSIONS: Tuple[str, ...] = ("v0.1", "v0.2", "v0.3", "v0.4")


def canonical_json_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_source_commit() -> str:
    """Return the current git commit if available, else an env override or 'unknown'."""
    env = os.environ.get("NEURALESE_SOURCE_COMMIT", "").strip()
    if re.match(r"^[0-9a-f]{7,40}$", env):
        return env
    try:
        out = subprocess.run(
            ["git", "-C", str(Path(__file__).resolve().parent), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=2.0,
        )
        if out.returncode == 0:
            commit = out.stdout.strip()
            if re.match(r"^[0-9a-f]{7,40}$", commit):
                return commit
    except Exception:
        pass
    return "unknown"


def load_corpus(vectors_path: Path | str, manifest_path: Optional[Path | str] = None) -> Dict[str, Any]:
    """Load the vector corpus and refuse to run unless the manifest hashes match."""
    vpath = Path(vectors_path)
    mpath = Path(manifest_path) if manifest_path is not None else vpath.with_name("manifest_v1.json")
    if not vpath.is_file():
        raise ValueError(f"vector corpus not found: {vpath}")
    if not mpath.is_file():
        raise ValueError(f"vector manifest not found: {mpath}")
    try:
        payload = json.loads(vpath.read_text(encoding="utf-8"))
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError(f"invalid corpus/manifest JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema") != CORPUS_SCHEMA:
        raise ValueError("vector corpus schema mismatch")
    if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA:
        raise ValueError("vector manifest schema mismatch")
    if manifest.get("vectors_file") != vpath.name:
        raise ValueError("manifest vectors_file does not match corpus filename")
    actual_file_sha = file_sha256(vpath)
    if manifest.get("vectors_file_sha256") != actual_file_sha:
        raise ValueError("vector corpus file SHA-256 mismatch against manifest")
    actual_canonical = canonical_json_sha256(payload)
    if manifest.get("vectors_canonical_sha256") != actual_canonical:
        raise ValueError("vector corpus canonical SHA-256 mismatch against manifest")
    vectors = payload.get("vectors")
    if not isinstance(vectors, list) or not vectors:
        raise ValueError("vector corpus has no vectors")
    counts = manifest.get("counts")
    if not isinstance(counts, dict) or counts.get("total") != len(vectors):
        raise ValueError("manifest total count does not match vector corpus")
    actual_by_version: Dict[str, int] = {}
    actual_by_expect = {"accepted_true": 0, "accepted_false": 0}
    actual_by_category: Dict[str, int] = {}
    for vec in vectors:
        if not isinstance(vec, dict):
            raise ValueError("vector corpus entries must be objects")
        version = str(vec.get("version"))
        category = str(vec.get("category"))
        actual_by_version[version] = actual_by_version.get(version, 0) + 1
        actual_by_category[category] = actual_by_category.get(category, 0) + 1
        expect = vec.get("expect")
        if not isinstance(expect, dict) or not isinstance(expect.get("accepted"), bool):
            raise ValueError("vector entry missing boolean expect.accepted")
        key = "accepted_true" if expect["accepted"] else "accepted_false"
        actual_by_expect[key] += 1
    for name, actual in (
        ("by_version", actual_by_version),
        ("by_expect", actual_by_expect),
        ("by_category", actual_by_category),
    ):
        claimed = counts.get(name)
        if not isinstance(claimed, dict) or {str(k): int(v) for k, v in claimed.items()} != dict(sorted(actual.items())):
            raise ValueError(f"manifest counts.{name} does not match vector corpus")
    payload["_verification"] = {
        "verified": True,
        "vectors_file": vpath.name,
        "vectors_file_sha256": actual_file_sha,
        "vectors_canonical_sha256": actual_canonical,
        "manifest_file": mpath.name,
        "manifest_sha256": file_sha256(mpath),
        "generator": manifest.get("generator"),
    }
    return payload


def _unpacked_to_dict(obj: Any) -> Dict[str, Any]:
    out = dataclasses.asdict(obj)
    # The frozen v1 corpus predates the clarification that this field is a sender claim;
    # expose the legacy expected key in the conformance view while the live objects keep only
    # the honest `claimed_10layer_mask` attribute.
    if "claimed_10layer_mask" in out and "certified_10layer_mask" not in out:
        out["certified_10layer_mask"] = out["claimed_10layer_mask"]
    if "bulk_ir_state" in out:
        out["bulk_ir_state"] = [float(x) for x in out["bulk_ir_state"]]
    return out


def _key_int(params: Mapping[str, Any], name: str = "key_hex") -> int:
    if name not in params:
        raise ValueError(f"missing params.{name}")
    return int(str(params[name]), 16)


def _key_bytes(params: Mapping[str, Any]) -> bytes:
    if "key_hex" not in params:
        raise ValueError("missing params.key_hex")
    return bytes.fromhex(str(params["key_hex"]))


def _ikm_bytes(params: Mapping[str, Any]) -> bytes:
    if "ikm_hex" not in params:
        raise ValueError("missing params.ikm_hex")
    return bytes.fromhex(str(params["ikm_hex"]))


def _basis_bytes(params: Mapping[str, Any]) -> bytes:
    return str(params.get("basis_descriptor", DEFAULT_BASIS_DESCRIPTOR.decode("ascii"))).encode("utf-8")


def _make_thought(corpus: Mapping[str, Any], vector: Mapping[str, Any]) -> List[float]:
    thoughts = corpus["thoughts"]
    name = vector.get("thought")
    if name is None or name not in thoughts:
        base = list(thoughts["zeros64"])
    else:
        base = list(thoughts[name])
    override = vector.get("thought_override")
    if isinstance(override, Mapping):
        idx = int(override["index"])
        value = override["value"]
        if isinstance(value, str):
            special = {"nan": float("nan"), "inf": float("inf"), "-inf": float("-inf")}
            if value not in special:
                raise ValueError(f"unknown thought_override value {value!r}")
            base[idx] = special[value]
        else:
            base[idx] = float(value)
    return base


def _v04_pair(corpus: Mapping[str, Any], handshake_id: str) -> Tuple[Ntp04Session, Ntp04Session, Any, Any]:
    spec = corpus["handshakes"][handshake_id]
    c_priv = bytes.fromhex(spec["client_priv_hex"])
    s_priv = bytes.fromhex(spec["server_priv_hex"])
    c_pub = x25519_public_key(c_priv)
    s_pub = x25519_public_key(s_priv)
    c_nonce = bytes.fromhex(spec["c_nonce_hex"])
    s_nonce = bytes.fromhex(spec["s_nonce_hex"])
    psk = bytes.fromhex(spec.get("psk_hex", ""))
    basis = str(spec.get("basis_descriptor", DEFAULT_BASIS_DESCRIPTOR.decode("ascii"))).encode("utf-8")
    client, tr_c = Ntp04Session.from_handshake("client", c_priv, s_pub, c_nonce, s_nonce, basis, psk)
    server, tr_s = Ntp04Session.from_handshake("server", s_priv, c_pub, c_nonce, s_nonce, basis, psk)
    if tr_c.transcript_hash != tr_s.transcript_hash or tr_c.session_id != tr_s.session_id:
        raise ValueError("reference handshake transcript mismatch")
    return client, server, tr_c, tr_s


class ReferencePythonTarget:
    """Target adapter backed by this repository's pure-Python reference SDK."""

    name = "reference-python"
    independent = False
    language = "python"

    def __init__(self) -> None:
        self.last_error: Optional[str] = None

    def _verify_frame(self, version: str, frame: bytes, params: Mapping[str, Any], corpus: Mapping[str, Any],
                      replay_window: Optional[Ntp02ReplayWindow] = None) -> Any:
        if version == "v0.1":
            return ntp2_verify_and_unpack(frame, _key_int(params))
        if version == "v0.2":
            return ntp02_verify_and_unpack(
                frame, int(params["kid"]), _key_bytes(params), _basis_bytes(params), replay_window
            )
        if version == "v0.3":
            return ntp03_verify_and_unpack(
                frame, int(params["kid"]), _ikm_bytes(params), _basis_bytes(params), replay_window
            )
        if version == "v0.4":
            _client, server, _tr_c, _tr_s = _v04_pair(corpus, str(params["handshake_id"]))
            role = str(params.get("role", "server"))
            if role == "server":
                return server.verify_and_unpack(frame)
            if role == "client":
                client, _server, _trc, _trs = _v04_pair(corpus, str(params["handshake_id"]))
                return client.verify_and_unpack(frame)
            raise ValueError(f"unknown v0.4 role {role!r}")
        raise ValueError(f"unsupported version {version!r}")

    def _v04_sessions_for(self, corpus: Mapping[str, Any], params: Mapping[str, Any]) -> Tuple[Ntp04Session, Ntp04Session]:
        return _v04_pair(corpus, str(params["handshake_id"]))[:2]

    def execute(self, vector: Mapping[str, Any], corpus: Mapping[str, Any]) -> Dict[str, Any]:
        self.last_error = None
        version = str(vector["version"])
        op = str(vector.get("operation", "verify"))
        params = vector.get("params", {}) or {}
        if op == "verify":
            frame = bytes.fromhex(str(vector["frame_hex"]))
            try:
                unp = self._verify_frame(version, frame, params, corpus)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "error": str(exc)}
            return {"accepted": True, "unpacked": _unpacked_to_dict(unp)}
        if op == "reject_pack":
            thought = _make_thought(corpus, vector)
            try:
                if version == "v0.1":
                    ntp2_pack_holographic_frame(thought, _key_int(params))
                elif version == "v0.2":
                    ntp02_pack_frame(
                        thought, _key_bytes(params), int(params.get("kid", 1)),
                        int(params.get("seq_nonce", 1)), _basis_bytes(params),
                    )
                elif version == "v0.3":
                    ntp03_pack_frame(
                        thought, _ikm_bytes(params), int(params.get("kid", 1)),
                        int(params.get("seq_nonce", 1)), _basis_bytes(params),
                    )
                elif version == "v0.4":
                    client, _server = self._v04_sessions_for(corpus, params)
                    client.pack_frame(thought)
                else:
                    raise ValueError(f"unsupported version {version!r}")
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "error": str(exc)}
            return {"accepted": True}
        if op == "pack":
            thought = _make_thought(corpus, vector)
            try:
                if version == "v0.1":
                    key = _key_int(params)
                    frame = ntp2_pack_holographic_frame(thought, key)
                    unp = ntp2_verify_and_unpack(frame, key)
                elif version == "v0.2":
                    key = _key_bytes(params)
                    kid = int(params.get("kid", 1))
                    seq = int(params.get("seq_nonce", 1))
                    basis = _basis_bytes(params)
                    frame = ntp02_pack_frame(thought, key, kid, seq, basis)
                    unp = ntp02_verify_and_unpack(frame, kid, key, basis)
                elif version == "v0.3":
                    ikm = _ikm_bytes(params)
                    kid = int(params.get("kid", 1))
                    seq = int(params.get("seq_nonce", 1))
                    basis = _basis_bytes(params)
                    frame = ntp03_pack_frame(thought, ikm, kid, seq, basis)
                    unp = ntp03_verify_and_unpack(frame, kid, ikm, basis)
                elif version == "v0.4":
                    client, server = self._v04_sessions_for(corpus, params)
                    frame = client.pack_frame(thought)
                    unp = server.verify_and_unpack(frame)
                else:
                    raise ValueError(f"unsupported version {version!r}")
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "error": str(exc)}
            return {"accepted": True, "frame_hex": frame.hex(), "unpacked": _unpacked_to_dict(unp)}
        if op == "handshake":
            hid = str(params["handshake_id"])
            _client, _server, tr_c, tr_s = _v04_pair(corpus, hid)
            try:
                Ntp04Session.verify_peer_confirm(tr_c.s_confirm, tr_s.s_confirm)
                Ntp04Session.verify_peer_confirm(tr_s.c_confirm, tr_c.c_confirm)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "error": str(exc)}
            hs = {
                "session_id": tr_c.session_id,
                "transcript_hash_hex": tr_c.transcript_hash.hex(),
                "auth_mode": tr_c.auth_mode,
                "c_confirm_hex": tr_c.c_confirm.hex(),
                "s_confirm_hex": tr_c.s_confirm.hex(),
                "c_pub_hex": tr_c.c_pub.hex(),
                "s_pub_hex": tr_c.s_pub.hex(),
                "basis_id": tr_c.basis_id,
            }
            return {"accepted": True, "handshake": hs}
        if op == "low_order_handshake":
            spec = corpus["handshakes"][str(params["handshake_id"])]
            c_priv = bytes.fromhex(spec["client_priv_hex"])
            s_priv = bytes.fromhex(spec["server_priv_hex"])
            c_nonce = bytes.fromhex(spec["c_nonce_hex"])
            s_nonce = bytes.fromhex(spec["s_nonce_hex"])
            psk = bytes.fromhex(spec.get("psk_hex", ""))
            basis = str(spec.get("basis_descriptor", DEFAULT_BASIS_DESCRIPTOR.decode("ascii"))).encode("utf-8")
            try:
                Ntp04Session.from_handshake("server", s_priv, b"\x00" * 32, c_nonce, s_nonce, basis, psk)
                # Also verify client side rejects a low-order peer public key.
                Ntp04Session.from_handshake("client", c_priv, b"\x00" * 32, c_nonce, s_nonce, basis, psk)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "error": str(exc)}
            return {"accepted": True}
        if op == "replay":
            frame = bytes.fromhex(str(vector["frame_hex"]))
            try:
                if version in ("v0.2", "v0.3"):
                    window = Ntp02ReplayWindow()
                    self._verify_frame(version, frame, params, corpus, replay_window=window)
                elif version == "v0.4":
                    _client, server = self._v04_sessions_for(corpus, params)
                    server.verify_and_unpack(frame)
                else:
                    raise ValueError(f"replay operation unsupported for {version}")
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "setup_accepted": False, "error": str(exc)}
            try:
                if version in ("v0.2", "v0.3"):
                    self._verify_frame(version, frame, params, corpus, replay_window=window)
                else:
                    server.verify_and_unpack(frame)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "setup_accepted": True, "error": str(exc)}
            return {"accepted": True, "setup_accepted": True}
        if op == "out_of_window":
            if version not in ("v0.2", "v0.3"):
                return {"accepted": False, "setup_accepted": False, "error": "unsupported version"}
            setup_frame = bytes.fromhex(str(vector["setup_frame_hex"]))
            frame = bytes.fromhex(str(vector["frame_hex"]))
            window = Ntp02ReplayWindow()
            try:
                self._verify_frame(version, setup_frame, params, corpus, replay_window=window)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "setup_accepted": False, "error": str(exc)}
            try:
                self._verify_frame(version, frame, params, corpus, replay_window=window)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "setup_accepted": True, "error": str(exc)}
            return {"accepted": True, "setup_accepted": True}
        if op == "rotate_old_epoch":
            if version != "v0.4":
                return {"accepted": False, "setup_accepted": False, "error": "unsupported version"}
            frame = bytes.fromhex(str(vector["frame_hex"]))
            client, server = self._v04_sessions_for(corpus, params)
            try:
                server.verify_and_unpack(frame)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "setup_accepted": False, "error": str(exc)}
            client.rotate()
            server.rotate()
            try:
                server.verify_and_unpack(frame)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "setup_accepted": True, "new_epoch": server.epoch, "error": str(exc)}
            return {"accepted": True, "setup_accepted": True, "new_epoch": server.epoch}
        if op == "pack_verify_rotate":
            if version != "v0.4":
                return {"accepted": False, "error": "unsupported version"}
            thought = _make_thought(corpus, vector)
            client, server = self._v04_sessions_for(corpus, params)
            try:
                f0 = client.pack_frame(thought)
                u0 = server.verify_and_unpack(f0)
                client.rotate()
                server.rotate()
                f1 = client.pack_frame(thought)
                u1 = server.verify_and_unpack(f1)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "error": str(exc)}
            return {
                "accepted": True,
                "epochs": [int(u0.epoch), int(u1.epoch)],
                "seqs": [int(u0.seq), int(u1.seq)],
                "final_frame_hex": f1.hex(),
                "final_unpacked": _unpacked_to_dict(u1),
            }
        if op == "persist_reload":
            if version != "v0.4":
                return {"accepted": False, "error": "unsupported version"}
            thought = _make_thought(corpus, vector)
            client, server = self._v04_sessions_for(corpus, params)
            try:
                f1 = client.pack_frame(thought)
                u1 = server.verify_and_unpack(f1)
                with tempfile.TemporaryDirectory() as tmp:
                    state_path = Path(tmp) / "ntp04_state.json"
                    client.save_counter_state(state_path)
                    reloaded, _fresh_server = self._v04_sessions_for(corpus, params)
                    reloaded.load_counter_state(state_path)
                    f2 = reloaded.pack_frame(thought)
                    u2 = server.verify_and_unpack(f2)
            except ValueError as exc:
                self.last_error = str(exc)
                return {"accepted": False, "error": str(exc)}
            return {
                "accepted": True,
                "seqs": [int(u1.seq), int(u2.seq)],
                "second_frame_hex": f2.hex(),
            }
        raise ValueError(f"unknown vector operation {op!r}")


def _compare_value(actual: Any, expected: Any, path: str) -> List[str]:
    errors: List[str] = []
    if isinstance(expected, bool):
        if not isinstance(actual, bool) or actual != expected:
            errors.append(f"{path}: expected {expected!r}, got {actual!r}")
        return errors
    if expected is None:
        if actual is not None:
            errors.append(f"{path}: expected null, got {actual!r}")
        return errors
    if isinstance(expected, (int, float)):
        if isinstance(actual, bool) or not isinstance(actual, (int, float)):
            errors.append(f"{path}: expected number {expected!r}, got {actual!r}")
            return errors
        if isinstance(expected, int):
            if isinstance(actual, bool) or not isinstance(actual, (int, float)):
                errors.append(f"{path}: expected integer {expected!r}, got {actual!r}")
                return errors
            if isinstance(actual, float):
                if not math.isfinite(actual) or not actual.is_integer():
                    errors.append(f"{path}: expected integer {expected!r}, got {actual!r}")
                    return errors
                actual_int = int(actual)
            else:
                actual_int = actual
            if actual_int != expected:
                errors.append(f"{path}: expected {expected!r}, got {actual!r}")
        else:
            if not math.isfinite(float(actual)) or not math.isclose(float(actual), float(expected), rel_tol=1e-6, abs_tol=1e-6):
                errors.append(f"{path}: expected {expected!r}, got {actual!r}")
        return errors
    if isinstance(expected, str):
        if actual != expected:
            errors.append(f"{path}: expected {expected!r}, got {actual!r}")
        return errors
    if isinstance(expected, (list, tuple)):
        if not isinstance(actual, (list, tuple)) or len(actual) != len(expected):
            errors.append(f"{path}: expected sequence length {len(expected)}, got {actual!r}")
            return errors
        for idx, (a, e) in enumerate(zip(actual, expected)):
            errors.extend(_compare_value(a, e, f"{path}[{idx}]"))
        return errors
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            errors.append(f"{path}: expected object, got {actual!r}")
            return errors
        for key, value in expected.items():
            if key not in actual:
                errors.append(f"{path}.{key}: missing key in actual result")
            else:
                errors.extend(_compare_value(actual[key], value, f"{path}.{key}"))
        return errors
    if actual != expected:
        errors.append(f"{path}: expected {expected!r}, got {actual!r}")
    return errors


def run_conformance(corpus: Mapping[str, Any], target: Optional[Any] = None) -> Dict[str, Any]:
    verification = corpus.get("_verification")
    if not isinstance(verification, dict) or verification.get("verified") is not True:
        raise ValueError("corpus must be loaded via load_corpus() and manifest-verified before running")
    core_corpus = {k: v for k, v in corpus.items() if k != "_verification"}
    if canonical_json_sha256(core_corpus) != verification.get("vectors_canonical_sha256"):
        raise ValueError("corpus changed after manifest verification")
    target = target or ReferencePythonTarget()
    vectors = list(corpus.get("vectors", []))
    per_version: Dict[str, Dict[str, int]] = {
        v: {"total": 0, "positive": 0, "negative": 0, "passed": 0, "failed": 0} for v in SUPPORTED_VERSIONS
    }
    failures: List[Dict[str, Any]] = []
    counts = {
        "total": len(vectors),
        "positive_total": 0,
        "negative_total": 0,
        "positive_passed": 0,
        "negative_passed": 0,
        "negative_rejected": 0,
        "passed": 0,
        "failed": 0,
    }
    for vector in vectors:
        vid = str(vector.get("id", "<missing-id>"))
        version = str(vector.get("version", "unknown"))
        expect = vector.get("expect", {})
        expect_accepted = bool(expect.get("accepted", False))
        per_version.setdefault(version, {"total": 0, "positive": 0, "negative": 0, "passed": 0, "failed": 0})
        per_version[version]["total"] += 1
        if expect_accepted:
            counts["positive_total"] += 1
            per_version[version]["positive"] += 1
        else:
            counts["negative_total"] += 1
            per_version[version]["negative"] += 1
        try:
            result = target.execute(vector, corpus)
            if not isinstance(result, dict):
                raise TypeError(f"target returned non-dict result: {type(result).__name__}")
        except Exception as exc:  # target crash is a conformance failure, not a rejection
            result = {"accepted": None, "error": f"{type(exc).__name__}: {exc}"}
        mismatches: List[str] = []
        if "accepted" not in result:
            mismatches.append("result missing 'accepted' field")
        else:
            try:
                mismatches.extend(_compare_value(result, expect, "$"))
            except Exception as exc:
                mismatches.append(f"comparison error: {type(exc).__name__}: {exc}")
        passed = not mismatches
        if passed:
            counts["passed"] += 1
            per_version[version]["passed"] += 1
            if expect_accepted:
                counts["positive_passed"] += 1
            else:
                counts["negative_passed"] += 1
                counts["negative_rejected"] += 1
        else:
            counts["failed"] += 1
            per_version[version]["failed"] += 1
            failures.append({
                "id": vid,
                "version": version,
                "category": vector.get("category"),
                "expect_accepted": expect_accepted,
                "result": result,
                "mismatches": mismatches,
            })
    return {
        "schema_version": REPORT_SCHEMA,
        "study_id": "DRAFT-NTP-INTEROP",
        "status": "pilot",
        "evidence_class": "internal_self_reported",
        "target": {
            "name": getattr(target, "name", target.__class__.__name__),
            "independent": bool(getattr(target, "independent", False)),
            "language": getattr(target, "language", "unknown"),
        },
        "source_commit": detect_source_commit(),
        "corpus": {
            "schema": corpus.get("schema"),
            "corpus_version": corpus.get("corpus_version"),
            "status": corpus.get("status"),
            "vector_count": len(vectors),
            "verified": True,
            "vectors_file": verification.get("vectors_file"),
            "vectors_file_sha256": verification.get("vectors_file_sha256"),
            "vectors_canonical_sha256": verification.get("vectors_canonical_sha256"),
            "manifest_file": verification.get("manifest_file"),
            "manifest_sha256": verification.get("manifest_sha256"),
            "generator": verification.get("generator"),
        },
        "counts": counts,
        "per_version": per_version,
        "all_passed": counts["failed"] == 0 and counts["total"] > 0,
        "independent_implementation": bool(getattr(target, "independent", False)),
        "claim_status": (
            "reference-only self-conformance; independent implementation required before any interoperability claim"
        ),
        "failures": failures,
        "limits": [
            "Self-conformance does not prove independent interoperability, cryptographic security, or production readiness.",
            "Corpus is a draft and is not frozen until owner review and an independent implementer are recorded.",
        ],
    }
