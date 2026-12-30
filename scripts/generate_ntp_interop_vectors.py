#!/usr/bin/env python3
"""Generate the draft frozen NTP v0.1-v0.4 interop vector corpus + manifest.

The corpus is generated deterministically from the reference pure-Python SDK so that external
implementers have positive/negative vectors without depending on reference code. It is a draft
corpus (`DRAFT-NTP-INTEROP`), not a cryptographic audit and not a claim of independent interop.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import math
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Sequence

SDK_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SDK_ROOT / "python"))

from neuralese_sdk.ntp02 import (  # noqa: E402
    DEFAULT_BASIS_DESCRIPTOR,
    DEFAULT_NTP02_KEY32,
    DEFAULT_NTP02_KEY_ID,
    compute_basis_id,
    hmac_sha256_128,
    ntp02_pack_frame,
    ntp02_verify_and_unpack,
)
from neuralese_sdk.ntp03 import (  # noqa: E402
    DEFAULT_NTP03_IKM32,
    DEFAULT_NTP03_KEY_ID,
    chacha20_poly1305_seal,
    derive_ntp03_subkeys,
    make_ntp03_nonce,
    ntp03_pack_frame,
    ntp03_verify_and_unpack,
)
from neuralese_sdk.ntp04 import Ntp04Session  # noqa: E402
from neuralese_sdk.ntp2 import (  # noqa: E402
    DEFAULT_NTP2_KEY,
    keyed_mac64,
    ntp2_pack_holographic_frame,
    ntp2_verify_and_unpack,
)
from neuralese_sdk.x25519 import x25519_public_key  # noqa: E402

OUT_DIR = SDK_ROOT / "spec" / "ntp_interop"
CORPUS_VERSION = "2026-12-26-v1"
CORPUS_SCHEMA = "neuralese.ntp-interop.vectors.v1"
MANIFEST_SCHEMA = "neuralese.ntp-interop.manifest.v1"
BASIS_TEXT = DEFAULT_BASIS_DESCRIPTOR.decode("ascii")
WITNESS_OK = 0x03FF | (14142 << 16) | (729 << 32)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_sha256(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _canonical_sha256(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return _sha256_bytes(raw.encode("utf-8"))


def _unpacked(obj: Any) -> Dict[str, Any]:
    out = dataclasses.asdict(obj)
    if "bulk_ir_state" in out:
        out["bulk_ir_state"] = [float(x) for x in out["bulk_ir_state"]]
    return out


def _sign_v01(frame: bytes, key: int = DEFAULT_NTP2_KEY) -> bytes:
    ba = bytearray(frame)
    ba[44:52] = struct.pack("<Q", keyed_mac64(bytes(ba[:44]), key))
    return bytes(ba)


def _sign_v02(frame: bytes, key: bytes = DEFAULT_NTP02_KEY32) -> bytes:
    ba = bytearray(frame)
    ba[60:76] = hmac_sha256_128(key, bytes(ba[:60]))
    return bytes(ba)


def _craft_v03(
    *,
    flags: int = 0x1F,
    kid: int = DEFAULT_NTP03_KEY_ID,
    seq_nonce: int = 1,
    basis_descriptor: bytes = DEFAULT_BASIS_DESCRIPTOR,
    witness: int = WITNESS_OK,
    phase_commit: int = 0x3454A18ADBDB8BE0,
    payload: bytes | None = None,
) -> bytes:
    basis_id = compute_basis_id(basis_descriptor)
    keys = derive_ntp03_subkeys(DEFAULT_NTP03_IKM32, kid, basis_id)
    if payload is None:
        payload = struct.pack("<4f", 1.189133, -0.365950, 0.007759, 0.001906)
    aad = struct.pack(
        "<4sBBHHHQQQQ", b"NTP2", 0x04, flags & 0xFF, kid & 0xFFFF, 64, 4, seq_nonce & ((1 << 64) - 1),
        basis_id, phase_commit, witness & ((1 << 64) - 1),
    )
    ct, tag = chacha20_poly1305_seal(keys.aead_key, make_ntp03_nonce(keys.nonce_iv, seq_nonce), aad, payload)
    return aad + ct + tag


def _v04_sessions(spec: Dict[str, Any]) -> tuple[Ntp04Session, Ntp04Session]:
    c_priv = bytes.fromhex(spec["client_priv_hex"])
    s_priv = bytes.fromhex(spec["server_priv_hex"])
    c_pub = x25519_public_key(c_priv)
    s_pub = x25519_public_key(s_priv)
    c_nonce = bytes.fromhex(spec["c_nonce_hex"])
    s_nonce = bytes.fromhex(spec["s_nonce_hex"])
    psk = bytes.fromhex(spec["psk_hex"])
    basis = spec.get("basis_descriptor", BASIS_TEXT).encode("utf-8")
    client, tr_c = Ntp04Session.from_handshake("client", c_priv, s_pub, c_nonce, s_nonce, basis, psk)
    server, tr_s = Ntp04Session.from_handshake("server", s_priv, c_pub, c_nonce, s_nonce, basis, psk)
    if tr_c.transcript_hash != tr_s.transcript_hash or tr_c.session_id != tr_s.session_id:
        raise RuntimeError("v0.4 handshake self-check failed")
    return client, server


def _vec(
    vid: str,
    version: str,
    category: str,
    *,
    operation: str = "verify",
    frame: bytes | str | None = None,
    thought: str | None = None,
    params: Dict[str, Any] | None = None,
    expect: Dict[str, Any],
    extra: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "id": vid,
        "version": version,
        "category": category,
        "operation": operation,
        "expect": expect,
    }
    if frame is not None:
        out["frame_hex"] = frame.hex() if isinstance(frame, (bytes, bytearray)) else frame
    if thought is not None:
        out["thought"] = thought
    if params is not None:
        out["params"] = params
    if extra:
        out.update(extra)
    return out


def build_corpus() -> Dict[str, Any]:
    thoughts: Dict[str, List[float]] = {
        "cos023": [math.cos(0.23 * i) for i in range(64)],
        "sin019": [math.sin(0.19 * i) for i in range(64)],
        "zeros64": [0.0] * 64,
        "sparse_short": [0.5, -0.25, 1.0, 0.0, 2.0, -1.5, 0.125, -0.0625],
    }
    bench = {
        "client_priv_hex": "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        "server_priv_hex": "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        "c_nonce_hex": "11" * 32,
        "s_nonce_hex": "22" * 32,
        "psk_hex": b"NTPv0.4-Bench-PSK".hex(),
        "basis_descriptor": BASIS_TEXT,
    }
    other = dict(bench)
    other.update({"c_nonce_hex": "33" * 32, "s_nonce_hex": "44" * 32, "psk_hex": b"NTPv0.4-Other-PSK".hex()})
    nopsk = dict(bench)
    nopsk.update({"c_nonce_hex": "55" * 32, "s_nonce_hex": "66" * 32, "psk_hex": ""})
    handshakes = {"bench_psk": bench, "other_psk": other, "bench_nopsk": nopsk}

    vectors: List[Dict[str, Any]] = []
    v01_params = {"key_hex": f"{DEFAULT_NTP2_KEY:016x}"}
    v01_wrong_key = {"key_hex": f"{(DEFAULT_NTP2_KEY ^ 0x01):016x}"}
    v02_key = DEFAULT_NTP02_KEY32
    v02_params = {
        "key_hex": v02_key.hex(),
        "kid": DEFAULT_NTP02_KEY_ID,
        "basis_descriptor": BASIS_TEXT,
    }
    v03_ikm = DEFAULT_NTP03_IKM32
    v03_params = {
        "ikm_hex": v03_ikm.hex(),
        "kid": DEFAULT_NTP03_KEY_ID,
        "basis_descriptor": BASIS_TEXT,
    }
    v04_params = {"handshake_id": "bench_psk", "role": "server"}

    # ---------- v0.1 (wire 0x02, 52 B) ----------
    def make_v01(name: str, thought_name: str, category: str = "positive", verify_params: Dict[str, Any] | None = None):
        frame = ntp2_pack_holographic_frame(thoughts[thought_name], DEFAULT_NTP2_KEY)
        unp = ntp2_verify_and_unpack(frame, DEFAULT_NTP2_KEY)
        return _vec(
            f"v01_{name}", "v0.1", category, frame=frame, thought=thought_name,
            params=verify_params or v01_params,
            expect={"accepted": True, "unpacked": _unpacked(unp)},
        )

    base01 = ntp2_pack_holographic_frame(thoughts["cos023"], DEFAULT_NTP2_KEY)
    pack01_unp = ntp2_verify_and_unpack(base01, DEFAULT_NTP2_KEY)
    vectors.extend([
        make_v01("cos023_seq1", "cos023"),
        make_v01("sin019", "sin019"),
        make_v01("short_input", "sparse_short"),
        make_v01("zeros", "zeros64"),
        _vec("v01_pack_cos023", "v0.1", "positive", operation="pack", thought="cos023", params=v01_params,
             expect={"accepted": True, "frame_hex": base01.hex(), "unpacked": _unpacked(pack01_unp)}),
        _vec("v01_truncated_51", "v0.1", "bad_length", frame=base01[:-1], params=v01_params, expect={"accepted": False}),
        _vec("v01_oversized_53", "v0.1", "bad_length", frame=base01 + b"\x00", params=v01_params, expect={"accepted": False}),
        _vec("v01_bad_magic", "v0.1", "bad_magic", frame=bytes([base01[0] ^ 1]) + base01[1:], params=v01_params, expect={"accepted": False}),
        _vec("v01_bad_version", "v0.1", "bad_version", frame=base01[:4] + bytes([0x7F]) + base01[5:], params=v01_params, expect={"accepted": False}),
        _vec("v01_tamper_payload", "v0.1", "tamper", frame=base01[:30] + bytes([base01[30] ^ 1]) + base01[31:], params=v01_params, expect={"accepted": False}),
        _vec("v01_tamper_tag", "v0.1", "tamper", frame=base01[:-1] + bytes([base01[-1] ^ 1]), params=v01_params, expect={"accepted": False}),
        _vec("v01_wrong_key", "v0.1", "wrong_key_or_auth", frame=base01, thought="cos023", params=v01_wrong_key, expect={"accepted": False}),
        _vec("v01_nonfinite_pack", "v0.1", "nonfinite", operation="reject_pack", thought="cos023",
             params=v01_params, extra={"thought_override": {"index": 0, "value": "nan"}}, expect={"accepted": False}),
    ])

    def resign01(mutate):
        ba = bytearray(base01)
        mutate(ba)
        return _sign_v01(bytes(ba))

    vectors.extend([
        _vec("v01_reserved_flag_signed", "v0.1", "reserved_flag", frame=resign01(lambda b: b.__setitem__(5, b[5] | 0x80)), params=v01_params, expect={"accepted": False}),
        _vec("v01_missing_mera_signed", "v0.1", "missing_mera", frame=resign01(lambda b: b.__setitem__(5, b[5] & ~0x04)), params=v01_params, expect={"accepted": False}),
        _vec("v01_reserved_witness_signed", "v0.1", "policy", frame=resign01(lambda b: b.__setitem__(21, b[21] | 0x04)), params=v01_params, expect={"accepted": False}),
        _vec("v01_chsh_policy_signed", "v0.1", "policy", frame=resign01(lambda b: b.__setitem__(slice(22, 24), struct.pack("<H", 20001))), params=v01_params, expect={"accepted": False}),
        _vec("v01_heyting_policy_signed", "v0.1", "policy", frame=resign01(lambda b: b.__setitem__(24, 0xD8)), params=v01_params, expect={"accepted": False}),
        _vec("v01_nan_payload_signed", "v0.1", "nonfinite", frame=resign01(lambda b: b.__setitem__(slice(28, 32), struct.pack("<f", float("nan")))), params=v01_params, expect={"accepted": False}),
        _vec("v01_wrong_dim_signed", "v0.1", "policy", frame=resign01(lambda b: b.__setitem__(slice(6, 8), struct.pack("<H", 32))), params=v01_params, expect={"accepted": False}),
    ])

    # ---------- v0.2 (wire 0x03, 76 B HMAC) ----------
    def make_v02(name: str, thought_name: str, seq: int, category: str = "positive", verify_params: Dict[str, Any] | None = None):
        frame = ntp02_pack_frame(thoughts[thought_name], v02_key, DEFAULT_NTP02_KEY_ID, seq, DEFAULT_BASIS_DESCRIPTOR)
        unp = ntp02_verify_and_unpack(frame, DEFAULT_NTP02_KEY_ID, v02_key, DEFAULT_BASIS_DESCRIPTOR)
        return _vec(
            f"v02_{name}", "v0.2", category, frame=frame, thought=thought_name,
            params=verify_params or v02_params,
            expect={"accepted": True, "unpacked": _unpacked(unp)},
        )

    base02 = ntp02_pack_frame(thoughts["cos023"], v02_key, DEFAULT_NTP02_KEY_ID, 1, DEFAULT_BASIS_DESCRIPTOR)
    pack02 = ntp02_pack_frame(thoughts["sin019"], v02_key, DEFAULT_NTP02_KEY_ID, 2, DEFAULT_BASIS_DESCRIPTOR)
    pack02_unp = ntp02_verify_and_unpack(pack02, DEFAULT_NTP02_KEY_ID, v02_key, DEFAULT_BASIS_DESCRIPTOR)
    vectors.extend([
        make_v02("cos023_seq1", "cos023", 1),
        make_v02("sin019_seq2", "sin019", 2),
        make_v02("short_input_seq3", "sparse_short", 3),
        make_v02("max_seq_48bit", "cos023", (1 << 48) - 1),
        _vec("v02_pack_sin019_seq2", "v0.2", "positive", operation="pack", thought="sin019",
             params={**v02_params, "seq_nonce": 2},
             expect={"accepted": True, "frame_hex": pack02.hex(), "unpacked": _unpacked(pack02_unp)}),
        _vec("v02_truncated_75", "v0.2", "bad_length", frame=base02[:-1], params=v02_params, expect={"accepted": False}),
        _vec("v02_oversized_77", "v0.2", "bad_length", frame=base02 + b"\x00", params=v02_params, expect={"accepted": False}),
        _vec("v02_bad_magic", "v0.2", "bad_magic", frame=bytes([base02[0] ^ 1]) + base02[1:], params=v02_params, expect={"accepted": False}),
        _vec("v02_bad_version", "v0.2", "bad_version", frame=base02[:4] + bytes([0x7F]) + base02[5:], params=v02_params, expect={"accepted": False}),
        _vec("v02_tamper_header", "v0.2", "tamper", frame=base02[:30] + bytes([base02[30] ^ 1]) + base02[31:], params=v02_params, expect={"accepted": False}),
        _vec("v02_tamper_payload", "v0.2", "tamper", frame=base02[:45] + bytes([base02[45] ^ 1]) + base02[46:], params=v02_params, expect={"accepted": False}),
        _vec("v02_tamper_tag", "v0.2", "tamper", frame=base02[:-1] + bytes([base02[-1] ^ 1]), params=v02_params, expect={"accepted": False}),
        _vec("v02_wrong_kid_signed", "v0.2", "wrong_key_or_auth",
             frame=_sign_v02(bytes(base02[:6]) + struct.pack("<H", 99) + base02[8:]), params=v02_params, expect={"accepted": False}),
        _vec("v02_wrong_basis", "v0.2", "wrong_key_or_auth",
             frame=ntp02_pack_frame(thoughts["cos023"], v02_key, DEFAULT_NTP02_KEY_ID, 4, b"wrong-basis-descriptor"),
             params=v02_params, expect={"accepted": False}),
        _vec("v02_wrong_key_frame", "v0.2", "wrong_key_or_auth",
             frame=ntp02_pack_frame(thoughts["cos023"], b"Other-NTPv0.2-Key-32bytes-2026!"[:32], DEFAULT_NTP02_KEY_ID, 5, DEFAULT_BASIS_DESCRIPTOR),
             params=v02_params, expect={"accepted": False}),
        _vec("v02_nonfinite_pack", "v0.2", "nonfinite", operation="reject_pack", thought="cos023",
             params={**v02_params, "seq_nonce": 1}, extra={"thought_override": {"index": 1, "value": "inf"}}, expect={"accepted": False}),
    ])

    def resign02(mutate):
        ba = bytearray(base02)
        mutate(ba)
        return _sign_v02(bytes(ba))

    seq65_02 = ntp02_pack_frame(thoughts["cos023"], v02_key, DEFAULT_NTP02_KEY_ID, 65, DEFAULT_BASIS_DESCRIPTOR)
    seq1_02 = ntp02_pack_frame(thoughts["cos023"], v02_key, DEFAULT_NTP02_KEY_ID, 1, DEFAULT_BASIS_DESCRIPTOR)
    vectors.extend([
        _vec("v02_reserved_flag_signed", "v0.2", "reserved_flag", frame=resign02(lambda b: b.__setitem__(5, b[5] | 0x80)), params=v02_params, expect={"accepted": False}),
        _vec("v02_missing_mera_signed", "v0.2", "missing_mera", frame=resign02(lambda b: b.__setitem__(5, b[5] & ~0x04)), params=v02_params, expect={"accepted": False}),
        _vec("v02_reserved_witness_signed", "v0.2", "policy", frame=resign02(lambda b: b.__setitem__(slice(36, 44), struct.pack("<Q", struct.unpack("<Q", bytes(b[36:44]))[0] | (1 << 10)))), params=v02_params, expect={"accepted": False}),
        _vec("v02_chsh_policy_signed", "v0.2", "policy", frame=resign02(lambda b: b.__setitem__(slice(38, 40), struct.pack("<H", 20001))), params=v02_params, expect={"accepted": False}),
        _vec("v02_heyting_policy_signed", "v0.2", "policy", frame=resign02(lambda b: b.__setitem__(slice(40, 42), struct.pack("<H", 728))), params=v02_params, expect={"accepted": False}),
        _vec("v02_nan_payload_signed", "v0.2", "nonfinite", frame=resign02(lambda b: b.__setitem__(slice(44, 48), struct.pack("<f", float("nan")))), params=v02_params, expect={"accepted": False}),
        _vec("v02_zero_seq_signed", "v0.2", "policy", frame=resign02(lambda b: b.__setitem__(slice(12, 20), struct.pack("<Q", 0))), params=v02_params, expect={"accepted": False}),
        _vec("v02_replay_seq1", "v0.2", "replay", operation="replay", frame=seq1_02, params=v02_params,
             expect={"accepted": False, "setup_accepted": True}),
        _vec("v02_out_of_window", "v0.2", "replay", operation="out_of_window", frame=seq1_02,
             extra={"setup_frame_hex": seq65_02.hex()}, params=v02_params,
             expect={"accepted": False, "setup_accepted": True}),
    ])

    # ---------- v0.3 (wire 0x04, 76 B AEAD) ----------
    def make_v03(name: str, thought_name: str, seq: int, category: str = "positive", verify_params: Dict[str, Any] | None = None):
        frame = ntp03_pack_frame(thoughts[thought_name], v03_ikm, DEFAULT_NTP03_KEY_ID, seq, DEFAULT_BASIS_DESCRIPTOR)
        unp = ntp03_verify_and_unpack(frame, DEFAULT_NTP03_KEY_ID, v03_ikm, DEFAULT_BASIS_DESCRIPTOR)
        return _vec(
            f"v03_{name}", "v0.3", category, frame=frame, thought=thought_name,
            params=verify_params or v03_params,
            expect={"accepted": True, "unpacked": _unpacked(unp)},
        )

    base03 = ntp03_pack_frame(thoughts["cos023"], v03_ikm, DEFAULT_NTP03_KEY_ID, 1, DEFAULT_BASIS_DESCRIPTOR)
    pack03 = ntp03_pack_frame(thoughts["sin019"], v03_ikm, DEFAULT_NTP03_KEY_ID, 2, DEFAULT_BASIS_DESCRIPTOR)
    pack03_unp = ntp03_verify_and_unpack(pack03, DEFAULT_NTP03_KEY_ID, v03_ikm, DEFAULT_BASIS_DESCRIPTOR)
    vectors.extend([
        make_v03("cos023_seq1", "cos023", 1),
        make_v03("sin019_seq2", "sin019", 2),
        make_v03("short_input_seq3", "sparse_short", 3),
        make_v03("large_seq", "cos023", (1 << 40) + 7),
        _vec("v03_pack_sin019_seq2", "v0.3", "positive", operation="pack", thought="sin019",
             params={**v03_params, "seq_nonce": 2},
             expect={"accepted": True, "frame_hex": pack03.hex(), "unpacked": _unpacked(pack03_unp)}),
        _vec("v03_truncated_75", "v0.3", "bad_length", frame=base03[:-1], params=v03_params, expect={"accepted": False}),
        _vec("v03_oversized_77", "v0.3", "bad_length", frame=base03 + b"\x00", params=v03_params, expect={"accepted": False}),
        _vec("v03_bad_magic", "v0.3", "bad_magic", frame=bytes([base03[0] ^ 1]) + base03[1:], params=v03_params, expect={"accepted": False}),
        _vec("v03_bad_version", "v0.3", "bad_version", frame=base03[:4] + bytes([0x7F]) + base03[5:], params=v03_params, expect={"accepted": False}),
        _vec("v03_tamper_header", "v0.3", "tamper", frame=base03[:30] + bytes([base03[30] ^ 1]) + base03[31:], params=v03_params, expect={"accepted": False}),
        _vec("v03_tamper_ciphertext", "v0.3", "tamper", frame=base03[:45] + bytes([base03[45] ^ 1]) + base03[46:], params=v03_params, expect={"accepted": False}),
        _vec("v03_tamper_tag", "v0.3", "tamper", frame=base03[:-1] + bytes([base03[-1] ^ 1]), params=v03_params, expect={"accepted": False}),
        _vec("v03_wrong_kid", "v0.3", "wrong_key_or_auth",
             frame=ntp03_pack_frame(thoughts["cos023"], v03_ikm, 99, 2, DEFAULT_BASIS_DESCRIPTOR), params=v03_params, expect={"accepted": False}),
        _vec("v03_wrong_basis", "v0.3", "wrong_key_or_auth",
             frame=ntp03_pack_frame(thoughts["cos023"], v03_ikm, DEFAULT_NTP03_KEY_ID, 3, b"wrong-basis-descriptor"), params=v03_params, expect={"accepted": False}),
        _vec("v03_wrong_ikm", "v0.3", "wrong_key_or_auth",
             frame=ntp03_pack_frame(thoughts["cos023"], b"Other-NTPv0.3-IKM-32-bytes-2026!"[:32], DEFAULT_NTP03_KEY_ID, 4, DEFAULT_BASIS_DESCRIPTOR), params=v03_params, expect={"accepted": False}),
        _vec("v03_reserved_flag_signed", "v0.3", "reserved_flag", frame=_craft_v03(flags=0x1F | 0x80, seq_nonce=5), params=v03_params, expect={"accepted": False}),
        _vec("v03_missing_mera_signed", "v0.3", "missing_mera", frame=_craft_v03(flags=0x1F & ~0x04, seq_nonce=6), params=v03_params, expect={"accepted": False}),
        _vec("v03_zero_seq_signed", "v0.3", "policy", frame=_craft_v03(seq_nonce=0), params=v03_params, expect={"accepted": False}),
        _vec("v03_reserved_witness_signed", "v0.3", "policy", frame=_craft_v03(witness=WITNESS_OK | (1 << 10), seq_nonce=7), params=v03_params, expect={"accepted": False}),
        _vec("v03_chsh_policy_signed", "v0.3", "policy", frame=_craft_v03(witness=0x03FF | (20001 << 16) | (729 << 32), seq_nonce=8), params=v03_params, expect={"accepted": False}),
        _vec("v03_heyting_policy_signed", "v0.3", "policy", frame=_craft_v03(witness=0x03FF | (14142 << 16) | (728 << 32), seq_nonce=9), params=v03_params, expect={"accepted": False}),
        _vec("v03_nan_payload_signed", "v0.3", "nonfinite", frame=_craft_v03(seq_nonce=10, payload=struct.pack("<4f", float("nan"), 0.0, 0.0, 0.0)), params=v03_params, expect={"accepted": False}),
        _vec("v03_nonfinite_pack", "v0.3", "nonfinite", operation="reject_pack", thought="cos023",
             params={**v03_params, "seq_nonce": 1}, extra={"thought_override": {"index": 2, "value": "nan"}}, expect={"accepted": False}),
    ])
    seq65_03 = ntp03_pack_frame(thoughts["cos023"], v03_ikm, DEFAULT_NTP03_KEY_ID, 65, DEFAULT_BASIS_DESCRIPTOR)
    seq1_03 = ntp03_pack_frame(thoughts["cos023"], v03_ikm, DEFAULT_NTP03_KEY_ID, 1, DEFAULT_BASIS_DESCRIPTOR)
    vectors.extend([
        _vec("v03_replay_seq1", "v0.3", "replay", operation="replay", frame=seq1_03, params=v03_params,
             expect={"accepted": False, "setup_accepted": True}),
        _vec("v03_out_of_window", "v0.3", "replay", operation="out_of_window", frame=seq1_03,
             extra={"setup_frame_hex": seq65_03.hex()}, params=v03_params,
             expect={"accepted": False, "setup_accepted": True}),
    ])

    # ---------- v0.4 (wire 0x05, 76 B X25519 + AEAD + epoch) ----------
    c_b, s_b = _v04_sessions(bench)
    base04 = c_b.pack_frame(thoughts["cos023"])
    unp04 = s_b.verify_and_unpack(base04)
    vectors.append(_vec(
        "v04_cos023_epoch0_seq1", "v0.4", "positive", frame=base04, thought="cos023", params=v04_params,
        expect={"accepted": True, "unpacked": _unpacked(unp04)},
    ))
    vectors.append(_vec(
        "v04_pack_cos023", "v0.4", "positive", operation="pack", thought="cos023",
        params={"handshake_id": "bench_psk"},
        expect={"accepted": True, "frame_hex": base04.hex(), "unpacked": _unpacked(unp04)},
    ))
    c_b2, s_b2 = _v04_sessions(bench)
    c_b2.pack_frame(thoughts["cos023"])
    frame04_seq2 = c_b2.pack_frame(thoughts["sin019"])
    unp04_seq2 = s_b2.verify_and_unpack(frame04_seq2)
    vectors.append(_vec(
        "v04_sin019_seq2", "v0.4", "positive", frame=frame04_seq2, thought="sin019", params=v04_params,
        expect={"accepted": True, "unpacked": _unpacked(unp04_seq2)},
    ))

    # Handshake vectors (transcript, confirms, session id)
    for hid, expected_auth in (("bench_psk", 1), ("bench_nopsk", 0)):
        spec = handshakes[hid]
        c_sess, s_sess = _v04_sessions(spec)
        # Reconstruct transcript via from_handshake one more time to expose confirm values.
        c_priv = bytes.fromhex(spec["client_priv_hex"])
        s_priv = bytes.fromhex(spec["server_priv_hex"])
        _cl, tr_c = Ntp04Session.from_handshake(
            "client", c_priv, x25519_public_key(s_priv), bytes.fromhex(spec["c_nonce_hex"]),
            bytes.fromhex(spec["s_nonce_hex"]), spec.get("basis_descriptor", BASIS_TEXT).encode("utf-8"),
            bytes.fromhex(spec["psk_hex"]),
        )
        hs_expected = {
            "session_id": tr_c.session_id,
            "transcript_hash_hex": tr_c.transcript_hash.hex(),
            "auth_mode": tr_c.auth_mode,
            "c_confirm_hex": tr_c.c_confirm.hex(),
            "s_confirm_hex": tr_c.s_confirm.hex(),
            "c_pub_hex": tr_c.c_pub.hex(),
            "s_pub_hex": tr_c.s_pub.hex(),
            "basis_id": tr_c.basis_id,
        }
        assert tr_c.auth_mode == expected_auth
        vectors.append(_vec(
            f"v04_handshake_{hid}", "v0.4", "positive", operation="handshake",
            params={"handshake_id": hid}, expect={"accepted": True, "handshake": hs_expected},
        ))

    # Positive rotate + persistence scenarios
    # deterministic final epoch1 frame expected
    c_exp, s_exp = _v04_sessions(bench)
    f0 = c_exp.pack_frame(thoughts["cos023"])
    s_exp.verify_and_unpack(f0)
    c_exp.rotate()
    s_exp.rotate()
    f1 = c_exp.pack_frame(thoughts["cos023"])
    unp1 = s_exp.verify_and_unpack(f1)
    vectors.append(_vec(
        "v04_pack_verify_rotate", "v0.4", "positive", operation="pack_verify_rotate", thought="cos023",
        params={"handshake_id": "bench_psk"}, expect={
            "accepted": True, "epochs": [0, 1], "seqs": [1, 1],
            "final_frame_hex": f1.hex(), "final_unpacked": _unpacked(unp1),
        },
    ))
    c_p, s_p = _v04_sessions(bench)
    f_p1 = c_p.pack_frame(thoughts["sin019"])
    s_p.verify_and_unpack(f_p1)
    f_p2 = c_p.pack_frame(thoughts["sin019"])
    vectors.append(_vec(
        "v04_persist_reload", "v0.4", "persistence", operation="persist_reload", thought="sin019",
        params={"handshake_id": "bench_psk"}, expect={
            "accepted": True, "seqs": [1, 2], "second_frame_hex": f_p2.hex(),
        },
    ))

    # Negative static frame vectors
    other_params = {"handshake_id": "other_psk", "role": "server"}
    vectors.extend([
        _vec("v04_truncated_75", "v0.4", "bad_length", frame=base04[:-1], params=v04_params, expect={"accepted": False}),
        _vec("v04_oversized_77", "v0.4", "bad_length", frame=base04 + b"\x00", params=v04_params, expect={"accepted": False}),
        _vec("v04_bad_magic", "v0.4", "bad_magic", frame=bytes([base04[0] ^ 1]) + base04[1:], params=v04_params, expect={"accepted": False}),
        _vec("v04_bad_version", "v0.4", "bad_version", frame=base04[:4] + bytes([0x7F]) + base04[5:], params=v04_params, expect={"accepted": False}),
        _vec("v04_reserved_flag", "v0.4", "reserved_flag", frame=base04[:5] + bytes([base04[5] | 0x80]) + base04[6:], params=v04_params, expect={"accepted": False}),
        _vec("v04_missing_mera", "v0.4", "missing_mera", frame=base04[:5] + bytes([base04[5] & ~0x04]) + base04[6:], params=v04_params, expect={"accepted": False}),
        _vec("v04_tamper_header", "v0.4", "tamper", frame=base04[:30] + bytes([base04[30] ^ 1]) + base04[31:], params=v04_params, expect={"accepted": False}),
        _vec("v04_tamper_ciphertext", "v0.4", "tamper", frame=base04[:50] + bytes([base04[50] ^ 1]) + base04[51:], params=v04_params, expect={"accepted": False}),
        _vec("v04_tamper_tag", "v0.4", "tamper", frame=base04[:-1] + bytes([base04[-1] ^ 1]), params=v04_params, expect={"accepted": False}),
        _vec("v04_reflection", "v0.4", "reflection", frame=base04, thought="cos023",
             params={"handshake_id": "bench_psk", "role": "client"}, expect={"accepted": False}),
        _vec("v04_wrong_session", "v0.4", "wrong_key_or_auth", frame=base04, thought="cos023",
             params=other_params, expect={"accepted": False}),
        _vec("v04_replay_seq1", "v0.4", "replay", operation="replay", frame=base04, params=v04_params,
             expect={"accepted": False, "setup_accepted": True}),
        _vec("v04_rotate_old_epoch", "v0.4", "epoch", operation="rotate_old_epoch", frame=base04, params=v04_params,
             expect={"accepted": False, "setup_accepted": True, "new_epoch": 1}),
        _vec("v04_low_order_handshake", "v0.4", "low_order", operation="low_order_handshake",
             params={"handshake_id": "bench_psk"}, expect={"accepted": False}),
        _vec("v04_nonfinite_pack", "v0.4", "nonfinite", operation="reject_pack", thought="cos023",
             params={"handshake_id": "bench_psk"}, extra={"thought_override": {"index": 0, "value": "nan"}},
             expect={"accepted": False}),
    ])

    return {
        "schema": CORPUS_SCHEMA,
        "corpus_version": CORPUS_VERSION,
        "status": "draft_corpus_not_frozen_no_claim",
        "basis_descriptor": BASIS_TEXT,
        "thoughts": thoughts,
        "handshakes": handshakes,
        "vectors": vectors,
    }


def main() -> int:
    corpus = build_corpus()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    vectors_path = OUT_DIR / "vectors_v1.json"
    text = json.dumps(corpus, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"
    vectors_path.write_text(text, encoding="utf-8")
    by_version: Dict[str, int] = {}
    by_expect = {"accepted_true": 0, "accepted_false": 0}
    categories: Dict[str, int] = {}
    for vec in corpus["vectors"]:
        by_version[vec["version"]] = by_version.get(vec["version"], 0) + 1
        key = "accepted_true" if vec["expect"]["accepted"] else "accepted_false"
        by_expect[key] += 1
        categories[vec["category"]] = categories.get(vec["category"], 0) + 1
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "corpus_version": CORPUS_VERSION,
        "status": "draft_corpus_not_frozen_no_claim",
        "vectors_file": vectors_path.name,
        "vectors_file_sha256": _file_sha256(vectors_path),
        "vectors_canonical_sha256": _canonical_sha256(corpus),
        "counts": {
            "total": len(corpus["vectors"]),
            "by_version": dict(sorted(by_version.items())),
            "by_expect": by_expect,
            "by_category": dict(sorted(categories.items())),
        },
        "generator": "scripts/generate_ntp_interop_vectors.py",
        "note": "Draft pilot corpus for DRAFT-NTP-INTEROP; freeze only after owner review and an independent implementer is identified.",
    }
    (OUT_DIR / "manifest_v1.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(json.dumps({"vectors": str(vectors_path), "manifest": str(OUT_DIR / "manifest_v1.json"), **manifest["counts"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
