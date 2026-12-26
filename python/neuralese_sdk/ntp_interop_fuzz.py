"""Deterministic self-consistency / fuzz harness for NTP v0.1-v0.4 (stdlib only).

This harness is a development instrument for `DRAFT-NTP-INTEROP`. It exercises reference parser,
counter, replay-window, reflection, tamper, epoch-rotation, persistence-adjacent invariants and a
simple replay-window reference model. It does **not** claim independent interoperability: an
independent implementation must be plugged in and evaluated separately.
"""
from __future__ import annotations

import hashlib
import math
import random
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from .ntp_interop import canonical_json_sha256, detect_source_commit

from .ntp02 import (
    DEFAULT_BASIS_DESCRIPTOR,
    DEFAULT_NTP02_KEY32,
    DEFAULT_NTP02_KEY_ID,
    Ntp02ReplayWindow,
    ntp02_pack_frame,
    ntp02_verify_and_unpack,
)
from .ntp03 import (
    DEFAULT_NTP03_IKM32,
    DEFAULT_NTP03_KEY_ID,
    ntp03_pack_frame,
    ntp03_verify_and_unpack,
)
from .ntp04 import Ntp04Session
from .ntp2 import (
    DEFAULT_NTP2_KEY,
    ntp2_pack_holographic_frame,
    ntp2_verify_and_unpack,
)
from .x25519 import x25519_public_key

FUZZ_SCHEMA = "neuralese.ntp-interop.fuzz.v1"
FUZZ_GENERATOR_VERSION = "ntp-interop-fuzz-v1"


class _ModelReplayWindow:
    """Tiny independent model of the 64-packet sliding-window replay rule."""

    def __init__(self) -> None:
        self.seen: set[int] = set()
        self.highest: int = 0

    def accept(self, seq: int) -> bool:
        if seq <= 0:
            return False
        if not self.seen or seq > self.highest:
            self.highest = max(self.highest, seq)
            self.seen.add(seq)
            return True
        diff = self.highest - seq
        if diff >= 64 or seq in self.seen:
            return False
        self.seen.add(seq)
        return True


def _v04_pair() -> Tuple[Ntp04Session, Ntp04Session]:
    c_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    s_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    c_pub = x25519_public_key(c_priv)
    s_pub = x25519_public_key(s_priv)
    psk = b"NTPv0.4-Fuzz-PSK"
    client, tr_c = Ntp04Session.from_handshake("client", c_priv, s_pub, b"\x11" * 32, b"\x22" * 32, DEFAULT_BASIS_DESCRIPTOR, psk)
    server, tr_s = Ntp04Session.from_handshake("server", s_priv, c_pub, b"\x11" * 32, b"\x22" * 32, DEFAULT_BASIS_DESCRIPTOR, psk)
    assert tr_c.transcript_hash == tr_s.transcript_hash
    return client, server


def _thought(rng: random.Random, n: int = 64) -> List[float]:
    if rng.random() < 0.15:
        n = rng.randint(1, 16)
    return [rng.uniform(-3.0, 3.0) for _ in range(n)]


def _mutate(frame: bytes, rng: random.Random) -> bytes:
    idx = rng.randrange(len(frame))
    bit = 1 << rng.randrange(8)
    ba = bytearray(frame)
    ba[idx] ^= bit
    return bytes(ba)


def _must_reject(call) -> Tuple[bool, str]:
    try:
        call()
    except ValueError:
        return True, ""
    except Exception as exc:
        return False, f"raised non-ValueError {type(exc).__name__}: {exc}"
    return False, "unexpectedly accepted"


def _malformed_variant(frame: bytes, version: str, rng: random.Random) -> bytes:
    mode = rng.randrange(6)
    if mode == 0:
        return frame[:-1]
    if mode == 1:
        return frame + b"\x00"
    if mode == 2:
        return bytes([frame[0] ^ 0x01]) + frame[1:]
    if mode == 3:
        return frame[:4] + bytes([0x7F]) + frame[5:]
    if mode == 4:
        return frame[:5] + bytes([frame[5] | 0x80]) + frame[6:]
    return frame[:5] + bytes([frame[5] & ~0x04]) + frame[6:]


def _check_replay_window_model(rng: random.Random) -> Tuple[bool, str]:
    rw = Ntp02ReplayWindow()
    model = _ModelReplayWindow()
    for _ in range(8):
        seq = rng.randint(1, 160)
        if rng.random() < 0.4:
            seq = max(1, rw.highest_seq - rng.randint(0, 70)) if rw.initialized else seq
        ref_ok = True
        try:
            rw.check_fresh(seq)
        except ValueError:
            ref_ok = False
        if ref_ok:
            rw.accept(seq)
        model_ok = model.accept(seq)
        if ref_ok != model_ok:
            return False, f"replay window divergence seq={seq} ref={ref_ok} model={model_ok}"
    return True, ""


def run_fuzz(seed: int = 20261226, cases: int = 10000) -> Dict[str, Any]:
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be an int")
    if not isinstance(cases, int) or isinstance(cases, bool) or cases < 1:
        raise ValueError("cases must be a positive int")
    rng = random.Random(int(seed))
    versions = ("v0.1", "v0.2", "v0.3", "v0.4")
    per_version: Dict[str, Dict[str, int]] = {v: {"cases": 0, "passed": 0, "failed": 0} for v in versions}
    categories: Dict[str, Dict[str, int]] = {}
    failures: List[Dict[str, Any]] = []
    counts = {"passed": 0, "failed": 0}
    outcomes_hash = hashlib.sha256()
    inputs_hash = hashlib.sha256()
    config_sha = canonical_json_sha256({
        "generator_version": FUZZ_GENERATOR_VERSION,
        "seed": int(seed),
        "cases": int(cases),
    })
    v04_client, v04_server = _v04_pair()
    v04_seen = 0

    def record(idx: int, version: str, category: str, passed: bool, detail: str, material: str) -> None:
        per_version[version]["cases"] += 1
        cat = categories.setdefault(category, {"cases": 0, "passed": 0, "failed": 0})
        cat["cases"] += 1
        if passed:
            per_version[version]["passed"] += 1
            cat["passed"] += 1
            counts["passed"] += 1
        else:
            per_version[version]["failed"] += 1
            cat["failed"] += 1
            counts["failed"] += 1
            if len(failures) < 25:
                failures.append({
                    "case_index": idx,
                    "version": version,
                    "category": category,
                    "detail": detail,
                })
        input_digest = hashlib.sha256(f"{idx}|{version}|{category}|{material}".encode("utf-8")).hexdigest()
        inputs_hash.update((input_digest + "\n").encode("ascii"))
        detail_digest = hashlib.sha256(detail.encode("utf-8")).hexdigest()[:16]
        outcomes_hash.update(
            f"{idx}|{version}|{category}|{int(passed)}|{input_digest}|{detail_digest}\n".encode("ascii")
        )

    for idx in range(cases):
        version = versions[idx % 4]
        pick = (idx // 4) % 10
        passed = True
        detail = ""
        category = "roundtrip"
        thought: List[float] = []
        if version == "v0.1":
            thought = _thought(rng)
            frame = ntp2_pack_holographic_frame(thought, DEFAULT_NTP2_KEY)
            if pick in (0, 6):
                category = "parser_malformed"
                bad = _malformed_variant(frame, version, rng)
                passed, detail = _must_reject(lambda: ntp2_verify_and_unpack(bad, DEFAULT_NTP2_KEY))
            elif pick == 5:
                category = "mutation"
                passed, detail = _must_reject(lambda: ntp2_verify_and_unpack(_mutate(frame, rng), DEFAULT_NTP2_KEY))
            elif pick in (4,):
                category = "wrong_key_or_auth"
                passed, detail = _must_reject(lambda: ntp2_verify_and_unpack(frame, DEFAULT_NTP2_KEY ^ 1))
            elif pick == 7:
                category = "nonfinite_pack"
                bad_thought = list(thought[:64]) + [0.0] * max(0, 64 - len(thought))
                bad_thought[0] = float("nan") if rng.random() < 0.5 else float("inf")
                passed, detail = _must_reject(lambda: ntp2_pack_holographic_frame(bad_thought, DEFAULT_NTP2_KEY))
            else:
                category = "mutation" if pick in (1, 2, 3, 8) else "roundtrip"
                try:
                    unp = ntp2_verify_and_unpack(frame, DEFAULT_NTP2_KEY)
                    if len(frame) != 52 or unp.version != 2 or unp.certified_10layer_mask != 0x03FF:
                        passed, detail = False, "unpack metadata mismatch"
                except Exception as exc:
                    passed, detail = False, f"valid v0.1 frame failed: {type(exc).__name__}: {exc}"
                if passed and category == "mutation":
                    passed, detail = _must_reject(
                        lambda: ntp2_verify_and_unpack(_mutate(frame, rng), DEFAULT_NTP2_KEY)
                    )
        elif version == "v0.2":
            seq = rng.randint(1, (1 << 40))
            thought = _thought(rng)
            frame = ntp02_pack_frame(thought, DEFAULT_NTP02_KEY32, DEFAULT_NTP02_KEY_ID, seq, DEFAULT_BASIS_DESCRIPTOR)
            if pick in (0, 6):
                category = "parser_malformed"
                bad = _malformed_variant(frame, version, rng)
                passed, detail = _must_reject(
                    lambda: ntp02_verify_and_unpack(bad, DEFAULT_NTP02_KEY_ID, DEFAULT_NTP02_KEY32, DEFAULT_BASIS_DESCRIPTOR)
                )
            elif pick == 4:
                category = "replay"
                rw = Ntp02ReplayWindow()
                try:
                    ntp02_verify_and_unpack(frame, DEFAULT_NTP02_KEY_ID, DEFAULT_NTP02_KEY32, DEFAULT_BASIS_DESCRIPTOR, rw)
                    passed, detail = _must_reject(
                        lambda: ntp02_verify_and_unpack(frame, DEFAULT_NTP02_KEY_ID, DEFAULT_NTP02_KEY32, DEFAULT_BASIS_DESCRIPTOR, rw)
                    )
                except Exception as exc:
                    passed, detail = False, f"replay setup failed: {type(exc).__name__}: {exc}"
            elif pick == 5:
                category = "replay_window_model"
                passed, detail = _check_replay_window_model(rng)
            elif pick == 7:
                category = "nonfinite_pack"
                bad_thought = list(thought)
                bad_thought[0] = float("nan")
                passed, detail = _must_reject(
                    lambda: ntp02_pack_frame(bad_thought, DEFAULT_NTP02_KEY32, DEFAULT_NTP02_KEY_ID, 1, DEFAULT_BASIS_DESCRIPTOR)
                )
            elif pick == 8:
                category = "wrong_key_or_auth"
                wrong_kid = ntp02_pack_frame(thought, DEFAULT_NTP02_KEY32, DEFAULT_NTP02_KEY_ID + 1, seq, DEFAULT_BASIS_DESCRIPTOR)
                passed, detail = _must_reject(
                    lambda: ntp02_verify_and_unpack(wrong_kid, DEFAULT_NTP02_KEY_ID, DEFAULT_NTP02_KEY32, DEFAULT_BASIS_DESCRIPTOR)
                )
            elif pick == 9:
                category = "wrong_key_or_auth"
                other_key = bytes([DEFAULT_NTP02_KEY32[0] ^ 0x01]) + DEFAULT_NTP02_KEY32[1:]
                other = ntp02_pack_frame(thought, other_key, DEFAULT_NTP02_KEY_ID, seq, DEFAULT_BASIS_DESCRIPTOR)
                passed, detail = _must_reject(
                    lambda: ntp02_verify_and_unpack(other, DEFAULT_NTP02_KEY_ID, DEFAULT_NTP02_KEY32, DEFAULT_BASIS_DESCRIPTOR)
                )
            else:
                category = "mutation" if pick in (1, 2, 3) else "roundtrip"
                rw = Ntp02ReplayWindow()
                try:
                    unp = ntp02_verify_and_unpack(frame, DEFAULT_NTP02_KEY_ID, DEFAULT_NTP02_KEY32, DEFAULT_BASIS_DESCRIPTOR, rw)
                    if unp.seq_nonce != seq or len(frame) != 76:
                        passed, detail = False, "unpack metadata mismatch"
                except Exception as exc:
                    passed, detail = False, f"valid v0.2 frame failed: {type(exc).__name__}: {exc}"
                if passed and category == "mutation":
                    passed, detail = _must_reject(
                        lambda: ntp02_verify_and_unpack(
                            _mutate(frame, rng), DEFAULT_NTP02_KEY_ID, DEFAULT_NTP02_KEY32, DEFAULT_BASIS_DESCRIPTOR
                        )
                    )
        elif version == "v0.3":
            seq = rng.randint(1, (1 << 40))
            thought = _thought(rng)
            frame = ntp03_pack_frame(thought, DEFAULT_NTP03_IKM32, DEFAULT_NTP03_KEY_ID, seq, DEFAULT_BASIS_DESCRIPTOR)
            if pick in (0, 6):
                category = "parser_malformed"
                bad = _malformed_variant(frame, version, rng)
                passed, detail = _must_reject(
                    lambda: ntp03_verify_and_unpack(bad, DEFAULT_NTP03_KEY_ID, DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR)
                )
            elif pick == 4:
                category = "replay"
                rw = Ntp02ReplayWindow()
                try:
                    ntp03_verify_and_unpack(frame, DEFAULT_NTP03_KEY_ID, DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR, rw)
                    passed, detail = _must_reject(
                        lambda: ntp03_verify_and_unpack(frame, DEFAULT_NTP03_KEY_ID, DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR, rw)
                    )
                except Exception as exc:
                    passed, detail = False, f"replay setup failed: {type(exc).__name__}: {exc}"
            elif pick == 5:
                category = "replay_window_model"
                passed, detail = _check_replay_window_model(rng)
            elif pick == 7:
                category = "nonfinite_pack"
                bad_thought = list(thought)
                bad_thought[0] = float("inf")
                passed, detail = _must_reject(
                    lambda: ntp03_pack_frame(bad_thought, DEFAULT_NTP03_IKM32, DEFAULT_NTP03_KEY_ID, 1, DEFAULT_BASIS_DESCRIPTOR)
                )
            elif pick == 8:
                category = "wrong_key_or_auth"
                wrong_kid = ntp03_pack_frame(thought, DEFAULT_NTP03_IKM32, DEFAULT_NTP03_KEY_ID + 1, seq, DEFAULT_BASIS_DESCRIPTOR)
                passed, detail = _must_reject(
                    lambda: ntp03_verify_and_unpack(wrong_kid, DEFAULT_NTP03_KEY_ID, DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR)
                )
            elif pick == 9:
                category = "wrong_key_or_auth"
                other_ikm = bytes([DEFAULT_NTP03_IKM32[0] ^ 0x01]) + DEFAULT_NTP03_IKM32[1:]
                other = ntp03_pack_frame(thought, other_ikm, DEFAULT_NTP03_KEY_ID, seq, DEFAULT_BASIS_DESCRIPTOR)
                passed, detail = _must_reject(
                    lambda: ntp03_verify_and_unpack(other, DEFAULT_NTP03_KEY_ID, DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR)
                )
            else:
                category = "mutation" if pick in (1, 2, 3) else "roundtrip"
                rw = Ntp02ReplayWindow()
                try:
                    unp = ntp03_verify_and_unpack(frame, DEFAULT_NTP03_KEY_ID, DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR, rw)
                    if unp.seq_nonce != seq or len(frame) != 76:
                        passed, detail = False, "unpack metadata mismatch"
                except Exception as exc:
                    passed, detail = False, f"valid v0.3 frame failed: {type(exc).__name__}: {exc}"
                if passed and category == "mutation":
                    passed, detail = _must_reject(
                        lambda: ntp03_verify_and_unpack(
                            _mutate(frame, rng), DEFAULT_NTP03_KEY_ID, DEFAULT_NTP03_IKM32, DEFAULT_BASIS_DESCRIPTOR
                        )
                    )
        else:  # v0.4
            v04_seen += 1
            if v04_seen % 100 == 0:
                v04_client.rotate()
                v04_server.rotate()
            thought = _thought(rng)
            if pick == 0 or pick in (5, 6):
                category = "parser_malformed"
                try:
                    frame = v04_client.pack_frame(thought)
                    bad = _malformed_variant(frame, version, rng)
                    passed, detail = _must_reject(lambda: v04_server.verify_and_unpack(bad))
                except Exception as exc:
                    passed, detail = False, f"v0.4 malformed setup failed: {type(exc).__name__}: {exc}"
            elif pick == 7:
                category = "nonfinite_pack"
                bad_thought = list(thought)
                bad_thought[0] = float("nan")
                passed, detail = _must_reject(lambda: v04_client.pack_frame(bad_thought))
            elif pick == 4:
                category = "replay"
                try:
                    frame = v04_client.pack_frame(thought)
                    v04_server.verify_and_unpack(frame)
                    passed, detail = _must_reject(lambda: v04_server.verify_and_unpack(frame))
                except Exception as exc:
                    passed, detail = False, f"v0.4 replay setup failed: {type(exc).__name__}: {exc}"
            else:
                category = "mutation" if pick in (1, 2, 3) else ("reflection" if pick == 8 else "roundtrip")
                try:
                    frame = v04_client.pack_frame(thought)
                    unp = v04_server.verify_and_unpack(frame)
                    if unp.version != 5 or len(frame) != 76:
                        passed, detail = False, "v0.4 unpack metadata mismatch"
                    if passed and category == "mutation":
                        passed, detail = _must_reject(lambda: v04_server.verify_and_unpack(_mutate(frame, rng)))
                    elif passed and category == "reflection":
                        # A client must never accept its own C2S frame as an S2C frame.
                        passed, detail = _must_reject(lambda: v04_client.verify_and_unpack(frame))
                except Exception as exc:
                    passed, detail = False, f"valid v0.4 frame failed: {type(exc).__name__}: {exc}"
        material = f"{idx}|{version}|{pick}|{rng.getstate()!r}|{thought!r}"
        record(idx, version, category, passed, detail, material)

    return {
        "schema_version": FUZZ_SCHEMA,
        "study_id": "DRAFT-NTP-INTEROP",
        "generator_version": FUZZ_GENERATOR_VERSION,
        "source_commit": detect_source_commit(),
        "seed": int(seed),
        "cases_requested": int(cases),
        "cases_executed": int(cases),
        "target": "reference-python",
        "differential_target": "reference-self-consistency",
        "independent_implementation": False,
        "counts": counts,
        "per_version": per_version,
        "categories": categories,
        "config_sha256": config_sha,
        "inputs_sha256": inputs_hash.hexdigest(),
        "outcomes_sha256": outcomes_hash.hexdigest(),
        "all_passed": counts["failed"] == 0,
        "failures": failures,
        "claim_status": (
            "self-consistency fuzz only; independent implementation differential run required for any interop claim"
        ),
        "limits": [
            "Same author implementation on both sides of self-consistency checks; not independent differential fuzzing.",
            "Replay-window model is a small local check, not a full independent NTP implementation.",
        ],
    }
