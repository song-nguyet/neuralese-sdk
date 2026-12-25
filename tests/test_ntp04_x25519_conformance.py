#!/usr/bin/env python3
"""Cross-language Rust <-> pure-Python conformance test for NTP Frame v0.4 (`wire 0x05`, 76 B):
RFC 7748 X25519 ephemeral handshake + PSK binding + directional ChaCha20-Poly1305 AEAD
+ epoch forward-ratchet + reflection/replay/tamper/low-order rejection + atomic persistent counter.
"""
from __future__ import annotations

import json
import math
import os
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SDK_ROOT / "python"))

from neuralese_sdk.ntp02 import DEFAULT_BASIS_DESCRIPTOR  # noqa: E402
from neuralese_sdk.ntp04 import Ntp04Session  # noqa: E402
from neuralese_sdk.x25519 import (  # noqa: E402
    _self_test_rfc7748,
    generate_keypair,
    x25519_public_key,
)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def post_json(url: str, payload: dict, headers: dict[str, str] | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_python_and_cli_vector_parity(cli: str) -> dict:
    _self_test_rfc7748()

    # Deterministic RFC 7748 §6.1 keys + benchmark PSK
    c_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    s_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    c_pub = x25519_public_key(c_priv)
    s_pub = x25519_public_key(s_priv)
    psk = b"NTPv0.4-Bench-PSK"

    cli_sess, tr_c = Ntp04Session.from_handshake("client", c_priv, s_pub, b"\x11" * 32, b"\x22" * 32, DEFAULT_BASIS_DESCRIPTOR, psk)
    srv_sess, tr_s = Ntp04Session.from_handshake("server", s_priv, c_pub, b"\x11" * 32, b"\x22" * 32, DEFAULT_BASIS_DESCRIPTOR, psk)
    assert tr_c.transcript_hash == tr_s.transcript_hash
    Ntp04Session.verify_peer_confirm(tr_c.s_confirm, tr_s.s_confirm)
    Ntp04Session.verify_peer_confirm(tr_s.c_confirm, tr_c.c_confirm)

    thought = [math.cos(0.23 * i) for i in range(64)]
    py_f0 = cli_sess.pack_frame(thought)
    assert len(py_f0) == 76

    # Match Rust CLI `ntp04-bench` byte-for-byte
    bench = json.loads(subprocess.check_output([cli, "ntp04-bench"], text=True))
    assert bench["epoch0_seq1_hex"] == py_f0.hex(), f"Rust != Python v0.4 frame!\nPY={py_f0.hex()}\nRS={bench['epoch0_seq1_hex']}"
    assert bench["reflection_rejected"] and bench["replay_rejected"] and bench["old_epoch_rejected"]

    xtest = json.loads(subprocess.check_output([cli, "x25519-test"], text=True))
    assert xtest["rfc7748_section61_ok"] is True

    # Atomic persistence check across Python restart
    with tempfile.TemporaryDirectory() as td:
        st_path = Path(td) / "cli_state.json"
        cli_sess.save_counter_state(st_path)
        reloaded, _ = Ntp04Session.from_handshake("client", c_priv, s_pub, b"\x11" * 32, b"\x22" * 32, DEFAULT_BASIS_DESCRIPTOR, psk)
        reloaded.load_counter_state(st_path)
        assert reloaded.send_seq == 1
        py_f1 = reloaded.pack_frame(thought)
        assert srv_sess.verify_and_unpack(py_f0).seq == 1
        assert srv_sess.verify_and_unpack(py_f1).seq == 2

    return {
        "x25519_rfc7748_exact": True,
        "ntp04_rust_python_epoch0_seq1_exact": True,
        "epoch0_seq1_hex": py_f0.hex(),
        "rust_roundtrip_us": bench["avg_pack_verify_decrypt_roundtrip_us"],
        "persistence_seq_no_reuse": True,
    }


def test_live_http_rust_python_handshake(cli: str) -> dict:
    port = pick_free_port()
    base = f"http://127.0.0.1:{port}"
    psk = b"live-loopback-psk-20261223!"
    proxy_token = os.urandom(16).hex()
    session_key = "ntp04-conformance-1"
    auth_headers = {
        "Authorization": f"Bearer {proxy_token}",
        "X-Neuralese-Session-Id": session_key,
    }
    env = os.environ.copy()
    env["NEURALESE_PSK_HEX"] = psk.hex()
    env["NEURALESE_PROXY_TOKEN"] = proxy_token
    proc = subprocess.Popen([cli, "serve-proxy", f"127.0.0.1:{port}"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        import time
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"{base}/health", timeout=2.0) as r:
                    if r.status == 200:
                        health = json.loads(r.read().decode("utf-8"))
                        break
            except Exception:
                time.sleep(0.05)
        else:
            raise RuntimeError("proxy failed to start")
        assert "v0.4" in health["ntp_spec"]

        # Unauthenticated handshake MUST be rejected (SSPJ-03)
        st_unauth, _ = post_json(f"{base}/v2/ntp04-handshake", {"c_pub_hex": "00" * 32, "c_nonce_hex": "11" * 32})
        assert st_unauth == 401

        # Low-order all-zero public key MUST be rejected
        st_bad, j_bad = post_json(f"{base}/v2/ntp04-handshake", {"c_pub_hex": "00" * 32, "c_nonce_hex": "11" * 32}, headers=auth_headers)
        assert st_bad == 400 and j_bad["handshake_ok"] is False

        # Genuine ephemeral X25519 handshake (Python client <-> Rust server)
        c_priv, c_pub = generate_keypair()
        c_nonce = os.urandom(32)
        st, hs = post_json(f"{base}/v2/ntp04-handshake", {"c_pub_hex": c_pub.hex(), "c_nonce_hex": c_nonce.hex()}, headers=auth_headers)
        assert st == 200 and hs["handshake_ok"] is True and hs["auth_mode"] == "PSK-bound"

        s_pub = bytes.fromhex(hs["s_pub_hex"])
        s_nonce = bytes.fromhex(hs["s_nonce_hex"])
        s_confirm = bytes.fromhex(hs["s_confirm_hex"])
        cli_sess, tr = Ntp04Session.from_handshake("client", c_priv, s_pub, c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk)
        Ntp04Session.verify_peer_confirm(tr.s_confirm, s_confirm)
        assert tr.session_id == hs["session_id"]
        assert tr.transcript_hash.hex() == hs["transcript_hash_hex"]
        assert hs.get("confirmed") is False and hs.get("c_confirm_required") is True

        # SSPJ-06: Before c_confirm, data/rotate endpoints and missing/wrong c_confirm MUST fail closed with 403
        thought = [math.sin(0.31 * i) for i in range(64)]
        f_c2s = cli_sess.pack_frame(thought)
        st_pre_v, _ = post_json(f"{base}/v2/ntp04-verify-unpack", {"frame_hex": f_c2s.hex()}, headers=auth_headers)
        assert st_pre_v == 403
        st_pre_p, _ = post_json(f"{base}/v2/ntp04-pack", {"thought": thought}, headers=auth_headers)
        assert st_pre_p == 403
        st_pre_r, _ = post_json(f"{base}/v2/ntp04-rotate", {}, headers=auth_headers)
        assert st_pre_r == 403
        st_c_miss, _ = post_json(f"{base}/v2/ntp04-confirm", {}, headers=auth_headers)
        assert st_c_miss == 403
        bad_confirm = bytearray(tr.c_confirm)
        bad_confirm[0] ^= 0x01
        st_c_bad, _ = post_json(f"{base}/v2/ntp04-confirm", {"c_confirm_hex": bytes(bad_confirm).hex()}, headers=auth_headers)
        assert st_c_bad == 403

        # Valid mutual c_confirm activates the session
        st_c_ok, j_c_ok = post_json(f"{base}/v2/ntp04-confirm", {"c_confirm_hex": tr.c_confirm.hex()}, headers=auth_headers)
        assert st_c_ok == 200 and j_c_ok["confirmed"] is True and j_c_ok["status"] == "active"

        # C2S Python -> Rust
        st_v, j_v = post_json(f"{base}/v2/ntp04-verify-unpack", {"frame_hex": f_c2s.hex()}, headers=auth_headers)
        assert st_v == 200 and j_v["ntp04_verified"] is True and j_v["epoch"] == 0 and j_v["seq"] == 1

        # Replay rejected
        st_r, _ = post_json(f"{base}/v2/ntp04-verify-unpack", {"frame_hex": f_c2s.hex()}, headers=auth_headers)
        assert st_r == 400

        # S2C Rust -> Python + reflection rejected by Rust server
        st_p, j_p = post_json(f"{base}/v2/ntp04-pack", {"thought": thought}, headers=auth_headers)
        assert st_p == 200 and j_p["epoch"] == 0 and j_p["seq"] == 1
        f_s2c = bytes.fromhex(j_p["frame_hex"])
        unp_s2c = cli_sess.verify_and_unpack(f_s2c)
        assert unp_s2c.epoch == 0 and unp_s2c.seq == 1
        st_ref, _ = post_json(f"{base}/v2/ntp04-verify-unpack", {"frame_hex": f_s2c.hex()}, headers=auth_headers)
        assert st_ref == 400  # reflection attack blocked!

        # 1-bit ciphertext tamper rejected
        tampered = bytearray(cli_sess.pack_frame(thought))
        tampered[52] ^= 0x08
        st_t, _ = post_json(f"{base}/v2/ntp04-verify-unpack", {"frame_hex": bytes(tampered).hex()}, headers=auth_headers)
        assert st_t == 400

        # Epoch rotation: both advance to epoch 1; old epoch-0 frame rejected; epoch-1 succeeds!
        st_rot, j_rot = post_json(f"{base}/v2/ntp04-rotate", {}, headers=auth_headers)
        assert st_rot == 200 and j_rot["epoch"] == 1
        assert cli_sess.rotate() == 1
        st_old, _ = post_json(f"{base}/v2/ntp04-verify-unpack", {"frame_hex": f_c2s.hex()}, headers=auth_headers)
        assert st_old == 400
        f_ep1 = cli_sess.pack_frame(thought)
        st_ep1, j_ep1 = post_json(f"{base}/v2/ntp04-verify-unpack", {"frame_hex": f_ep1.hex()}, headers=auth_headers)
        assert st_ep1 == 200 and j_ep1["epoch"] == 1 and j_ep1["seq"] == 1

        return {
            "unauth_rejected_401": True,
            "live_http_handshake_ok": True,
            "low_order_pubkey_rejected": True,
            "psk_confirm_verified": True,
            "c_confirm_enforced_403": True,
            "c2s_and_s2c_ok": True,
            "replay_rejected": True,
            "reflection_rejected": True,
            "tamper_rejected": True,
            "epoch_rotation_old_rejected": True,
        }
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main() -> int:
    cli = str(SDK_ROOT / "target" / "release" / "neuralese-cli")
    if not Path(cli).exists():
        cli = str(Path.home() / ".local" / "bin" / "neuralese-cli")
    r1 = test_python_and_cli_vector_parity(cli)
    r2 = test_live_http_rust_python_handshake(cli)
    print(json.dumps({"vector_parity": r1, "live_http_interop": r2}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
