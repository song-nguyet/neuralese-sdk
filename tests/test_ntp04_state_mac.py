"""Stdlib tests that persisted NTP v0.4 counter state is MAC-authenticated."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from neuralese_sdk.ntp02 import DEFAULT_BASIS_DESCRIPTOR
from neuralese_sdk.ntp04 import Ntp04Session
from neuralese_sdk.x25519 import x25519_public_key


class TestNtp04StateMac(unittest.TestCase):
    def test_tampered_or_unauthenticated_counter_state_rejected(self):
        c_priv = bytes([0x11]) * 32
        s_priv = bytes([0x22]) * 32
        c_nonce = bytes([0x33]) * 32
        s_nonce = bytes([0x44]) * 32
        psk = b"counter-state-mac-test"
        cli, _ = Ntp04Session.from_handshake(
            "client", c_priv, x25519_public_key(s_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        srv, _ = Ntp04Session.from_handshake(
            "server", s_priv, x25519_public_key(c_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        thought = [((i * 0.11) ** 0.5).real for i in range(64)]
        frame = cli.pack_frame(thought)
        srv.verify_and_unpack(frame)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            srv.save_counter_state(path)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(data["mac_hex"]), 64)

            tampered = dict(data)
            tampered["recv_highest"] = 0
            path.write_text(json.dumps(tampered), encoding="utf-8")
            fresh, _ = Ntp04Session.from_handshake(
                "server", s_priv, x25519_public_key(c_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
            )
            with self.assertRaises(ValueError):
                fresh.load_counter_state(path)

            no_mac = dict(data)
            no_mac.pop("mac_hex")
            path.write_text(json.dumps(no_mac), encoding="utf-8")
            with self.assertRaises(ValueError):
                fresh.load_counter_state(path)


if __name__ == "__main__":
    unittest.main()
