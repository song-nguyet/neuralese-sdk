"""Python stdlib checks for NTP v0.7 public linear payload projection."""
from __future__ import annotations

import unittest

from neuralese_sdk import ntp06, ntp07
from neuralese_sdk.ntp02 import DEFAULT_BASIS_DESCRIPTOR
from neuralese_sdk.ntp04 import Ntp04Session
from neuralese_sdk.x25519 import x25519_public_key


class TestNtp07Payload(unittest.TestCase):
    def test_projection_matches_pinned_vector(self):
        vec = [(i - 16) * 0.03125 for i in range(32)] + list(ntp06.sspj_mask_f64())
        payload = ntp07.payload_words(vec)
        self.assertEqual(payload, (248348048, 375345159, 502342270, 629339381))
        matrix = ntp07.linear_projection_matrix()
        self.assertEqual(len(matrix), 4)
        self.assertTrue(all(len(r) == 64 for r in matrix))
        self.assertTrue(all(0 <= c < ntp06.BABYBEAR_PRIME for r in matrix for c in r))
        # A single changed hidden coordinate must change the projection.
        vec2 = list(vec)
        vec2[0] += 0.03125
        self.assertNotEqual(ntp07.payload_words(vec2), payload)

    def test_python_frame_aead_roundtrip_and_replay(self):
        c_priv = bytes([0x71]) * 32
        s_priv = bytes([0x72]) * 32
        c_nonce = bytes([0x73]) * 32
        s_nonce = bytes([0x74]) * 32
        psk = b"ntp07-python-frame-psk"
        cli, _ = Ntp04Session.from_handshake(
            "client", c_priv, x25519_public_key(s_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        srv, _ = Ntp04Session.from_handshake(
            "server", s_priv, x25519_public_key(c_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        vec = [(i - 16) * 0.03125 for i in range(32)] + list(ntp06.sspj_mask_f64())
        proof = b"N7B1dummy"
        frame = ntp07.pack_v07_frame(cli, vec, proof)
        self.assertEqual(
            frame.hex(),
            "4e545032081fc543400004000100000000000000b60c95c8695b2746708ffc16044c8e08"
            "ab59ba3cc8fb431452feec76a14f900f67b85c6fb7667500090000004e37423164756d6d79"
            "b0a07c157e3425e3ea41779f158e1a37ea11cf1fae2d0b790f7036d9f5ed3f9e",
        )
        self.assertEqual(frame[4], ntp07.NTP07_WIRE_VERSION)
        self.assertEqual(frame[5], ntp07.NTP07_FLAGS)
        seen = {}

        def check_proof(commitment, context, raw_proof, payload):
            seen["payload"] = payload
            seen["proof"] = raw_proof
            seen["context"] = context
            return payload == (248348048, 375345159, 502342270, 629339381)

        unp = ntp07.verify_v07_frame(srv, frame, check_proof)
        self.assertEqual(unp.bulk_projection, (248348048, 375345159, 502342270, 629339381))
        self.assertEqual(seen["payload"], unp.bulk_projection)
        self.assertEqual(seen["proof"], proof)
        self.assertEqual(unp.context.seq, 1)
        # Replay is rejected.
        with self.assertRaises(ValueError):
            ntp07.verify_v07_frame(srv, frame, check_proof)
        # Wrong payload callback rejects.
        cli2, _ = Ntp04Session.from_handshake(
            "client", c_priv, x25519_public_key(s_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        srv2, _ = Ntp04Session.from_handshake(
            "server", s_priv, x25519_public_key(c_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        frame2 = ntp07.pack_v07_frame(cli2, vec, proof)
        with self.assertRaises(ValueError):
            ntp07.verify_v07_frame(srv2, frame2, lambda c, ctx, p, payload: False)
        # Tampered frame fails AEAD.
        tampered = bytearray(frame2)
        tampered[-1] ^= 1
        with self.assertRaises(ValueError):
            ntp07.verify_v07_frame(srv2, bytes(tampered), check_proof)


if __name__ == "__main__":
    unittest.main()
