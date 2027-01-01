"""Python stdlib checks for NTP v0.8 quantized-MERA linear payload projection."""
from __future__ import annotations

import unittest

from neuralese_sdk import ntp06, ntp08
from neuralese_sdk.ntp02 import DEFAULT_BASIS_DESCRIPTOR
from neuralese_sdk.ntp04 import Ntp04Session
from neuralese_sdk.ntp05 import BABYBEAR_PRIME
from neuralese_sdk.x25519 import x25519_public_key


class TestNtp08Payload(unittest.TestCase):
    def test_mera_matrix_and_pinned_payload_vector(self):
        matrix = ntp08.mera_matrix()
        self.assertEqual(len(matrix), 4)
        self.assertTrue(all(len(r) == 64 for r in matrix))
        self.assertEqual(matrix[0][0], 817058369)
        self.assertEqual(matrix[0][16], 0)
        self.assertEqual(matrix[3][63], 17503907)
        self.assertTrue(all(0 <= c < BABYBEAR_PRIME for r in matrix for c in r))
        vec = [(i - 16) * 0.03125 for i in range(32)] + list(ntp06.sspj_mask_f64())
        self.assertEqual(
            ntp08.payload_words(vec),
            (910761952, 577513129, 792857880, 209276199),
        )
        vec2 = list(vec)
        vec2[0] += 0.03125
        self.assertNotEqual(ntp08.payload_words(vec2), ntp08.payload_words(vec))

    def test_python_frame_aead_roundtrip_and_pinned_hex(self):
        c_priv = bytes([0x75]) * 32
        s_priv = bytes([0x76]) * 32
        c_nonce = bytes([0x77]) * 32
        s_nonce = bytes([0x78]) * 32
        psk = b"ntp08-python-frame-psk"
        cli, _ = Ntp04Session.from_handshake(
            "client", c_priv, x25519_public_key(s_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        srv, _ = Ntp04Session.from_handshake(
            "server", s_priv, x25519_public_key(c_priv), c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        vec = [(i - 16) * 0.03125 for i in range(32)] + list(ntp06.sspj_mask_f64())
        proof = b"N8B1dummy"
        frame = ntp08.pack_v08_frame(cli, vec, proof)
        self.assertEqual(
            frame.hex(),
            "4e545032091faab4400004000100000000000000b60c95c8695b2746aacbb70cdb481c0f"
            "9959222b593aaf2be5b2f8470d9c5b6453ac3d4c04184e15090000004e38423164756d6d79"
            "7afb1063a5433931b463bf802d42ebc7d09092555eefb467a206d7cb2ac6d48a",
        )
        self.assertEqual(frame[4], ntp08.NTP08_WIRE_VERSION)
        self.assertEqual(frame[5], ntp08.NTP08_FLAGS)
        seen = {}

        def check_proof(commitment, context, raw_proof, payload):
            seen["payload"] = payload
            seen["proof"] = raw_proof
            return payload == (910761952, 577513129, 792857880, 209276199)

        unp = ntp08.verify_v08_frame(srv, frame, check_proof)
        self.assertEqual(unp.bulk_projection, (910761952, 577513129, 792857880, 209276199))
        self.assertEqual(seen["payload"], unp.bulk_projection)
        self.assertEqual(seen["proof"], proof)
        self.assertEqual(unp.context.seq, 1)
        with self.assertRaises(ValueError):
            ntp08.verify_v08_frame(srv, frame, check_proof)
        with self.assertRaises(ValueError):
            ntp08.verify_v08_frame(srv, frame, lambda c, ctx, p, payload: False)


if __name__ == "__main__":
    unittest.main()
