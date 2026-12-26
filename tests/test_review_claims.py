import math
import unittest

import numpy as np

from neuralese_sdk import OllamaSafetensorsHeptalogyBridge, ntp02, ntp03, ntp04, ntp2
from neuralese_sdk.x25519 import generate_keypair


class TestReviewClaims(unittest.TestCase):
    def test_numpy_fallback_is_explicitly_uncertified(self):
        bridge = OllamaSafetensorsHeptalogyBridge(cli_binary="/definitely/not/a/native/cli")
        bridge.cli_binary = None
        result = bridge.audit_tensor(np.zeros((4, 8), dtype=np.float32), principal_rank=4)
        self.assertFalse(result["all_seven_layers_certified"])
        self.assertEqual(result["engine_mode"], "numpy_fallback_diagnostic_only")
        self.assertEqual(result["certification_status"], "not_run_native_cli_unavailable")
        self.assertFalse(result["native_cli_available"])

    def test_witness_is_exposed_as_sender_claim_in_all_codecs(self):
        thought = [math.cos(0.13 * i) for i in range(64)]

        frame_v01 = ntp2.ntp2_pack_holographic_frame(thought)
        unpacked_v01 = ntp2.ntp2_verify_and_unpack(frame_v01)
        self.assertEqual(unpacked_v01.claimed_10layer_mask, 0x03FF)
        self.assertFalse(hasattr(unpacked_v01, "certified_10layer_mask"))

        frame_v02 = ntp02.ntp02_pack_frame(thought)
        unpacked_v02 = ntp02.ntp02_verify_and_unpack(frame_v02)
        self.assertEqual(unpacked_v02.claimed_10layer_mask, 0x03FF)
        self.assertFalse(hasattr(unpacked_v02, "certified_10layer_mask"))

        frame_v03 = ntp03.ntp03_pack_frame(thought)
        unpacked_v03 = ntp03.ntp03_verify_and_unpack(frame_v03)
        self.assertEqual(unpacked_v03.claimed_10layer_mask, 0x03FF)
        self.assertFalse(hasattr(unpacked_v03, "certified_10layer_mask"))

        c_priv, c_pub = generate_keypair()
        s_priv, s_pub = generate_keypair()
        c_nonce = b"\x11" * 32
        s_nonce = b"\x22" * 32
        client, _ = ntp04.Ntp04Session.from_handshake("client", c_priv, s_pub, c_nonce, s_nonce)
        server, _ = ntp04.Ntp04Session.from_handshake("server", s_priv, c_pub, c_nonce, s_nonce)
        unpacked_v04 = server.verify_and_unpack(client.pack_frame(thought))
        self.assertEqual(unpacked_v04.claimed_10layer_mask, 0x03FF)
        self.assertFalse(hasattr(unpacked_v04, "certified_10layer_mask"))


if __name__ == "__main__":
    unittest.main()
