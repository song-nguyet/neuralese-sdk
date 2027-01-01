"""Python stdlib checks for NTP v0.6 SSPJ-mask constants, commitment, and frame header."""
from __future__ import annotations

import struct
import unittest

from neuralese_sdk import ntp06
from neuralese_sdk.ntp05 import Ntp05Context, coordinate_to_f64
from neuralese_sdk.ntp2 import sspj_sanitize_vector


class TestNtp06Helpers(unittest.TestCase):
    def test_mask_matches_sanitizer_and_python_commitment_vector(self):
        san = sspj_sanitize_vector([0.0] * 64, r_cut=32, sigma_perp=0.02, seed=20261216)
        words = []
        for v in san[32:]:
            scaled = v * (1 << 28)
            rounded = int(scaled + 0.5) if scaled >= 0 else int(scaled - 0.5)
            words.append(rounded & 0xFFFFFFFF)
        self.assertEqual(tuple(words), ntp06.NTP06_SSPJ_MASK_WORDS)
        self.assertEqual(
            ntp06.sspj_mask_f64(),
            tuple(coordinate_to_f64(w) for w in ntp06.NTP06_SSPJ_MASK_WORDS),
        )
        vec = [(i - 16) * 0.03125 for i in range(32)] + list(ntp06.sspj_mask_f64())
        ctx = Ntp05Context(session_id=0xC6A2, basis_id=0x46275B69C8950CB6, epoch=3, seq=9)
        self.assertEqual(
            ntp06.ntp06_commitment_words(vec, ctx),
            (1313528107, 216133193, 769623564, 869039398, 1865226793, 684030931, 1101937594, 1670391600),
        )
        self.assertEqual(
            ntp06.ntp06_commitment(vec, ctx).hex(),
            "2bd94a4e49eee10c0c86df2d267dcc33291a2d6fd37bc528ba3bae4130279063",
        )

    def test_parse_frame_header_accepts_only_version_07_flags_1f(self):
        frame = bytearray()
        frame += b"NTP2"
        frame += bytes([0x07, 0x1F])
        frame += struct.pack("<HHHQ", 0xC6A2, 64, 4, (3 << 48) | 9)
        frame += struct.pack("<Q", 0x46275B69C8950CB6)
        frame += struct.pack("<8I", *range(1, 9))
        frame += struct.pack("<I", 2) + b"ab"
        frame += struct.pack("<4f", 1.0, 2.0, 3.0, 4.0)
        frame += b"\x00" * 16
        header = ntp06.parse_frame_header(bytes(frame))
        self.assertEqual(header.version, 0x07)
        self.assertEqual(header.flags, 0x1F)
        self.assertEqual(header.context.session_id, 0xC6A2)
        self.assertEqual(header.context.seq, 9)
        self.assertEqual(header.proof, b"ab")
        # Version/flags mismatch is rejected.
        bad = bytearray(frame)
        bad[4] = 0x06
        with self.assertRaises(ValueError):
            ntp06.parse_frame_header(bytes(bad))
        bad = bytearray(frame)
        bad[5] = 0x1E
        with self.assertRaises(ValueError):
            ntp06.parse_frame_header(bytes(bad))


if __name__ == "__main__":
    unittest.main()
