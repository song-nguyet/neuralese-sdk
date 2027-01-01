"""Python stdlib checks for NTP v0.8 quantized-MERA linear payload projection."""
from __future__ import annotations

import unittest

from neuralese_sdk import ntp06, ntp08
from neuralese_sdk.ntp05 import BABYBEAR_PRIME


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


if __name__ == "__main__":
    unittest.main()
