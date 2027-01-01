"""Python stdlib checks for NTP v0.7 public linear payload projection."""
from __future__ import annotations

import unittest

from neuralese_sdk import ntp06, ntp07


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


if __name__ == "__main__":
    unittest.main()
