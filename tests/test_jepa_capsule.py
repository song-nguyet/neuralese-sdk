"""End-to-end JEPA capsule -> NTP v0.5 -> SSPJ firewall adapter test (stdlib only)."""
from __future__ import annotations

import json
import struct
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from neuralese_sdk.jepa_capsule import (
    JepaCapsuleError,
    jepa_capsule_pipeline,
    load_jepa_capsule,
    parse_jepa_capsule_bytes,
    route_through_sspj_proxy,
    spectral_health,
    wrap_jepa_capsule,
)
from neuralese_sdk.ntp2 import sspj_sanitize_vector

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "sample_jepa.ntp"


class _SspjHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        vec = [float(x) for x in body["vector"]]
        r_cut = len(vec) // 2
        clean = sspj_sanitize_vector(vec, r_cut=r_cut, sigma_perp=0.05, seed=20261215)
        cos = 1.0
        tail_before = sum(v * v for v in vec[r_cut:]) / max(1, len(vec) - r_cut)
        tail_after = sum(v * v for v in clean[r_cut:]) / max(1, len(clean) - r_cut)
        out = json.dumps({
            "sspj_applied": True, "dim": len(vec), "principal_rank": r_cut,
            "principal_cosine": cos, "covert_energy_before": tail_before,
            "covert_energy_after": tail_after,
            "sanitized_prefix": clean[:8],
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    def log_message(self, *_args):
        pass


class TestJepaCapsule(unittest.TestCase):
    def test_jepa_ntp_roundtrip_and_sspj_check(self):
        capsule = load_jepa_capsule(FIXTURE)
        self.assertEqual(capsule["task"], "t15")
        self.assertEqual(len(capsule["z"]), 16)
        self.assertEqual(len(capsule["spectral_rho"]), 4)
        self.assertEqual(len(capsule["sha256"]), 64)
        health = spectral_health(capsule["spectral_rho"], capsule["effective_rank"])
        self.assertTrue(health["passed"], health)
        self.assertFalse(health["false_positive"])
        wrapped = wrap_jepa_capsule(capsule)
        self.assertTrue(wrapped["aead_header_ok"])
        self.assertTrue(wrapped["commitment_ok"])
        self.assertGreater(wrapped["frame_bytes"], 96)
        self.assertEqual(len(wrapped["latent_f32_bits"]), 16)

        # Tampered capsule bytes must fail SHA validation.
        raw = bytearray(FIXTURE.read_bytes())
        raw[20] ^= 0x01
        with self.assertRaises(JepaCapsuleError):
            parse_jepa_capsule_bytes(bytes(raw))

        # Route through a loopback SSPJ proxy endpoint using the real Rust-proxy contract.
        server = HTTPServer(("127.0.0.1", 0), _SspjHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            routed = route_through_sspj_proxy(capsule, base_url=url)
            self.assertTrue(routed["proxy_roundtrip_ok"])
            self.assertTrue(routed["sspj_health_pass"])
            self.assertFalse(routed["false_positive"])
            self.assertGreaterEqual(routed["principal_cosine"], 0.0)
            pipeline = jepa_capsule_pipeline(FIXTURE, proxy_url=url)
            self.assertTrue(pipeline["proxy_connected"])
            self.assertEqual(pipeline["ntp"]["frame_hex"], wrapped["frame_hex"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
