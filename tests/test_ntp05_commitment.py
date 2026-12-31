"""Stdlib tests for the independent Python NTP v0.5 commitment and frame-header parser."""
from __future__ import annotations

import math
import struct
import unittest

from neuralese_sdk.ntp02 import DEFAULT_BASIS_DESCRIPTOR
from neuralese_sdk.ntp04 import Ntp04Session
from neuralese_sdk.ntp05 import (
    BABYBEAR_PRIME,
    COORD_UNIT,
    NTP05_FLAGS,
    NTP05_FRAME_HEADER_LEN,
    NTP05_FRAME_OVERHEAD,
    NTP05_HEADER_LEN,
    NTP05_MAX_PROOF_BYTES,
    NTP05_SPONGE_BLOCKS,
    NTP05_WIRE_VERSION,
    Ntp05Context,
    build_frame_prefix,
    canonical_coordinate,
    canonical_words,
    commitment_hex,
    coordinate_limbs,
    coordinate_to_f64,
    limb_field,
    ntp05_absorb_blocks,
    ntp05_commitment,
    ntp05_commitment_words,
    ntp05_header,
    pack_v05_frame,
    parse_frame_header,
    verify_v05_frame,
)
from neuralese_sdk.x25519 import x25519_public_key


class TestNtp05Canonical(unittest.TestCase):
    def test_grid_boundaries_and_rejections(self):
        self.assertEqual(canonical_coordinate(0.0), 0)
        self.assertEqual(canonical_coordinate(COORD_UNIT), 1)
        self.assertEqual(canonical_coordinate(-COORD_UNIT), 0xFFFFFFFF)
        self.assertEqual(canonical_coordinate(4.0), 1 << 30)
        self.assertEqual(canonical_coordinate(-4.0), (-(1 << 30)) & 0xFFFFFFFF)
        for bad in (
            5.0,
            -5.0,
            math.nan,
            math.inf,
            -math.inf,
            COORD_UNIT * 0.5,
            COORD_UNIT * 1.5,
        ):
            self.assertIsNone(canonical_coordinate(bad), bad)

    def test_roundtrip_and_limbs(self):
        for value in (0.0, COORD_UNIT, -COORD_UNIT, 2.0, -2.0, 4.0, -4.0):
            word = canonical_coordinate(value)
            self.assertIsNotNone(word)
            self.assertEqual(coordinate_to_f64(word), value)
        for word in (0, 1, 0x12345678, 0x80000000, 0xFFFFFFFF):
            limbs = coordinate_limbs(word)
            raw = bytes(limb & 0xFF for limb in limbs)
            self.assertEqual(struct.unpack("<I", raw)[0], word)
            for limb in limbs:
                if limb < 0:
                    self.assertEqual(limb_field(limb), BABYBEAR_PRIME - abs(limb))
                else:
                    self.assertEqual(limb_field(limb), limb)

    def test_canonical_words_requires_exactly_64(self):
        self.assertEqual(len(canonical_words([0.0] * 64)), 64)
        with self.assertRaises(ValueError):
            canonical_words([0.0] * 63)
        with self.assertRaises(ValueError):
            canonical_words([0.0] * 64 + [0.0])


    def test_header_covers_full_u64_context(self):
        header = ntp05_header(Ntp05Context(0xFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFF, 0xFFFFFFFFFFFFFFFF))
        self.assertEqual(len(header), 46)
        self.assertEqual(list(header[32:37]), [0x7FFF, 0x7FFF, 0x7FFF, 0x7FFF, 0x000F])
        self.assertEqual(list(header[41:46]), [0x7FFF, 0x7FFF, 0x7FFF, 0x7FFF, 0x000F])


class TestNtp05Commitment(unittest.TestCase):
    def context(self) -> Ntp05Context:
        return Ntp05Context(0xC6A2, 0x46275B69C8950CB6, 3, 9)

    def vector(self):
        return [(i - 32) * 1024.0 * COORD_UNIT for i in range(64)]

    def test_conformance_vector_matches_spec(self):
        ctx = self.context()
        vector = self.vector()
        self.assertEqual(
            ntp05_commitment_words(vector, ctx),
            (
                1850592844,
                1475766099,
                117874581,
                959453231,
                1469550341,
                1925414000,
                906445514,
                1491544567,
            ),
        )
        self.assertEqual(
            commitment_hex(vector, ctx),
            "4cce4d6e5367f657959f06072f183039058f9757707cc372ca420736f729e758",
        )
        self.assertEqual(len(ntp05_commitment(vector, ctx)), 32)

    def test_context_and_coordinate_binding(self):
        ctx = self.context()
        vector = self.vector()
        base = ntp05_commitment_words(vector, ctx)
        for altered in (
            Ntp05Context(ctx.session_id ^ 1, ctx.basis_id, ctx.epoch, ctx.seq),
            Ntp05Context(ctx.session_id, ctx.basis_id ^ 1, ctx.epoch, ctx.seq),
            Ntp05Context(ctx.session_id, ctx.basis_id ^ (1 << 63), ctx.epoch, ctx.seq),
            Ntp05Context(ctx.session_id, ctx.basis_id, ctx.epoch ^ 1, ctx.seq),
            Ntp05Context(ctx.session_id, ctx.basis_id, ctx.epoch, ctx.seq ^ 1),
            Ntp05Context(ctx.session_id, ctx.basis_id, ctx.epoch, ctx.seq ^ (1 << 63)),
        ):
            self.assertNotEqual(base, ntp05_commitment_words(vector, altered))
        for index in range(64):
            altered = list(vector)
            altered[index] += 1024.0 * COORD_UNIT
            self.assertNotEqual(base, ntp05_commitment_words(altered, ctx), index)

    def test_header_and_absorb_schedule_shape(self):
        ctx = self.context()
        header = ntp05_header(ctx)
        self.assertEqual(len(header), NTP05_HEADER_LEN)
        self.assertEqual(NTP05_HEADER_LEN, 46)
        self.assertEqual(header[0], 27)
        self.assertEqual(bytes(header[1:28]), b"NTPv0.5-Poseidon2-Commit-v1")
        blocks = ntp05_absorb_blocks(canonical_words(self.vector()), ctx)
        self.assertEqual(len(blocks), NTP05_SPONGE_BLOCKS)
        self.assertTrue(all(len(block) == 15 for block in blocks))
        self.assertEqual(blocks[3][14], header[45])
        self.assertTrue(all(value == 0 for value in blocks[3][4:14]))
        for block in blocks[4:]:
            self.assertTrue(all(value == 0 for value in block[12:]))


class TestNtp05FrameHeader(unittest.TestCase):
    def context(self) -> Ntp05Context:
        return Ntp05Context(0x1234, 0x0102030405060708, 2, 7)

    def test_build_and_parse_prefix(self):
        ctx = self.context()
        commitment = (1, 2, 3, 4, 5, 6, 7, 8)
        proof = b"{}"
        prefix = build_frame_prefix(ctx, commitment, proof)
        self.assertEqual(len(prefix), NTP05_FRAME_HEADER_LEN + len(proof))
        frame = prefix + b"\x00" * 16 + b"\x11" * 16
        parsed = parse_frame_header(frame)
        self.assertEqual(parsed.version, NTP05_WIRE_VERSION)
        self.assertEqual(parsed.flags, NTP05_FLAGS)
        self.assertEqual(parsed.context, ctx)
        self.assertEqual(parsed.commitment, commitment)
        self.assertEqual(parsed.proof, proof)
        self.assertEqual(parsed.ciphertext, b"\x00" * 16)
        self.assertEqual(parsed.tag, b"\x11" * 16)
        self.assertEqual(len(frame), NTP05_FRAME_OVERHEAD + len(proof))

    def test_parse_rejects_malformed(self):
        ctx = self.context()
        commitment = (1, 2, 3, 4, 5, 6, 7, 8)
        proof = b"{}"
        prefix = bytearray(build_frame_prefix(ctx, commitment, proof))
        good = bytes(prefix) + b"\x00" * 32
        self.assertEqual(parse_frame_header(good).proof_len, 2)

        cases = []
        bad_version = bytearray(good)
        bad_version[4] = 0x05
        cases.append(bytes(bad_version))
        bad_magic = bytearray(good)
        bad_magic[0] = 0
        cases.append(bytes(bad_magic))
        reserved_flag = bytearray(good)
        reserved_flag[5] |= 0x20
        cases.append(bytes(reserved_flag))
        missing_mera = bytearray(good)
        missing_mera[5] = 0
        cases.append(bytes(missing_mera))
        noncanonical = bytearray(good)
        struct.pack_into("<I", noncanonical, 28, BABYBEAR_PRIME)
        cases.append(bytes(noncanonical))
        oversized = bytearray(good)
        struct.pack_into("<I", oversized, 60, NTP05_MAX_PROOF_BYTES + 1)
        cases.append(bytes(oversized))
        empty_proof = bytearray(good)
        struct.pack_into("<I", empty_proof, 60, 0)
        cases.append(bytes(empty_proof))
        cases.append(good[:-1])
        cases.append(good + b"\x00")
        cases.append(good[:30])
        for case in cases:
            with self.assertRaises(ValueError):
                parse_frame_header(case)

        with self.assertRaises(ValueError):
            build_frame_prefix(ctx, commitment, b"")
        with self.assertRaises(ValueError):
            build_frame_prefix(ctx, commitment, b"x" * (NTP05_MAX_PROOF_BYTES + 1))
        with self.assertRaises(ValueError):
            build_frame_prefix(ctx, (BABYBEAR_PRIME, 2, 3, 4, 5, 6, 7, 8), b"{}")
        with self.assertRaises(ValueError):
            build_frame_prefix(Ntp05Context(0x1234, 1, 2, 0), commitment, b"{}")


class TestNtp05FrameAead(unittest.TestCase):
    def sessions(self):
        c_priv = bytes([0x11]) * 32
        s_priv = bytes([0x22]) * 32
        c_pub = x25519_public_key(c_priv)
        s_pub = x25519_public_key(s_priv)
        c_nonce = bytes([0x33]) * 32
        s_nonce = bytes([0x44]) * 32
        psk = b"ntp05-frame-test-psk"
        cli, _ = Ntp04Session.from_handshake(
            "client", c_priv, s_pub, c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        srv, _ = Ntp04Session.from_handshake(
            "server", s_priv, c_pub, c_nonce, s_nonce, DEFAULT_BASIS_DESCRIPTOR, psk
        )
        return cli, srv

    def test_aead_roundtrip_and_state_safety(self):
        cli, srv = self.sessions()
        vector = [(i - 32) * 1024.0 * COORD_UNIT for i in range(64)]
        proof = b"dummy-proof-bytes"
        frame = pack_v05_frame(cli, vector, proof)
        self.assertEqual(cli.send_seq, 1)
        expected_ctx = Ntp05Context(cli.session_id, cli.basis_id, 0, 1)
        expected_commitment = ntp05_commitment_words(vector, expected_ctx)
        self.assertEqual(len(expected_commitment), 8)

        seen = {}
        def accept_all(commitment, context, raw_proof):
            seen["commitment"] = commitment
            seen["context"] = context
            seen["proof"] = raw_proof
            return True

        snapshot = (
            srv.recv_window.highest_seq,
            srv.recv_window.bitmap,
            srv.recv_window.initialized,
            srv.send_seq,
        )
        # Tampering header/commitment/proof/ciphertext/tag fails AEAD or framing.
        for offset in (28, NTP05_FRAME_HEADER_LEN, len(frame) - 17, len(frame) - 1):
            bad = bytearray(frame)
            bad[offset] ^= 1
            with self.assertRaises(ValueError):
                verify_v05_frame(srv, bytes(bad), accept_all)
        self.assertEqual(
            snapshot,
            (
                srv.recv_window.highest_seq,
                srv.recv_window.bitmap,
                srv.recv_window.initialized,
                srv.send_seq,
            ),
        )
        # Reflection: client cannot open its own C2S frame with recv key.
        with self.assertRaises(ValueError):
            verify_v05_frame(cli, frame, accept_all)
        # Proof callback rejection leaves replay state unchanged.
        with self.assertRaises(ValueError):
            verify_v05_frame(srv, frame, lambda *_args: False)
        self.assertEqual(snapshot, (srv.recv_window.highest_seq, srv.recv_window.bitmap, srv.recv_window.initialized, srv.send_seq))
        unp = verify_v05_frame(srv, frame, accept_all)
        self.assertEqual(unp.context, expected_ctx)
        self.assertEqual(unp.commitment, expected_commitment)
        self.assertEqual(seen["commitment"], expected_commitment)
        self.assertEqual(seen["context"], expected_ctx)
        self.assertEqual(seen["proof"], proof)
        self.assertEqual(len(unp.bulk_ir_state), 4)
        accepted = (
            srv.recv_window.highest_seq,
            srv.recv_window.bitmap,
            srv.recv_window.initialized,
        )
        self.assertEqual(accepted, (1, 1, True))
        with self.assertRaises(ValueError):
            verify_v05_frame(srv, frame, accept_all)
        self.assertEqual(
            accepted,
            (
                srv.recv_window.highest_seq,
                srv.recv_window.bitmap,
                srv.recv_window.initialized,
            ),
        )
        with self.assertRaises(TypeError):
            verify_v05_frame(srv, frame, None)
        with self.assertRaises(ValueError):
            pack_v05_frame(cli, vector, b"")


    def test_fuzz_frame_parser_and_verifier_never_crash_or_mutate(self):
        import random

        rng = random.Random(20261230)
        cli, srv = self.sessions()
        snapshot = (
            srv.recv_window.highest_seq,
            srv.recv_window.bitmap,
            srv.recv_window.initialized,
            srv.send_seq,
        )
        for length in (0, 1, 4, 30, 64, 95, 96, 97, 128, 256):
            for _ in range(8):
                raw = bytes(rng.randrange(256) for _ in range(length))
                with self.assertRaises(ValueError):
                    parse_frame_header(raw)
                with self.assertRaises(ValueError):
                    verify_v05_frame(srv, raw, lambda *_args: True)
        self.assertEqual(
            snapshot,
            (
                srv.recv_window.highest_seq,
                srv.recv_window.bitmap,
                srv.recv_window.initialized,
                srv.send_seq,
            ),
        )
        vector = [(i - 32) * 1024.0 * COORD_UNIT for i in range(64)]
        frame = pack_v05_frame(cli, vector, b"dummy-proof")
        for _ in range(32):
            bad = bytearray(frame)
            pos = rng.randrange(len(bad))
            bad[pos] ^= 1 << rng.randrange(8)
            with self.assertRaises(ValueError):
                verify_v05_frame(srv, bytes(bad), lambda *_args: True)
        self.assertFalse(srv.recv_window.initialized)


if __name__ == "__main__":
    unittest.main()
