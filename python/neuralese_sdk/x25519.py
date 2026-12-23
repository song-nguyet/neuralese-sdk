"""Independent pure-Python stdlib implementation of RFC 7748 `X25519` over Curve25519.

Uses big-integer modular arithmetic over `p = 2^255 - 19`, constant-style Montgomery ladder swap,
high-bit masking per RFC 7748 §5, and explicit low-order all-zero shared-secret rejection per §6.1.

Author-written interoperability/research code — not audited against timing side channels.
Use `cryptography.hazmat.primitives.asymmetric.x25519` for production deployments.
"""
from __future__ import annotations

import hmac
import os

_P = (1 << 255) - 19
_A24 = 121665
X25519_BASEPOINT = b"\x09" + b"\x00" * 31


def clamp_scalar(scalar: bytes) -> int:
    if len(scalar) != 32:
        raise ValueError(f"X25519 scalar must be 32 bytes, got {len(scalar)}")
    b = bytearray(scalar)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _cswap(swap: int, x2: int, x3: int) -> tuple[int, int]:
    dummy = swap * (x2 - x3)
    return (x2 - dummy) % _P, (x3 + dummy) % _P


def x25519(scalar: bytes, u_coord: bytes) -> bytes:
    """RFC 7748 §5 scalar multiplication (raw 32-byte result)."""
    if len(u_coord) != 32:
        raise ValueError(f"X25519 u-coordinate must be 32 bytes, got {len(u_coord)}")
    k = clamp_scalar(scalar)
    ub = bytearray(u_coord)
    ub[31] &= 127  # mask unused bit 255 per RFC 7748 §5
    x1 = int.from_bytes(ub, "little") % _P

    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt

        a = (x2 + z2) % _P
        aa = (a * a) % _P
        b = (x2 - z2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x3 = pow(da + cb, 2, _P)
        z3 = (x1 * pow(da - cb, 2, _P)) % _P
        x2 = (aa * bb) % _P
        z2 = (e * (aa + _A24 * e)) % _P

    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    res = (x2 * pow(z2, _P - 2, _P)) % _P
    return res.to_bytes(32, "little")


def x25519_public_key(private_scalar: bytes) -> bytes:
    return x25519(private_scalar, X25519_BASEPOINT)


def x25519_diffie_hellman(private_scalar: bytes, peer_public: bytes) -> bytes:
    """RFC 7748 §6.1 Diffie-Hellman rejecting all-zero low-order shared secrets."""
    shared = x25519(private_scalar, peer_public)
    if hmac.compare_digest(shared, b"\x00" * 32):
        raise ValueError("X25519 rejected low-order peer public key (all-zero shared secret)")
    return shared


def generate_keypair() -> tuple[bytes, bytes]:
    priv = os.urandom(32)
    return priv, x25519_public_key(priv)


def _self_test_rfc7748() -> None:
    assert x25519(
        bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
        bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
    ).hex() == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    assert x25519(
        bytes.fromhex("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
        bytes.fromhex("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
    ).hex() == "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"

    k = X25519_BASEPOINT
    u = X25519_BASEPOINT
    for i in range(1, 1001):
        k, u = x25519(k, u), k
        if i == 1:
            assert k.hex() == "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
    assert k.hex() == "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"

    a_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    a_pub = x25519_public_key(a_priv)
    b_pub = x25519_public_key(b_priv)
    assert a_pub.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert b_pub.hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    assert x25519_diffie_hellman(a_priv, b_pub).hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    assert x25519_diffie_hellman(b_priv, a_pub) == x25519_diffie_hellman(a_priv, b_pub)
    for bad in (b"\x00" * 32, b"\x01" + b"\x00" * 31, bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")):
        try:
            x25519_diffie_hellman(a_priv, bad)
            raise AssertionError("failed to reject low-order point")
        except ValueError:
            pass


if __name__ == "__main__":
    _self_test_rfc7748()
    print("RFC 7748 X25519 Python self-test: PASS")
