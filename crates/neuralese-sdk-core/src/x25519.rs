//! Zero-dependency, constant-time RFC 7748 `X25519` Elliptic-Curve Diffie–Hellman over Curve25519.
//!
//! Uses TweetNaCl-style 16-limb `i64` representation (`2^16` radix) for field arithmetic modulo
//! `p = 2^255 - 19`, branchless `cswap` in the 255-step Montgomery ladder, and explicit low-order
//! all-zero shared-secret rejection per RFC 7748 §6.1.
//!
//! **Notice:** Author-written educational/interoperability implementation — not formally audited
//! against microarchitectural side channels. Use an audited crate (e.g. `x25519-dalek`) in production.

pub const X25519_KEY_LEN: usize = 32;
pub const X25519_BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

type Fe = [i64; 16];

const FE_ZERO: Fe = [0; 16];
const FE_ONE: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
// (121665 = (486662 - 2) / 4) in radix 2^16: 121665 = 0x1DB41 = 0xDB41 + 1 * 2^16
const A24: Fe = [0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

#[inline]
fn car25519(o: &mut Fe) {
    for i in 0..16 {
        let c = o[i] >> 16;
        o[i] -= c << 16;
        if i < 15 {
            o[i + 1] += c;
        } else {
            o[0] += 38 * c;
        }
    }
}

#[inline(never)]
fn sel25519(p: &mut Fe, q: &mut Fe, bit: i64) {
    let mask = !((std::hint::black_box(bit)).wrapping_sub(1));
    for i in 0..16 {
        let t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

#[inline]
fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

#[inline]
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

#[inline]
fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[0..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

#[inline]
fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

/// Computes `z^(p - 2) = z^(2^255 - 21)` via fixed addition chain.
fn fe_inv(z: &Fe) -> Fe {
    let mut c = *z;
    for i in (0..=253).rev() {
        c = fe_sq(&c);
        if i != 2 && i != 4 {
            c = fe_mul(&c, z);
        }
    }
    c
}

/// Unpacks 32 little-endian bytes, masking bit 255 per RFC 7748 §5.
fn fe_from_bytes(s: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (s[2 * i] as i64) + ((s[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7FFF;
    o
}

/// Canonical constant-time encoding modulo `2^255 - 19` (matches TweetNaCl `pack25519`).
fn fe_to_bytes(n: &Fe) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xFFED;
        for i in 1..15 {
            m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xFFFF;
        }
        m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xFFFF;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xFF) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xFF) as u8;
    }
    out
}

/// Clamps a 32-byte scalar per RFC 7748 §5.
#[inline]
pub fn clamp_scalar(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// RFC 7748 §5 `X25519(k, u)` scalar multiplication (raw bytes; does not reject all-zero output).
pub fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> [u8; 32] {
    let z = clamp_scalar(*scalar);
    let x1 = fe_from_bytes(u_coord);
    let mut a = FE_ONE;
    let mut b = x1;
    let mut c = FE_ZERO;
    let mut d = FE_ONE;

    let mut swap = 0i64;
    for i in (0..=254).rev() {
        let r = ((z[i >> 3] >> (i & 7)) & 1) as i64;
        swap ^= r;
        sel25519(&mut a, &mut b, swap);
        sel25519(&mut c, &mut d, swap);
        swap = r;

        let e = fe_add(&a, &c);
        let aa = fe_sub(&a, &c);
        let f = fe_add(&b, &d);
        let bb = fe_sub(&b, &d);
        let ee = fe_sq(&e);
        let aaa = fe_sq(&aa);
        let diff = fe_sub(&ee, &aaa);
        let cb = fe_mul(&f, &aa);
        let da = fe_mul(&bb, &e);
        let mut x3 = fe_add(&cb, &da);
        let mut z3 = fe_sub(&cb, &da);
        x3 = fe_sq(&x3);
        z3 = fe_sq(&z3);
        z3 = fe_mul(&z3, &x1);
        let x2 = fe_mul(&ee, &aaa);
        let tmp = fe_mul(&diff, &A24);
        let z2 = fe_mul(&diff, &fe_add(&ee, &tmp));

        a = x2;
        c = z2;
        b = x3;
        d = z3;
    }
    sel25519(&mut a, &mut b, swap);
    sel25519(&mut c, &mut d, swap);

    let inv_c = fe_inv(&c);
    let res = fe_mul(&a, &inv_c);
    fe_to_bytes(&res)
}

/// Computes `X25519` public key from a 32-byte private scalar.
pub fn x25519_public_key(private_scalar: &[u8; 32]) -> [u8; 32] {
    x25519(private_scalar, &X25519_BASEPOINT)
}

/// RFC 7748 §6.1 safe Diffie–Hellman shared secret derivation (rejects all-zero low-order output).
pub fn x25519_diffie_hellman(private_scalar: &[u8; 32], peer_public: &[u8; 32]) -> Result<[u8; 32], String> {
    let shared = x25519(private_scalar, peer_public);
    let mut acc = 0u8;
    for &byte in &shared {
        acc |= std::hint::black_box(byte);
    }
    if std::hint::black_box(acc) == 0 {
        return Err("X25519 rejected low-order peer public key (all-zero shared secret)".to_string());
    }
    Ok(shared)
}

/// Best-effort OS CSPRNG bytes (Linux/Android `/dev/urandom` fallback; zero external crates).
pub fn os_random_32() -> Result<[u8; 32], String> {
    use std::io::Read;
    let mut out = [0u8; 32];
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("Failed to open /dev/urandom for X25519 entropy: {e}"))?;
    f.read_exact(&mut out)
        .map_err(|e| format!("Failed to read 32 random bytes: {e}"))?;
    Ok(out)
}

/// Best-effort volatile-zeroization helper for sensitive stack buffers on drop/rotate.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid aligned mutable reference within `buf`.
        unsafe { std::ptr::write_volatile(b, 0u8) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntp2_protocol::{hex_decode, hex_encode};

    fn hex32(s: &str) -> [u8; 32] {
        let v = hex_decode(s).unwrap();
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    #[test]
    fn test_rfc7748_section52_vectors_and_1000_iters() {
        // Vector 1
        let k1 = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            hex_encode(&x25519(&k1, &u1)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );

        // Vector 2 (tests high-bit masking of u_coord!)
        let k2 = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u2 = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(
            hex_encode(&x25519(&k2, &u2)),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );

        // Iterated test from RFC 7748 §5.2: k=9, u=9 for 1 and 1,000 iterations
        let mut k = X25519_BASEPOINT;
        let mut u = X25519_BASEPOINT;
        for i in 1..=1000 {
            let next = x25519(&k, &u);
            u = k;
            k = next;
            if i == 1 {
                assert_eq!(
                    hex_encode(&k),
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
                );
            }
        }
        assert_eq!(
            hex_encode(&k),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );
    }

    #[test]
    fn test_rfc7748_section61_dh_and_low_order_rejection() {
        let a_priv = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let a_pub = x25519_public_key(&a_priv);
        assert_eq!(
            hex_encode(&a_pub),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );

        let b_priv = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let b_pub = x25519_public_key(&b_priv);
        assert_eq!(
            hex_encode(&b_pub),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );

        let s_ab = x25519_diffie_hellman(&a_priv, &b_pub).unwrap();
        let s_ba = x25519_diffie_hellman(&b_priv, &a_pub).unwrap();
        assert_eq!(s_ab, s_ba);
        assert_eq!(
            hex_encode(&s_ab),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );

        // Low-order points (0, 1, Curve25519 order-8 generator) MUST be rejected!
        assert!(x25519_diffie_hellman(&a_priv, &[0u8; 32]).is_err());
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(x25519_diffie_hellman(&a_priv, &one).is_err());
        let low_order_8 = hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
        assert!(x25519_diffie_hellman(&a_priv, &low_order_8).is_err());
    }
}
