//! NTP Frame v0.3 (`wire version = 0x04`, `76` bytes little-endian) — Zero-Dependency
//! RFC 8439 `ChaCha20-Poly1305` AEAD Payload Confidentiality + RFC 5869 `HKDF-SHA-256`
//! Key Separation + TLS 1.3 XOR Sequence Nonce + 64-Packet Sliding-Window Anti-Replay.
//!
//! Resolves `NTP-v0.2.md` §5 Open Issues #1 (cleartext MERA payload confidentiality on LAN)
//! and #2 (domain-separated HKDF session key derivation bound to `kid` and `basis_id`).

use crate::decalogy_ext::mera_isometric_compress_16x;
use crate::heptalogy_pipeline::sspj_sanitize_vector;
use crate::ntp2_protocol::{
    FLAG_LINDBLAD, FLAG_MERA_16X, FLAG_RESERVED_MASK, FLAG_SPLIT_PRIVACY, FLAG_SSPJ, FLAG_TOPOS_SHEAF,
    NTP2_MAGIC, SENDER_CLAIMED_WITNESS,
};
use crate::ntp_v02::{compute_basis_id, hmac_sha256, Ntp02ReplayWindow};

pub const NTP03_WIRE_VERSION: u8 = 0x04;
pub const NTP03_FRAME_LEN: usize = 76;
pub const DEFAULT_NTP03_KEY_ID: u16 = 1;
pub const DEFAULT_NTP03_IKM32: [u8; 32] = *b"Neuralese-NTPv0.3-AEADKey-202612";

#[inline(never)]
fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut acc = 0u8;
    for i in 0..16 {
        acc |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(acc) == 0
}

/// RFC 5869 §2.2 `HKDF-Extract(salt, IKM)` using `HMAC-SHA-256`.
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let s = if salt.is_empty() { &zero_salt[..] } else { salt };
    hmac_sha256(s, ikm)
}

/// RFC 5869 §2.3 `HKDF-Expand(PRK, info, L)` using `HMAC-SHA-256`.
pub fn hkdf_expand_sha256(prk: &[u8; 32], info: &[u8], out_len: usize) -> Vec<u8> {
    assert!(out_len <= 255 * 32, "HKDF-SHA-256 out_len exceeds 255*HashLen");
    let n_blocks = (out_len + 31) / 32;
    let mut okm = Vec::with_capacity(n_blocks * 32);
    let mut prev: Vec<u8> = Vec::new();
    for counter in 1..=(n_blocks as u8) {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = hmac_sha256(prk, &msg);
        okm.extend_from_slice(&t);
        prev.clear();
        prev.extend_from_slice(&t);
    }
    okm.truncate(out_len);
    okm
}

/// Convenience RFC 5869 `HKDF-SHA-256(salt, ikm, info, L)`.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let prk = hkdf_extract_sha256(salt, ikm);
    hkdf_expand_sha256(&prk, info, out_len)
}

#[inline]
fn chacha_qr(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(16);

    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(12);

    st[a] = st[a].wrapping_add(st[b]);
    st[d] ^= st[a];
    st[d] = st[d].rotate_left(8);

    st[c] = st[c].wrapping_add(st[d]);
    st[b] ^= st[c];
    st[b] = st[b].rotate_left(7);
}

/// RFC 8439 §2.3 `ChaCha20` 64-byte block function (20 rounds).
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        let o = i * 4;
        init[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    init[12] = counter;
    for i in 0..3 {
        let o = i * 4;
        init[13 + i] = u32::from_le_bytes([nonce[o], nonce[o + 1], nonce[o + 2], nonce[o + 3]]);
    }

    let mut w = init;
    for _ in 0..10 {
        // Column rounds
        chacha_qr(&mut w, 0, 4, 8, 12);
        chacha_qr(&mut w, 1, 5, 9, 13);
        chacha_qr(&mut w, 2, 6, 10, 14);
        chacha_qr(&mut w, 3, 7, 11, 15);
        // Diagonal rounds
        chacha_qr(&mut w, 0, 5, 10, 15);
        chacha_qr(&mut w, 1, 6, 11, 12);
        chacha_qr(&mut w, 2, 7, 8, 13);
        chacha_qr(&mut w, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = w[i].wrapping_add(init[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// RFC 8439 §2.4 `ChaCha20` stream XOR (`counter` increments per 64-byte block).
pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (blk_idx, chunk) in data.chunks(64).enumerate() {
        let ks = chacha20_block(key, initial_counter.wrapping_add(blk_idx as u32), nonce);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// RFC 8439 §2.5 `Poly1305` 128-bit MAC over `msg` using 32-byte one-time key `otk` (5×26-bit limb arithmetic).
pub fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    // RFC 8439 §2.5.1 clamp(r)
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r_u128 = u128::from_le_bytes(r_bytes);
    let r0 = (r_u128 & 0x03ff_ffff) as u64;
    let r1 = ((r_u128 >> 26) & 0x03ff_ffff) as u64;
    let r2 = ((r_u128 >> 52) & 0x03ff_ffff) as u64;
    let r3 = ((r_u128 >> 78) & 0x03ff_ffff) as u64;
    let r4 = ((r_u128 >> 104) & 0x03ff_ffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;

    for chunk in msg.chunks(16) {
        let mut buf = [0u8; 17];
        buf[..chunk.len()].copy_from_slice(chunk);
        buf[chunk.len()] = 0x01;

        let mut lo_bytes = [0u8; 16];
        lo_bytes.copy_from_slice(&buf[0..16]);
        let lo = u128::from_le_bytes(lo_bytes);

        h0 += (lo & 0x03ff_ffff) as u64;
        h1 += ((lo >> 26) & 0x03ff_ffff) as u64;
        h2 += ((lo >> 52) & 0x03ff_ffff) as u64;
        h3 += ((lo >> 78) & 0x03ff_ffff) as u64;
        h4 += ((lo >> 104) as u64) | ((buf[16] as u64) << 24);

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let mut d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let mut d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let mut d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let mut d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut c = (d0 >> 26) as u64;
        h0 = (d0 as u64) & 0x03ff_ffff;
        d1 += c as u128;

        c = (d1 >> 26) as u64;
        h1 = (d1 as u64) & 0x03ff_ffff;
        d2 += c as u128;

        c = (d2 >> 26) as u64;
        h2 = (d2 as u64) & 0x03ff_ffff;
        d3 += c as u128;

        c = (d3 >> 26) as u64;
        h3 = (d3 as u64) & 0x03ff_ffff;
        d4 += c as u128;

        c = (d4 >> 26) as u64;
        h4 = (d4 as u64) & 0x03ff_ffff;
        h0 += c * 5;

        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    // Final full reduction modulo 2^130 - 5
    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;

    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;

    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;

    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;

    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;

    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;

    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;

    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;

    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    h0 = (h0 & !mask) | (g0 & mask);
    h1 = (h1 & !mask) | (g1 & mask);
    h2 = (h2 & !mask) | (g2 & mask);
    h3 = (h3 & !mask) | (g3 & mask);
    h4 = (h4 & !mask) | (g4 & mask);

    let h_mod_2_128 = (h0 as u128)
        | ((h1 as u128) << 26)
        | ((h2 as u128) << 52)
        | ((h3 as u128) << 78)
        | (((h4 & 0x00ff_ffff) as u128) << 104);

    let mut s_bytes = [0u8; 16];
    s_bytes.copy_from_slice(&otk[16..32]);
    let s_u128 = u128::from_le_bytes(s_bytes);

    h_mod_2_128.wrapping_add(s_u128).to_le_bytes()
}

fn compute_aead_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[0..32]);

    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(aad.len() + aad_pad, 0u8);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(aad.len() + aad_pad + ciphertext.len() + ct_pad, 0u8);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());

    poly1305_mac(&otk, &mac_data)
}

/// RFC 8439 §2.8 `ChaCha20-Poly1305` AEAD seal -> `(ciphertext, tag16)`.
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let ciphertext = chacha20_xor(key, 1, nonce, plaintext);
    let tag = compute_aead_tag(key, nonce, aad, &ciphertext);
    (ciphertext, tag)
}

/// RFC 8439 §2.8 `ChaCha20-Poly1305` AEAD open (verifies Poly1305 tag in constant time BEFORE decrypting).
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let expected = compute_aead_tag(key, nonce, aad, ciphertext);
    if !constant_time_eq_16(&expected, tag) {
        return Err("NTP v0.3 ChaCha20-Poly1305 AEAD tag authentication failed".to_string());
    }
    Ok(chacha20_xor(key, 1, nonce, ciphertext))
}

#[derive(Debug, Clone)]
pub struct Ntp03DerivedKeys {
    pub aead_key: [u8; 32],
    pub nonce_iv: [u8; 12],
    pub commit_key: [u8; 32],
}

/// Derives domain-separated AEAD key, 96-bit static IV, and phase-commitment HMAC key via RFC 5869 `HKDF-SHA-256`.
pub fn derive_ntp03_subkeys(ikm: &[u8], kid: u16, basis_id: u64) -> Ntp03DerivedKeys {
    let mut salt = [0u8; 10];
    salt[0..2].copy_from_slice(&kid.to_le_bytes());
    salt[2..10].copy_from_slice(&basis_id.to_le_bytes());
    let prk = hkdf_extract_sha256(&salt, ikm);

    let ak_vec = hkdf_expand_sha256(&prk, b"NTPv0.3-ChaCha20Poly1305-Key", 32);
    let iv_vec = hkdf_expand_sha256(&prk, b"NTPv0.3-ChaCha20Poly1305-IV12", 12);
    let ck_vec = hkdf_expand_sha256(&prk, b"NTPv0.3-PhaseCommit-HMAC", 32);

    let mut aead_key = [0u8; 32];
    aead_key.copy_from_slice(&ak_vec);
    let mut nonce_iv = [0u8; 12];
    nonce_iv.copy_from_slice(&iv_vec);
    let mut commit_key = [0u8; 32];
    commit_key.copy_from_slice(&ck_vec);

    Ntp03DerivedKeys {
        aead_key,
        nonce_iv,
        commit_key,
    }
}

/// TLS 1.3 (RFC 8446 §5.3) per-record nonce: `nonce_iv XOR (0x00000000 || seq_nonce_le64)`.
pub fn make_ntp03_nonce(nonce_iv: &[u8; 12], seq_nonce: u64) -> [u8; 12] {
    let mut nonce = *nonce_iv;
    let seq_bytes = seq_nonce.to_le_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

fn compute_phase_commit(vec64: &[f64], commit_key: &[u8; 32]) -> u64 {
    let mut re = 0.0_f64;
    let mut im = 0.0_f64;
    let n = vec64.len().max(1) as f64;
    for (k, &v) in vec64.iter().enumerate() {
        let ang = (k as f64) * std::f64::consts::TAU / n;
        re += v * ang.cos();
        im += v * ang.sin();
    }
    let phase_q = ((im.atan2(re) + std::f64::consts::PI) * 1_000_000.0) as u64;
    let norm_q = (vec64.iter().map(|x| x * x).sum::<f64>().sqrt() * 1_000_000.0) as u64;
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&phase_q.to_le_bytes());
    buf[8..16].copy_from_slice(&norm_q.to_le_bytes());
    let mac = hmac_sha256(commit_key, &buf);
    u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7]])
}

#[derive(Debug, Clone)]
pub struct Ntp03UnpackedFrame {
    pub version: u8,
    pub flags: u8,
    pub kid: u16,
    pub boundary_dim: u16,
    pub bulk_ir_dim: u16,
    pub seq_nonce: u64,
    pub basis_id: u64,
    pub phase_commit: u64,
    pub claimed_10layer_mask: u16,
    pub chsh_x10000: u16,
    pub heyting_triples: u16,
    pub bulk_ir_state: [f32; 4],
}

/// Packs and encrypts a 64-D thought into a 76-byte `NTP Frame v0.3` (`wire version = 0x04`)
/// sealed with RFC 8439 `ChaCha20-Poly1305` AEAD + RFC 5869 `HKDF-SHA-256`.
pub fn ntp03_pack_frame(
    raw_thought: &[f64],
    ikm: &[u8],
    kid: u16,
    seq_nonce: u64,
    basis_descriptor: &[u8],
) -> Result<Vec<u8>, String> {
    if seq_nonce == 0 {
        return Err("NTP v0.3 seq_nonce must be >= 1".to_string());
    }
    if raw_thought.iter().take(64).any(|v| !v.is_finite()) {
        return Err("NTP v0.3 input thought contains non-finite (NaN/Inf) value".to_string());
    }
    let mut padded = vec![0.0_f64; 64];
    for (i, &v) in raw_thought.iter().take(64).enumerate() {
        padded[i] = v;
    }
    let (sanitized, _) = sspj_sanitize_vector(&padded, 32, 0.02, 20261216);
    let (bulk_ir, _) = mera_isometric_compress_16x(&sanitized);
    let basis_id = compute_basis_id(basis_descriptor);
    let keys = derive_ntp03_subkeys(ikm, kid, basis_id);
    let phase_commit = compute_phase_commit(&sanitized, &keys.commit_key);

    let flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
    let witness = SENDER_CLAIMED_WITNESS;

    let mut aad = Vec::with_capacity(44);
    aad.extend_from_slice(&NTP2_MAGIC);                   // [0..4]
    aad.push(NTP03_WIRE_VERSION);                         // [4] = 0x04
    aad.push(flags);                                      // [5] = 0x1F
    aad.extend_from_slice(&kid.to_le_bytes());            // [6..8]
    aad.extend_from_slice(&64_u16.to_le_bytes());         // [8..10]
    aad.extend_from_slice(&4_u16.to_le_bytes());          // [10..12]
    aad.extend_from_slice(&seq_nonce.to_le_bytes());      // [12..20]
    aad.extend_from_slice(&basis_id.to_le_bytes());       // [20..28]
    aad.extend_from_slice(&phase_commit.to_le_bytes());   // [28..36]
    aad.extend_from_slice(&witness.to_le_bytes());        // [36..44]

    let mut pt = [0u8; 16];
    for (idx, &val) in bulk_ir.iter().enumerate() {
        pt[idx * 4..(idx + 1) * 4].copy_from_slice(&(val as f32).to_le_bytes());
    }

    let nonce = make_ntp03_nonce(&keys.nonce_iv, seq_nonce);
    let (ciphertext, tag) = chacha20_poly1305_seal(&keys.aead_key, &nonce, &aad, &pt);

    let mut frame = Vec::with_capacity(NTP03_FRAME_LEN);
    frame.extend_from_slice(&aad);         // [0..44]  44B AAD header
    frame.extend_from_slice(&ciphertext);  // [44..60] 16B ChaCha20 encrypted MERA payload
    frame.extend_from_slice(&tag);         // [60..76] 16B Poly1305 authentication tag
    Ok(frame)
}

/// Verifies and decrypts a 76-byte `NTP Frame v0.3` (`ChaCha20-Poly1305` AEAD verify-before-decrypt,
/// constant-time tag check, anti-replay `seq_nonce`, `basis_id` check, witness check, and finite `f32` payload check).
pub fn ntp03_verify_and_unpack(
    frame: &[u8],
    expected_kid: u16,
    ikm: &[u8],
    expected_basis_descriptor: &[u8],
    mut replay_window: Option<&mut Ntp02ReplayWindow>,
) -> Result<Ntp03UnpackedFrame, String> {
    if frame.len() != NTP03_FRAME_LEN {
        return Err(format!("NTP v0.3 frame length {} != 76 bytes", frame.len()));
    }
    if frame[0..4] != NTP2_MAGIC {
        return Err("Invalid NTP magic bytes".to_string());
    }
    let version = frame[4];
    if version != NTP03_WIRE_VERSION {
        return Err(format!("Unsupported NTP v0.3 wire version 0x{version:02x}"));
    }
    let flags = frame[5];
    if (flags & FLAG_RESERVED_MASK) != 0 {
        return Err(format!("NTP v0.3 reserved flag bits non-zero: 0x{flags:02x}"));
    }
    if (flags & FLAG_MERA_16X) == 0 {
        return Err("NTP v0.3 missing required FLAG_MERA_16X (0x04)".to_string());
    }
    let kid = u16::from_le_bytes([frame[6], frame[7]]);
    if kid != expected_kid {
        return Err(format!("NTP v0.3 unknown/mismatched kid={kid} (expected {expected_kid})"));
    }

    let boundary_dim = u16::from_le_bytes([frame[8], frame[9]]);
    let bulk_ir_dim = u16::from_le_bytes([frame[10], frame[11]]);
    if (boundary_dim, bulk_ir_dim) != (64, 4) {
        return Err(format!("NTP v0.3 dimension mismatch ({boundary_dim}, {bulk_ir_dim}) != (64, 4)"));
    }

    let seq_nonce = u64::from_le_bytes([
        frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
    ]);
    if seq_nonce == 0 {
        return Err("NTP v0.3 seq_nonce=0 is invalid".to_string());
    }

    let basis_id = u64::from_le_bytes([
        frame[20], frame[21], frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    ]);
    let expected_basis_id = compute_basis_id(expected_basis_descriptor);
    if basis_id != expected_basis_id {
        return Err(format!(
            "NTP v0.3 subspace basis_id mismatch: got 0x{basis_id:016x}, expected 0x{expected_basis_id:016x}"
        ));
    }

    let keys = derive_ntp03_subkeys(ikm, kid, basis_id);
    let nonce = make_ntp03_nonce(&keys.nonce_iv, seq_nonce);
    let mut got_tag = [0u8; 16];
    got_tag.copy_from_slice(&frame[60..76]);

    // Constant-time Poly1305 verification BEFORE replay state mutation or payload interpretation!
    let pt = chacha20_poly1305_open(&keys.aead_key, &nonce, &frame[0..44], &frame[44..60], &got_tag)?;

    if let Some(ref rw) = replay_window {
        rw.check_fresh(seq_nonce)?;
    }

    let phase_commit = u64::from_le_bytes([
        frame[28], frame[29], frame[30], frame[31], frame[32], frame[33], frame[34], frame[35],
    ]);
    let witness = u64::from_le_bytes([
        frame[36], frame[37], frame[38], frame[39], frame[40], frame[41], frame[42], frame[43],
    ]);
    if (witness & 0xFFFF_0000_0000_FC00) != 0 {
        return Err("NTP v0.3 reserved witness bits non-zero".to_string());
    }
    let mask10 = (witness & 0x03FF) as u16;
    let chsh_x10000 = ((witness >> 16) & 0xFFFF) as u16;
    let heyting = ((witness >> 32) & 0xFFFF) as u16;
    if mask10 != 0x03FF || chsh_x10000 > 20000 || heyting != 729 {
        return Err("NTP v0.3 sender-claimed witness compatibility policy violation (not remote attestation)".to_string());
    }

    let mut bulk_ir_state = [0.0f32; 4];
    for idx in 0..4 {
        let off = idx * 4;
        let val = f32::from_le_bytes([pt[off], pt[off + 1], pt[off + 2], pt[off + 3]]);
        if !val.is_finite() {
            return Err(format!("NTP v0.3 decrypted non-finite payload float at index {idx}"));
        }
        bulk_ir_state[idx] = val;
    }

    if let Some(ref mut rw) = replay_window {
        rw.accept(seq_nonce);
    }

    Ok(Ntp03UnpackedFrame {
        version,
        flags,
        kid,
        boundary_dim,
        bulk_ir_dim,
        seq_nonce,
        basis_id,
        phase_commit,
        claimed_10layer_mask: mask10,
        chsh_x10000,
        heyting_triples: heyting,
        bulk_ir_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntp2_protocol::{hex_decode, hex_encode};
    use crate::ntp_v02::{ntp02_pack_frame, DEFAULT_BASIS_DESCRIPTOR, DEFAULT_NTP02_KEY32};

    #[test]
    fn test_rfc5869_hkdf_sha256_case1() {
        let ikm = [0x0bu8; 22];
        let salt = hex_decode("000102030405060708090a0b0c").unwrap();
        let info = hex_decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let okm = hkdf_sha256(&salt, &ikm, &info, 42);
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn test_rfc8439_poly1305_and_chacha20_poly1305_aead_vectors() {
        // 1. RFC 8439 §2.5.2 Poly1305 test vector
        let otk_vec = hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").unwrap();
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&otk_vec);
        let tag_p = poly1305_mac(&otk, b"Cryptographic Forum Research Group");
        assert_eq!(hex_encode(&tag_p), "a8061dc1305136c6c22b8baf0c0127a9");

        // 2. RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD official test vector ("sunscreen")
        let key_vec = hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_vec);
        let nonce_vec = hex_decode("070000004041424344454647").unwrap();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_vec);
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let (ct, tag) = chacha20_poly1305_seal(&key, &nonce, &aad, pt);
        assert_eq!(
            hex_encode(&ct),
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116"
        );
        assert_eq!(hex_encode(&tag), "1ae10b594f09e26a7e902ecbd0600691");

        let opened = chacha20_poly1305_open(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(opened.as_slice(), pt);
    }

    #[test]
    fn test_ntp03_confidentiality_replay_and_tamper() {
        let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        let f_v02 = ntp02_pack_frame(&thought, &DEFAULT_NTP02_KEY32, 1, 1, DEFAULT_BASIS_DESCRIPTOR).unwrap();
        let f_v03 = ntp03_pack_frame(&thought, &DEFAULT_NTP03_IKM32, DEFAULT_NTP03_KEY_ID, 1, DEFAULT_BASIS_DESCRIPTOR).unwrap();
        assert_eq!(f_v03.len(), 76);
        // Verify payload bytes [44..60] are encrypted (NOT equal to cleartext v0.2 MERA floats!)
        assert_ne!(&f_v03[44..60], &f_v02[44..60], "v0.3 payload must be encrypted on wire");

        let mut rw = Ntp02ReplayWindow::new();
        let unp = ntp03_verify_and_unpack(
            &f_v03,
            DEFAULT_NTP03_KEY_ID,
            &DEFAULT_NTP03_IKM32,
            DEFAULT_BASIS_DESCRIPTOR,
            Some(&mut rw),
        )
        .unwrap();
        assert_eq!(unp.seq_nonce, 1);
        // Decrypted payload must equal the v0.2 cleartext MERA floats bit-for-bit (same SSPJ+MERA pipeline).
        assert_eq!(&f_v02[44..60], &unp.bulk_ir_state.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<u8>>()[..]);

        // Replay must be rejected
        assert!(ntp03_verify_and_unpack(
            &f_v03,
            DEFAULT_NTP03_KEY_ID,
            &DEFAULT_NTP03_IKM32,
            DEFAULT_BASIS_DESCRIPTOR,
            Some(&mut rw),
        )
        .is_err());

        // 1-bit ciphertext tamper must fail Poly1305 before decrypting
        let mut tampered = f_v03.clone();
        tampered[48] ^= 0x04;
        assert!(ntp03_verify_and_unpack(
            &tampered,
            DEFAULT_NTP03_KEY_ID,
            &DEFAULT_NTP03_IKM32,
            DEFAULT_BASIS_DESCRIPTOR,
            None,
        )
        .is_err());
    }
}
