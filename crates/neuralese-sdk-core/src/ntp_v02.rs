//! NTP Frame v0.2 (`wire version = 0x03`, `76` bytes little-endian) — Standard RFC 2104
//! `HMAC-SHA-256-128` Authentication, Key ID (`kid`), Basis Descriptor Hash (`basis_id`),
//! and 64-Packet Sliding-Window Monotonic Replay Protection (`seq_nonce`).
//!
//! Resolves `NTP.md` §9 Open Issues #1 (`kid`), #2 (`seq_nonce` anti-replay), #4 (128-bit standard
//! HMAC-SHA-256), #5 (constant-time 16-byte MAC comparison), #6 (`NaN`/`±Inf` rejection), and
//! renames `zk_phase_tag` -> `phase_commit` honestly.

use crate::decalogy_ext::mera_isometric_compress_16x;
use crate::heptalogy_pipeline::sspj_sanitize_vector;
use crate::ntp2_protocol::{
    FLAG_LINDBLAD, FLAG_MERA_16X, FLAG_RESERVED_MASK, FLAG_SPLIT_PRIVACY, FLAG_SSPJ, FLAG_TOPOS_SHEAF,
    NTP2_MAGIC, SENDER_CLAIMED_WITNESS,
};

pub const NTP02_WIRE_VERSION: u8 = 0x03;
pub const NTP02_FRAME_LEN: usize = 76;
pub const DEFAULT_BASIS_DESCRIPTOR: &[u8] = b"neuralese-mera16x-givens0.42-haar4-sspj32-v1";
pub const DEFAULT_NTP02_KEY_ID: u16 = 1;
pub const DEFAULT_NTP02_KEY32: [u8; 32] = *b"Neuralese-NTPv0.2-RefKey-202612!";

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Zero-dependency FIPS 180-4 SHA-256 digest (`32` bytes).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let o = i * 4;
            w[i] = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// RFC 2104 `HMAC-SHA-256` (`32` bytes).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256(key);
        k_block[..32].copy_from_slice(&hk);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Truncated 128-bit (`16`-byte) `HMAC-SHA-256-128` tag per RFC 2104 §5.
pub fn hmac_sha256_128(key: &[u8], message: &[u8]) -> [u8; 16] {
    let full = hmac_sha256(key, message);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

#[inline(never)]
fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut acc = 0u8;
    for i in 0..16 {
        acc |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(acc) == 0
}

/// First 64 bits (little-endian) of `SHA-256(descriptor)` identifying the MERA + SSPJ subspace basis.
pub fn compute_basis_id(descriptor: &[u8]) -> u64 {
    let d = sha256(descriptor);
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

fn compute_phase_commit(vec64: &[f64], key: &[u8]) -> u64 {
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
    let mac = hmac_sha256(key, &buf);
    u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], mac[6], mac[7]])
}

#[derive(Debug, Clone)]
pub struct Ntp02UnpackedFrame {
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

/// Stateful 64-packet sliding-window anti-replay tracker (RFC 6479 / IPsec style).
#[derive(Debug, Clone, Default)]
pub struct Ntp02ReplayWindow {
    pub highest_seq: u64,
    pub bitmap: u64,
    pub initialized: bool,
}

impl Ntp02ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks whether `seq` is fresh without mutating state (call `accept` ONLY after MAC passes!).
    pub fn check_fresh(&self, seq: u64) -> Result<(), String> {
        if seq == 0 {
            return Err("NTP v0.2 seq_nonce=0 is reserved and invalid".to_string());
        }
        if !self.initialized {
            return Ok(());
        }
        if seq > self.highest_seq {
            return Ok(());
        }
        let diff = self.highest_seq - seq;
        if diff >= 64 {
            return Err(format!(
                "NTP v0.2 seq_nonce {seq} outside 64-packet replay window (highest={})",
                self.highest_seq
            ));
        }
        if ((self.bitmap >> diff) & 1) != 0 {
            return Err(format!("NTP v0.2 replay detected for seq_nonce={seq}"));
        }
        Ok(())
    }

    pub fn accept(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
        } else {
            let diff = self.highest_seq - seq;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

/// Packs a 64-D thought into a 76-byte `NTP Frame v0.2` (`wire version = 0x03`) authenticated by `HMAC-SHA-256-128`.
pub fn ntp02_pack_frame(
    raw_thought: &[f64],
    key: &[u8],
    kid: u16,
    seq_nonce: u64,
    basis_descriptor: &[u8],
) -> Result<Vec<u8>, String> {
    if seq_nonce == 0 {
        return Err("NTP v0.2 seq_nonce must be >= 1".to_string());
    }
    if raw_thought.iter().take(64).any(|v| !v.is_finite()) {
        return Err("NTP v0.2 input thought contains non-finite (NaN/Inf) value".to_string());
    }
    let mut padded = vec![0.0_f64; 64];
    for (i, &v) in raw_thought.iter().take(64).enumerate() {
        padded[i] = v;
    }
    let (sanitized, _) = sspj_sanitize_vector(&padded, 32, 0.02, 20261216);
    let (bulk_ir, _) = mera_isometric_compress_16x(&sanitized);
    let basis_id = compute_basis_id(basis_descriptor);
    let phase_commit = compute_phase_commit(&sanitized, key);

    let flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
    let witness = SENDER_CLAIMED_WITNESS;

    let mut frame = Vec::with_capacity(NTP02_FRAME_LEN);
    frame.extend_from_slice(&NTP2_MAGIC);          // [0..4]
    frame.push(NTP02_WIRE_VERSION);                // [4] = 0x03
    frame.push(flags);                             // [5] = 0x1F
    frame.extend_from_slice(&kid.to_le_bytes());   // [6..8]
    frame.extend_from_slice(&64_u16.to_le_bytes());// [8..10]
    frame.extend_from_slice(&4_u16.to_le_bytes()); // [10..12]
    frame.extend_from_slice(&seq_nonce.to_le_bytes());    // [12..20]
    frame.extend_from_slice(&basis_id.to_le_bytes());     // [20..28]
    frame.extend_from_slice(&phase_commit.to_le_bytes()); // [28..36]
    frame.extend_from_slice(&witness.to_le_bytes());      // [36..44]
    for &val in &bulk_ir {
        frame.extend_from_slice(&(val as f32).to_le_bytes()); // [44..60]
    }
    let tag = hmac_sha256_128(key, &frame);
    frame.extend_from_slice(&tag); // [60..76]
    Ok(frame)
}

/// Verifies a 76-byte `NTP Frame v0.2` (`kid`, constant-time `HMAC-SHA-256-128`, anti-replay `seq_nonce`,
/// `basis_id` negotiation, witness bits, and finite `f32` payload values).
pub fn ntp02_verify_and_unpack(
    frame: &[u8],
    expected_kid: u16,
    key: &[u8],
    expected_basis_descriptor: &[u8],
    mut replay_window: Option<&mut Ntp02ReplayWindow>,
) -> Result<Ntp02UnpackedFrame, String> {
    if frame.len() != NTP02_FRAME_LEN {
        return Err(format!("NTP v0.2 frame length {} != 76 bytes", frame.len()));
    }
    if frame[0..4] != NTP2_MAGIC {
        return Err("Invalid NTP magic bytes".to_string());
    }
    let version = frame[4];
    if version != NTP02_WIRE_VERSION {
        return Err(format!("Unsupported NTP v0.2 wire version 0x{version:02x}"));
    }
    let flags = frame[5];
    if (flags & FLAG_RESERVED_MASK) != 0 {
        return Err(format!("NTP v0.2 reserved flag bits non-zero: 0x{flags:02x}"));
    }
    if (flags & FLAG_MERA_16X) == 0 {
        return Err("NTP v0.2 missing required FLAG_MERA_16X (0x04)".to_string());
    }
    let kid = u16::from_le_bytes([frame[6], frame[7]]);
    if kid != expected_kid {
        return Err(format!("NTP v0.2 unknown/mismatched kid={kid} (expected {expected_kid})"));
    }

    // Constant-time 128-bit HMAC-SHA-256 verification BEFORE updating replay state!
    let expected_tag = hmac_sha256_128(key, &frame[..60]);
    let mut got_tag = [0u8; 16];
    got_tag.copy_from_slice(&frame[60..76]);
    if !constant_time_eq_16(&expected_tag, &got_tag) {
        return Err("NTP v0.2 HMAC-SHA-256-128 authentication failed".to_string());
    }

    let boundary_dim = u16::from_le_bytes([frame[8], frame[9]]);
    let bulk_ir_dim = u16::from_le_bytes([frame[10], frame[11]]);
    if (boundary_dim, bulk_ir_dim) != (64, 4) {
        return Err(format!("NTP v0.2 dimension mismatch ({boundary_dim}, {bulk_ir_dim}) != (64, 4)"));
    }

    let seq_nonce = u64::from_le_bytes([
        frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
    ]);
    if seq_nonce == 0 {
        return Err("NTP v0.2 seq_nonce=0 is invalid".to_string());
    }
    if let Some(ref rw) = replay_window {
        rw.check_fresh(seq_nonce)?;
    }

    let basis_id = u64::from_le_bytes([
        frame[20], frame[21], frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    ]);
    let expected_basis_id = compute_basis_id(expected_basis_descriptor);
    if basis_id != expected_basis_id {
        return Err(format!(
            "NTP v0.2 subspace basis_id mismatch: got 0x{basis_id:016x}, expected 0x{expected_basis_id:016x}"
        ));
    }

    let phase_commit = u64::from_le_bytes([
        frame[28], frame[29], frame[30], frame[31], frame[32], frame[33], frame[34], frame[35],
    ]);
    let witness = u64::from_le_bytes([
        frame[36], frame[37], frame[38], frame[39], frame[40], frame[41], frame[42], frame[43],
    ]);
    if (witness & 0xFFFF_0000_0000_FC00) != 0 {
        return Err("NTP v0.2 reserved witness bits non-zero".to_string());
    }
    let mask10 = (witness & 0x03FF) as u16;
    let chsh_x10000 = ((witness >> 16) & 0xFFFF) as u16;
    let heyting = ((witness >> 32) & 0xFFFF) as u16;
    if mask10 != 0x03FF || chsh_x10000 > 20000 || heyting != 729 {
        return Err("NTP v0.2 sender-claimed witness compatibility policy violation (not remote attestation)".to_string());
    }

    let mut bulk_ir_state = [0.0f32; 4];
    for idx in 0..4 {
        let off = 44 + idx * 4;
        let val = f32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
        if !val.is_finite() {
            return Err(format!("NTP v0.2 non-finite payload float at index {idx}"));
        }
        bulk_ir_state[idx] = val;
    }

    // Commit sequence nonce to replay window ONLY after every validation step succeeded!
    if let Some(ref mut rw) = replay_window {
        rw.accept(seq_nonce);
    }

    Ok(Ntp02UnpackedFrame {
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
    use crate::ntp2_protocol::hex_encode;

    #[test]
    fn test_rfc4231_hmac_sha256_vector2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn test_ntp02_pack_verify_replay_kid_and_basis_rejection() {
        let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        let f1 = ntp02_pack_frame(
            &thought,
            &DEFAULT_NTP02_KEY32,
            DEFAULT_NTP02_KEY_ID,
            1,
            DEFAULT_BASIS_DESCRIPTOR,
        )
        .unwrap();
        assert_eq!(f1.len(), 76);

        let mut rw = Ntp02ReplayWindow::new();
        let unp1 = ntp02_verify_and_unpack(
            &f1,
            DEFAULT_NTP02_KEY_ID,
            &DEFAULT_NTP02_KEY32,
            DEFAULT_BASIS_DESCRIPTOR,
            Some(&mut rw),
        )
        .expect("seq=1 valid");
        assert_eq!(unp1.kid, 1);
        assert_eq!(unp1.seq_nonce, 1);

        // Exact replay of valid signed seq=1 must be rejected!
        let rep_err = ntp02_verify_and_unpack(
            &f1,
            DEFAULT_NTP02_KEY_ID,
            &DEFAULT_NTP02_KEY32,
            DEFAULT_BASIS_DESCRIPTOR,
            Some(&mut rw),
        )
        .unwrap_err();
        assert!(rep_err.contains("replay"), "expected replay error, got {rep_err}");

        // Wrong kid rejected
        assert!(ntp02_verify_and_unpack(&f1, 2, &DEFAULT_NTP02_KEY32, DEFAULT_BASIS_DESCRIPTOR, None).is_err());

        // Mismatched basis descriptor rejected
        assert!(ntp02_verify_and_unpack(
            &f1,
            DEFAULT_NTP02_KEY_ID,
            &DEFAULT_NTP02_KEY32,
            b"incompatible-model-basis-v9",
            None
        )
        .is_err());

        // 1-bit tamper rejected
        let mut tampered = f1.clone();
        tampered[45] ^= 0x01;
        assert!(ntp02_verify_and_unpack(
            &tampered,
            DEFAULT_NTP02_KEY_ID,
            &DEFAULT_NTP02_KEY32,
            DEFAULT_BASIS_DESCRIPTOR,
            None
        )
        .is_err());
    }
}
