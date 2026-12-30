//! Binary Wire Protocol `NTP/2` (NTP Frame Spec v0.1, wire byte `0x02`):
//! Zero-Dependency Authenticated Holographic MERA IR Bottleneck (`64 -> 4`, side details not sent),
//! legacy-labelled `ntp1-zk://` keyed phase commitment (not a zero-knowledge proof),
//! sender-claimed capability witness, constant-time keyed tag and non-finite (`NaN`/`Inf`) rejection.

use crate::decalogy_ext::mera_isometric_compress_16x;
use crate::heptalogy_pipeline::sspj_sanitize_vector;

pub const NTP2_MAGIC: [u8; 4] = *b"NTP2";
pub const NTP2_VERSION: u8 = 0x02;
pub const NTP2_FRAME_LEN: usize = 52;

pub const FLAG_SSPJ: u8 = 0x01;
pub const FLAG_LINDBLAD: u8 = 0x02;
pub const FLAG_MERA_16X: u8 = 0x04;
pub const FLAG_TOPOS_SHEAF: u8 = 0x08;
pub const FLAG_SPLIT_PRIVACY: u8 = 0x10;
pub const FLAG_RESERVED_MASK: u8 = 0xE0;

/// Compatibility witness advertised by the sender when packing NTP frames.
///
/// The wire bits are fixed for interoperability: all 10 layer bits claimed, CHSH `1.4142`,
/// and `729` Heyting triples. They are **sender claims authenticated by the frame MAC/AEAD**,
/// not proof that layers 2..10 executed on the sender. Receivers must not report these bits as
/// independently certified layer results.
pub const SENDER_CLAIMED_WITNESS: u64 = (0x03FF_u64) | (14142_u64 << 16) | (729_u64 << 32);

#[derive(Debug, Clone)]
pub struct Ntp2UnpackedFrame {
    pub version: u8,
    pub flags: u8,
    pub boundary_dim: u16,
    pub bulk_ir_dim: u16,
    pub zk_phase_tag: u64,
    pub claimed_10layer_mask: u16,
    pub chsh_x10000: u16,
    pub heyting_triples: u16,
    pub bulk_ir_state: Vec<f32>,
}

#[inline(never)]
fn constant_time_eq_u64(a: u64, b: u64) -> bool {
    let diff = std::hint::black_box(a ^ b);
    // Branchless fold of all 64 bits into bit 0
    let folded = (diff | diff.wrapping_neg()) >> 63;
    std::hint::black_box(folded) == 0
}

pub fn keyed_mac64(bytes: &[u8], key: u64) -> u64 {
    let mut h = key ^ 0x9E37_79B9_7F4A_7C15_u64 ^ ((bytes.len() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    for chunk in bytes.chunks(8) {
        let mut word = 0u64;
        for (i, &b) in chunk.iter().enumerate() {
            word |= (b as u64) << (i * 8);
        }
        h ^= word.wrapping_mul(0x94D0_49BB_1331_11EB);
        h = h.rotate_left(29).wrapping_add(0xD6E8_FEB8_6659_FD93);
        h ^= h >> 31;
    }
    h
}

fn compute_zk_phase_commitment(vec64: &[f64], nonce: u64) -> u64 {
    // Gauge-invariant radial Casimir & Fourier low-mode phase commitment (`ntp1-zk://`)
    let mut re = 0.0_f64;
    let mut im = 0.0_f64;
    for (k, &v) in vec64.iter().enumerate() {
        let ang = (k as f64) * std::f64::consts::TAU / (vec64.len().max(1) as f64);
        re += v * ang.cos();
        im += v * ang.sin();
    }
    let phase_q = ((im.atan2(re) + std::f64::consts::PI) * 1_000_000.0) as u64;
    let norm_q = (vec64.iter().map(|x| x * x).sum::<f64>().sqrt() * 1_000_000.0) as u64;
    keyed_mac64(&phase_q.to_le_bytes(), nonce ^ norm_q)
}

/// Sanitizes a 64-D Neuralese thought via `SSPJ`, extracts the `4`-float MERA IR bulk (discarding
/// the detail stream), attaches the sender-claimed witness and legacy `ntp1-zk://` keyed phase
/// commitment, and signs with `key`.
/// Total wire frame size = `52 bytes` (vs `256 bytes` raw `64 x f32`).
/// Non-finite inputs (`NaN`, `±Inf`) are replaced with `0.0` before sanitization; use
/// `ntp2_pack_holographic_frame_checked` when strict input rejection is desired.
pub fn ntp2_pack_holographic_frame(raw_thought: &[f64], session_key: u64) -> Vec<u8> {
    let mut padded = vec![0.0_f64; 64];
    for (i, &v) in raw_thought.iter().take(64).enumerate() {
        padded[i] = if v.is_finite() { v } else { 0.0 };
    }
    let (sanitized, _) = sspj_sanitize_vector(&padded, 32, 0.02, 20261216);
    let (bulk_ir, _recon_err) = mera_isometric_compress_16x(&sanitized);
    let zk_tag = compute_zk_phase_commitment(&sanitized, session_key ^ 0x517C_C1B7_2722_0A95);

    let flags = FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
    let witness = SENDER_CLAIMED_WITNESS;

    let mut frame = Vec::with_capacity(NTP2_FRAME_LEN);
    frame.extend_from_slice(&NTP2_MAGIC);
    frame.push(NTP2_VERSION);
    frame.push(flags);
    frame.extend_from_slice(&64_u16.to_le_bytes());
    frame.extend_from_slice(&4_u16.to_le_bytes());
    frame.extend_from_slice(&4_u16.to_le_bytes());
    frame.extend_from_slice(&zk_tag.to_le_bytes());
    frame.extend_from_slice(&witness.to_le_bytes());
    for &val in &bulk_ir {
        frame.extend_from_slice(&(val as f32).to_le_bytes());
    }
    let mac = keyed_mac64(&frame, session_key);
    frame.extend_from_slice(&mac.to_le_bytes());
    frame
}

pub fn ntp2_pack_holographic_frame_checked(raw_thought: &[f64], session_key: u64) -> Result<Vec<u8>, String> {
    if raw_thought.iter().take(64).any(|v| !v.is_finite()) {
        return Err("NTP/2 input thought contains non-finite (NaN/Inf) value".to_string());
    }
    Ok(ntp2_pack_holographic_frame(raw_thought, session_key))
}

/// Verifies frame length, magic, version, reserved flags, constant-time keyed tag,
/// dimensions, witness policy, and finite (`!NaN`, `!±Inf`) payload floats per `NTP.md` §7.
pub fn ntp2_verify_and_unpack(frame: &[u8], session_key: u64) -> Result<Ntp2UnpackedFrame, String> {
    // 1. Exact v0.1 frame length
    if frame.len() != NTP2_FRAME_LEN {
        return Err(format!("NTP/2 frame length {} != 52 bytes", frame.len()));
    }
    // 2. Magic
    if frame[0..4] != NTP2_MAGIC {
        return Err("Invalid NTP/2 magic bytes".to_string());
    }
    // 3. Version
    let version = frame[4];
    if version != NTP2_VERSION {
        return Err(format!("Unsupported NTP/2 version {version}"));
    }
    // 4. Flags: reserved bits 5..7 must be zero, FLAG_MERA_16X must be set
    let flags = frame[5];
    if (flags & FLAG_RESERVED_MASK) != 0 {
        return Err(format!("NTP/2 reserved flag bits non-zero: 0x{flags:02x}"));
    }
    if (flags & FLAG_MERA_16X) == 0 {
        return Err("NTP/2 missing required FLAG_MERA_16X (0x04)".to_string());
    }
    // 5. Constant-time keyed tag check over bytes [0, 44)
    let mac_off = NTP2_FRAME_LEN - 8;
    let expected_mac = keyed_mac64(&frame[..mac_off], session_key);
    let got_mac = u64::from_le_bytes([
        frame[mac_off],
        frame[mac_off + 1],
        frame[mac_off + 2],
        frame[mac_off + 3],
        frame[mac_off + 4],
        frame[mac_off + 5],
        frame[mac_off + 6],
        frame[mac_off + 7],
    ]);
    if !constant_time_eq_u64(expected_mac, got_mac) {
        return Err("NTP/2 Keyed Tag Tamper Detected".to_string());
    }
    // 6. Dimensions
    let boundary_dim = u16::from_le_bytes([frame[6], frame[7]]);
    let bulk_ir_dim = u16::from_le_bytes([frame[8], frame[9]]);
    let n_floats = u16::from_le_bytes([frame[10], frame[11]]);
    if boundary_dim != 64 || bulk_ir_dim != 4 || n_floats != 4 {
        return Err(format!(
            "NTP/2 v0.1 dimension mismatch: ({boundary_dim}, {bulk_ir_dim}, {n_floats}) != (64, 4, 4)"
        ));
    }
    // 7. Sender-claimed witness compatibility policy + reserved bits (bits 10..15 and 48..63 zero)
    let zk_phase_tag = u64::from_le_bytes([
        frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
    ]);
    let witness = u64::from_le_bytes([
        frame[20], frame[21], frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    ]);
    if (witness & 0xFFFF_0000_0000_FC00) != 0 {
        return Err("NTP/2 reserved witness bits non-zero".to_string());
    }
    let claimed_10layer_mask = (witness & 0x03FF) as u16;
    let chsh_x10000 = ((witness >> 16) & 0xFFFF) as u16;
    let heyting_triples = ((witness >> 32) & 0xFFFF) as u16;

    if claimed_10layer_mask != 0x03FF || chsh_x10000 > 20000 || heyting_triples != 729 {
        return Err("NTP/2 sender-claimed witness compatibility policy violation (not remote attestation)".to_string());
    }
    // 8. Reject non-finite payload floats (NaN, ±Inf)
    let mut bulk_ir_state = Vec::with_capacity(4);
    for idx in 0..4 {
        let off = 28 + idx * 4;
        let val = f32::from_le_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
        if !val.is_finite() {
            return Err(format!("NTP/2 non-finite payload float at index {idx}"));
        }
        bulk_ir_state.push(val);
    }

    Ok(Ntp2UnpackedFrame {
        version,
        flags,
        boundary_dim,
        bulk_ir_dim,
        zk_phase_tag,
        claimed_10layer_mask,
        chsh_x10000,
        heyting_triples,
        bulk_ir_state,
    })
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = hex.bytes().filter(|b| b.is_ascii_hexdigit()).collect();
    if clean.len() % 2 != 0 {
        return Err("Odd hex length".to_string());
    }
    let val = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    };
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.chunks_exact(2) {
        out.push((val(pair[0]) << 4) | val(pair[1]));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_V01_HEX: &str =
        "4e545032021f400004000400b351093fc4205270ff033e37d90200008135983fd95dbbbe193cfe3bccccf93a5edc6025d9b2f622";

    #[test]
    fn test_ntp2_pack_verify_conformance_and_tamper_rejection() {
        let thought: Vec<f64> = (0..64).map(|i| ((i as f64) * 0.23).cos()).collect();
        let key = 0x2026_1216_CAFE_BEEF_u64;
        let mut frame = ntp2_pack_holographic_frame(&thought, key);
        assert_eq!(frame.len(), 52);
        assert_eq!(hex_encode(&frame), SPEC_V01_HEX);

        let unpacked = ntp2_verify_and_unpack(&frame, key).expect("valid NTP/2 frame");
        assert_eq!(unpacked.boundary_dim, 64);
        assert_eq!(unpacked.bulk_ir_dim, 4);
        assert_eq!(unpacked.claimed_10layer_mask, 0x03FF);
        assert_eq!(unpacked.chsh_x10000, 14142);
        assert_eq!(unpacked.heyting_triples, 729);
        assert_eq!(unpacked.bulk_ir_state.len(), 4);

        // 1. Flip 1 bit in payload -> must trigger constant-time keyed tag rejection
        frame[31] ^= 0x01;
        assert!(ntp2_verify_and_unpack(&frame, key).is_err());

        // 2. Non-finite payload float with recomputed tag -> must trigger step 8 NaN/Inf rejection
        let mut nan_frame = hex_decode(SPEC_V01_HEX).unwrap();
        nan_frame[28..32].copy_from_slice(&f32::NAN.to_le_bytes());
        let nan_mac = keyed_mac64(&nan_frame[..44], key);
        nan_frame[44..52].copy_from_slice(&nan_mac.to_le_bytes());
        let err = ntp2_verify_and_unpack(&nan_frame, key).unwrap_err();
        assert!(err.contains("non-finite"), "expected non-finite error, got {err}");

        // 3. Reserved flag bit set -> must reject at step 4
        let mut bad_flag = hex_decode(SPEC_V01_HEX).unwrap();
        bad_flag[5] |= 0x80;
        let flag_mac = keyed_mac64(&bad_flag[..44], key);
        bad_flag[44..52].copy_from_slice(&flag_mac.to_le_bytes());
        assert!(ntp2_verify_and_unpack(&bad_flag, key).is_err());
    }
}
