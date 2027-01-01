//! NTP Frame v0.8 (`wire version = 0x09`) — **opt-in quantized-MERA payload-binding proof**.
//!
//! v0.8 keeps the v0.6 SSPJ-mask statement and binds a field-canonical payload via an exact
//! public linear relation over the hidden signed coordinate words, where the 4x64 matrix is the
//! **fixed-point quantization of the actual Givens+Haar MERA linear matrix**:
//!
//! ```text
//! payload[j] = sum_i Q[j][i] * signed_word[i]  (mod p),  j = 0..3
//! Q[j][i] = round(MERA_matrix[j][i] * 2^30) mod p
//! ```
//!
//! The 16-byte payload carries four canonical BabyBear words rather than f32 MERA floats. The AIR
//! accumulates these projections across the 64 coordinate absorption rows and checks the final
//! accumulator against the AEAD-decrypted payload, so arbitrary payload substitution is rejected.
//!
//! Honest scope: v0.8 is **not** the original f32 MERA payload and does not prove IEEE rounding of
//! the f64 MERA computation, raw-input provenance, or semantic “thought transfer”. v0.4-v0.7 bytes
//! and behaviour are unchanged.

use crate::ntp2_protocol::{
    FLAG_LINDBLAD, FLAG_MERA_16X, FLAG_RESERVED_MASK, FLAG_SPLIT_PRIVACY, FLAG_SSPJ,
    FLAG_TOPOS_SHEAF, NTP2_MAGIC,
};
use crate::ntp_v03::{chacha20_poly1305_open, chacha20_poly1305_seal};
use crate::ntp_v04::{make_nonce, pack_epoch_seq, unpack_epoch_seq, Ntp04Session, SEQ48_MASK};
use crate::ntp_v05::{
    canonical_words, parse_commitment, prove_opening_with_mask_and_linear_matrix,
    verify_opening_with_mask_and_linear_matrix, Commitment, Ntp05Context, Ntp05Proof,
    MAX_NTP05_PROOF_BYTES, NTP05_FRAME_HEADER_LEN, NTP05_TRAILER_LEN,
};
use crate::ntp_v06::{ntp06_sanitize_vector, ntp06_sspj_mask};

/// v0.8 wire version.
pub const NTP08_WIRE_VERSION: u8 = 0x09;
/// v0.8 uses the same flag set as v0.6 (`FLAG_SSPJ` included because the mask is proven).
pub const NTP08_FLAGS: u8 =
    FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
pub const NTP08_FRAME_HEADER_LEN: usize = NTP05_FRAME_HEADER_LEN;
pub const NTP08_TRAILER_LEN: usize = NTP05_TRAILER_LEN;
pub const NTP08_COORDS: usize = 64;
pub const MAX_NTP08_PROOF_BYTES: usize = MAX_NTP05_PROOF_BYTES;
const BABYBEAR_PRIME: i128 = 0x7800_0001;

/// Public 4x64 fixed-point MERA linear matrix: `round(mera_matrix * 2^30) mod p`.
/// Zero entries reflect the local block structure of the four-level Givens+Haar MERA transform.
pub const NTP08_MERA_MATRIX: [[u32; 64]; 4] = [
    [817058369, 312588908, 312588908, 119589774, 312588908, 119589774, 119589774, 45752468, 312588908, 119589774, 119589774, 45752468, 119589774, 45752468, 45752468, 17503907, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 817058369, 312588908, 312588908, 119589774, 312588908, 119589774, 119589774, 45752468, 312588908, 119589774, 119589774, 45752468, 119589774, 45752468, 45752468, 17503907, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 817058369, 312588908, 312588908, 119589774, 312588908, 119589774, 119589774, 45752468, 312588908, 119589774, 119589774, 45752468, 119589774, 45752468, 45752468, 17503907, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 817058369, 312588908, 312588908, 119589774, 312588908, 119589774, 119589774, 45752468, 312588908, 119589774, 119589774, 45752468, 119589774, 45752468, 45752468, 17503907],
];

/// Four canonical field words of the public quantized-MERA linear payload.
pub fn ntp08_payload_words(words: &[u32; 64]) -> [u32; 4] {
    core::array::from_fn(|j| {
        let mut acc: i128 = 0;
        for i in 0..64usize {
            let signed = words[i] as i32 as i128;
            let c = NTP08_MERA_MATRIX[j][i] as i128;
            acc = (acc + (c * signed) % BABYBEAR_PRIME + BABYBEAR_PRIME) % BABYBEAR_PRIME;
        }
        acc as u32
    })
}

/// Result of a verified v0.8 frame; contains no witness coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ntp08UnpackedFrame {
    pub version: u8,
    pub flags: u8,
    pub context: Ntp05Context,
    pub commitment: Commitment,
    pub bulk_projection: [u32; 4],
}

fn parse_header(frame: &[u8]) -> Result<(Ntp05Context, Commitment, Vec<u8>), String> {
    if frame.len() < NTP08_FRAME_HEADER_LEN + NTP08_TRAILER_LEN {
        return Err("NTP v0.8 frame too short".to_string());
    }
    if frame[0..4] != NTP2_MAGIC {
        return Err("Invalid NTP magic bytes".to_string());
    }
    if frame[4] != NTP08_WIRE_VERSION {
        return Err(format!("Unsupported NTP v0.8 wire version 0x{:02x}", frame[4]));
    }
    if frame[5] != NTP08_FLAGS {
        return Err(format!(
            "NTP v0.8 flags mismatch: got 0x{:02x}, expected 0x{NTP08_FLAGS:02x}",
            frame[5]
        ));
    }
    if frame[5] & FLAG_RESERVED_MASK != 0 {
        return Err("NTP v0.8 reserved flag bits non-zero".to_string());
    }
    if frame[5] & FLAG_MERA_16X == 0 {
        return Err("NTP v0.8 missing required FLAG_MERA_16X".to_string());
    }
    let session_id = u16::from_le_bytes([frame[6], frame[7]]);
    if u16::from_le_bytes([frame[8], frame[9]]) != 64
        || u16::from_le_bytes([frame[10], frame[11]]) != 4
    {
        return Err("NTP v0.8 dimension mismatch".to_string());
    }
    let epoch_seq = u64::from_le_bytes([
        frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
    ]);
    let (epoch, seq) = unpack_epoch_seq(epoch_seq);
    if seq == 0 {
        return Err("NTP v0.8 seq=0 is invalid".to_string());
    }
    let basis_id = u64::from_le_bytes([
        frame[20], frame[21], frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    ]);
    let commitment = parse_commitment(&frame[28..60])?;
    let proof_len = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
    if proof_len == 0 || proof_len > MAX_NTP08_PROOF_BYTES {
        return Err(format!("NTP v0.8 proof length {proof_len} is invalid/bounded out"));
    }
    let expected_len = NTP08_FRAME_HEADER_LEN
        .checked_add(proof_len)
        .and_then(|v| v.checked_add(NTP08_TRAILER_LEN))
        .ok_or_else(|| "NTP v0.8 frame length overflow".to_string())?;
    if frame.len() != expected_len {
        return Err(format!(
            "NTP v0.8 frame length {} != {expected_len}",
            frame.len()
        ));
    }
    Ok((
        Ntp05Context {
            session_id,
            basis_id,
            epoch,
            seq,
        },
        commitment,
        frame[NTP08_FRAME_HEADER_LEN..NTP08_FRAME_HEADER_LEN + proof_len].to_vec(),
    ))
}

impl Ntp04Session {
    /// Pack a raw 64-coordinate thought into a v0.8 frame. The tail is replaced by the fixed SSPJ
    /// mask (as in v0.6); the payload is the public linear projection of the sanitized vector.
    pub fn pack_v08(&mut self, raw_vector: &[f64; 64]) -> Result<Vec<u8>, String> {
        if self.send_seq >= SEQ48_MASK {
            return Err("NTP v0.8 send_seq exhausted for current epoch".to_string());
        }
        let vector = ntp06_sanitize_vector(raw_vector)?;
        let words = canonical_words(&vector)?;
        let (mask, _) = ntp06_sspj_mask();
        let payload = ntp08_payload_words(&words);
        let next_seq = self.send_seq + 1;
        let epoch_seq = pack_epoch_seq(self.epoch, next_seq)?;
        let context = Ntp05Context {
            session_id: self.session_id,
            basis_id: self.basis_id,
            epoch: self.epoch,
            seq: next_seq,
        };
        let (commitment, proof) =
            prove_opening_with_mask_and_linear_matrix(&vector, &context, mask, payload, NTP08_MERA_MATRIX)?;
        let proof_bytes = proof.as_bytes();
        let mut pt = [0u8; 16];
        for (idx, word) in payload.iter().enumerate() {
            pt[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        let mut aad = Vec::with_capacity(NTP08_FRAME_HEADER_LEN + proof_bytes.len());
        aad.extend_from_slice(&NTP2_MAGIC);
        aad.push(NTP08_WIRE_VERSION);
        aad.push(NTP08_FLAGS);
        aad.extend_from_slice(&self.session_id.to_le_bytes());
        aad.extend_from_slice(&64_u16.to_le_bytes());
        aad.extend_from_slice(&4_u16.to_le_bytes());
        aad.extend_from_slice(&epoch_seq.to_le_bytes());
        aad.extend_from_slice(&self.basis_id.to_le_bytes());
        for word in commitment {
            aad.extend_from_slice(&word.to_le_bytes());
        }
        aad.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
        aad.extend_from_slice(proof_bytes);
        let nonce = make_nonce(&self.send_keys.nonce_iv, epoch_seq);
        let (ct, tag) = chacha20_poly1305_seal(&self.send_keys.aead_key, &nonce, &aad, &pt);
        let mut frame = Vec::with_capacity(aad.len() + NTP08_TRAILER_LEN);
        frame.extend_from_slice(&aad);
        frame.extend_from_slice(&ct);
        frame.extend_from_slice(&tag);
        self.send_seq = next_seq;
        Ok(frame)
    }

    /// Verify a v0.8 frame: header/AEAD/payload canonicality, linear+SSPJ proof, then replay state.
    pub fn verify_v08(&mut self, frame: &[u8]) -> Result<Ntp08UnpackedFrame, String> {
        let (context, commitment, proof_bytes) = parse_header(frame)?;
        if context.session_id != self.session_id {
            return Err("NTP v0.8 session_id mismatch".to_string());
        }
        if context.epoch != self.epoch {
            return Err("NTP v0.8 epoch mismatch".to_string());
        }
        if context.basis_id != self.basis_id {
            return Err("NTP v0.8 basis_id mismatch".to_string());
        }
        let proof_len = proof_bytes.len();
        let aad_end = NTP08_FRAME_HEADER_LEN + proof_len;
        let aad = &frame[..aad_end];
        let ct = &frame[aad_end..aad_end + 16];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&frame[aad_end + 16..aad_end + 32]);
        let epoch_seq = ((context.epoch as u64) << 48) | context.seq;
        let nonce = make_nonce(&self.recv_keys.nonce_iv, epoch_seq);
        let pt = chacha20_poly1305_open(&self.recv_keys.aead_key, &nonce, aad, ct, &tag)?;
        let payload: [u32; 4] = core::array::from_fn(|j| {
            u32::from_le_bytes([pt[j * 4], pt[j * 4 + 1], pt[j * 4 + 2], pt[j * 4 + 3]])
        });
        if payload.iter().any(|w| *w >= BABYBEAR_PRIME as u32) {
            return Err("NTP v0.8 payload field word is not canonical BabyBear".to_string());
        }
        let (mask, _) = ntp06_sspj_mask();
        let proof = Ntp05Proof::from_bytes(proof_bytes)?;
        verify_opening_with_mask_and_linear_matrix(&commitment, &context, &proof, mask, payload, NTP08_MERA_MATRIX)?;
        self.recv_window.check_fresh(context.seq)?;
        self.recv_window.accept(context.seq);
        Ok(Ntp08UnpackedFrame {
            version: NTP08_WIRE_VERSION,
            flags: NTP08_FLAGS,
            context,
            commitment,
            bulk_projection: payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntp_v02::DEFAULT_BASIS_DESCRIPTOR;
    use crate::ntp_v04::Role;
    use crate::x25519::x25519_public_key;

    fn context() -> Ntp05Context {
        Ntp05Context {
            session_id: 0xC6A2,
            basis_id: 0x4627_5B69_C895_0CB6,
            epoch: 3,
            seq: 9,
        }
    }

    fn pair() -> (Ntp04Session, Ntp04Session) {
        let c_priv = [0x51u8; 32];
        let s_priv = [0x52u8; 32];
        let c_nonce = [0x53u8; 32];
        let s_nonce = [0x54u8; 32];
        let psk = b"ntp08-unit-test-psk";
        let (cli, _) = Ntp04Session::from_handshake(
            Role::Client,
            &c_priv,
            &x25519_public_key(&s_priv),
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        let (srv, _) = Ntp04Session::from_handshake(
            Role::Server,
            &s_priv,
            &x25519_public_key(&c_priv),
            &c_nonce,
            &s_nonce,
            DEFAULT_BASIS_DESCRIPTOR,
            psk,
        )
        .unwrap();
        (cli, srv)
    }

    fn vector() -> [f64; 64] {
        let mut v = crate::ntp_v06::ntp06_canonical_sspj_vector();
        for i in 0..32 {
            v[i] = (i as f64 - 16.0) * 0.03125;
        }
        v
    }

    #[test]
    fn v08_frame_roundtrip_binds_projection_and_rejects_wrong_payload_proof() {
        let (mut cli, mut srv) = pair();
        let vector = vector();
        let frame = cli.pack_v08(&vector).expect("pack v0.8");
        assert_eq!(frame[4], NTP08_WIRE_VERSION);
        assert_eq!(frame[5], NTP08_FLAGS);
        let unp = srv.verify_v08(&frame).expect("verify v0.8");
        let words = canonical_words(&vector).unwrap();
        assert_eq!(
            ntp08_payload_words(&words),
            [910761952, 577513129, 792857880, 209276199],
            "v0.8 payload vector must match Python conformance"
        );
        assert_eq!(unp.bulk_projection, ntp08_payload_words(&words));
        assert!(srv.verify_v08(&frame).is_err(), "replay must fail");

        let (mask, _) = ntp06_sspj_mask();
        let (commitment, proof) = prove_opening_with_mask_and_linear_matrix(
            &vector,
            &context(),
            mask,
            ntp08_payload_words(&words),
            NTP08_MERA_MATRIX,
        )
        .unwrap();
        verify_opening_with_mask_and_linear_matrix(
            &commitment,
            &context(),
            &proof,
            mask,
            ntp08_payload_words(&words),
            NTP08_MERA_MATRIX,
        )
        .unwrap();
        let mut wrong = ntp08_payload_words(&words);
        wrong[0] ^= 1;
        assert!(
            verify_opening_with_mask_and_linear_matrix(
                &commitment, &context(), &proof, mask, wrong, NTP08_MERA_MATRIX
            )
            .is_err(),
            "wrong payload must fail"
        );
        // Tampered/truncated frames fail.
        let mut tampered = frame.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(srv.verify_v08(&tampered).is_err());
        assert!(srv.verify_v08(&frame[..frame.len() - 1]).is_err());
        // Non-canonical first coordinate is rejected by the sanitizer's canonical check.
        let mut bad = vector;
        bad[0] += 1e-9;
        assert!(cli.pack_v08(&bad).is_err());
    }

    #[test]
    fn v08_quantized_mera_matrix_matches_f64_transform() {
        for i in 0..64usize {
            let mut e = [0.0f64; 64];
            e[i] = 1.0;
            let bulk = crate::decalogy_ext::mera_isometric_compress_16x(&e).0;
            for j in 0..4usize {
                let q = (bulk[j] * ((1u64 << 30) as f64)).round() as i64;
                let expected = (q.rem_euclid(BABYBEAR_PRIME as i64)) as u32;
                assert_eq!(NTP08_MERA_MATRIX[j][i], expected, "j={j} i={i}");
            }
        }
    }


    #[test]
    fn v08_frame_mutation_fuzz_rejects_without_replay_mutation() {
        let (mut cli, mut srv) = pair();
        let vector = vector();
        let frame = cli.pack_v08(&vector).expect("pack v0.8");
        let mut state: u64 = 0x9e3779b97f4a7c15;
        for case in 0..64usize {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let bit = ((state >> 32) as usize) % (frame.len() * 8);
            let byte_idx = bit / 8;
            let bit_idx = bit % 8;
            let mut mutated = frame.clone();
            mutated[byte_idx] ^= 1u8 << bit_idx;
            assert!(srv.verify_v08(&mutated).is_err(), "mutation {case} at byte {byte_idx} accepted");
        }
        // None of the rejected mutations advanced the replay window; the original frame still works once.
        assert_eq!(srv.recv_window.highest_seq, 0);
        assert!(!srv.recv_window.initialized);
        srv.verify_v08(&frame).expect("original frame must verify once");
        assert_eq!(srv.recv_window.highest_seq, 1);
        assert!(srv.recv_window.initialized);
    }

}
