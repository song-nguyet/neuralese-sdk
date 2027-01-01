//! NTP Frame v0.7 (`wire version = 0x08`) — **opt-in payload-binding linear projection proof**.
//!
//! v0.7 keeps the v0.6 SSPJ-mask statement and adds an exact, public, field-canonical linear
//! payload relation over the hidden signed coordinate words. Instead of four f32 MERA values, the
//! 16-byte payload carries four canonical BabyBear words
//!
//! ```text
//! payload[j] = sum_i A[j][i] * signed_word[i]  (mod p),  j = 0..3
//! ```
//!
//! where `A` is the public `ntp_linear_projection_matrix()` and `signed_word[i]` is the canonical
//! `2^-28`-grid coordinate interpreted as a signed `i32`. The AIR accumulates these projections
//! across the 64 coordinate absorption rows and checks the final accumulator against the
//! AEAD-decrypted payload. Thus a receiver can verify that the four payload field elements are
//! exactly derived from the committed vector under the public projection, not arbitrary metadata.
//!
//! Honest scope: v0.7 is **not** the original f32 MERA payload. It is an opt-in research variant
//! whose payload format is field-canonical; it does not prove the f64 MERA computation, raw-input
//! provenance, or semantic “thought transfer”. v0.4-v0.6 bytes and behaviour are unchanged.

use crate::ntp2_protocol::{
    FLAG_LINDBLAD, FLAG_MERA_16X, FLAG_RESERVED_MASK, FLAG_SPLIT_PRIVACY, FLAG_SSPJ,
    FLAG_TOPOS_SHEAF, NTP2_MAGIC,
};
use crate::ntp_v03::{chacha20_poly1305_open, chacha20_poly1305_seal};
use crate::ntp_v04::{make_nonce, pack_epoch_seq, unpack_epoch_seq, Ntp04Session, SEQ48_MASK};
use crate::ntp_v05::{
    canonical_words, ntp_linear_projection_matrix, parse_commitment,
    prove_opening_with_mask_and_linear, verify_opening_with_mask_and_linear, Commitment,
    Ntp05Context, Ntp05Proof, MAX_NTP05_PROOF_BYTES, NTP05_FRAME_HEADER_LEN, NTP05_TRAILER_LEN,
};
use crate::ntp_v06::{ntp06_sanitize_vector, ntp06_sspj_mask};

/// v0.7 wire version.
pub const NTP07_WIRE_VERSION: u8 = 0x08;
/// v0.7 uses the same flag set as v0.6 (`FLAG_SSPJ` included because the mask is proven).
pub const NTP07_FLAGS: u8 =
    FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;
pub const NTP07_FRAME_HEADER_LEN: usize = NTP05_FRAME_HEADER_LEN;
pub const NTP07_TRAILER_LEN: usize = NTP05_TRAILER_LEN;
pub const NTP07_COORDS: usize = 64;
pub const MAX_NTP07_PROOF_BYTES: usize = MAX_NTP05_PROOF_BYTES;
const BABYBEAR_PRIME: i128 = 0x7800_0001;

/// Four canonical field words of the public linear payload for the given signed coordinate words.
pub fn ntp07_payload_words(words: &[u32; 64]) -> [u32; 4] {
    let coeffs = ntp_linear_projection_matrix();
    core::array::from_fn(|j| {
        let mut acc: i128 = 0;
        for i in 0..64usize {
            let signed = words[i] as i32 as i128;
            let c = coeffs[j][i] as i128;
            acc = (acc + (c * signed) % BABYBEAR_PRIME + BABYBEAR_PRIME) % BABYBEAR_PRIME;
        }
        acc as u32
    })
}

/// Result of a verified v0.7 frame; contains no witness coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ntp07UnpackedFrame {
    pub version: u8,
    pub flags: u8,
    pub context: Ntp05Context,
    pub commitment: Commitment,
    pub bulk_projection: [u32; 4],
}

fn parse_header(frame: &[u8]) -> Result<(Ntp05Context, Commitment, Vec<u8>), String> {
    if frame.len() < NTP07_FRAME_HEADER_LEN + NTP07_TRAILER_LEN {
        return Err("NTP v0.7 frame too short".to_string());
    }
    if frame[0..4] != NTP2_MAGIC {
        return Err("Invalid NTP magic bytes".to_string());
    }
    if frame[4] != NTP07_WIRE_VERSION {
        return Err(format!("Unsupported NTP v0.7 wire version 0x{:02x}", frame[4]));
    }
    if frame[5] != NTP07_FLAGS {
        return Err(format!(
            "NTP v0.7 flags mismatch: got 0x{:02x}, expected 0x{NTP07_FLAGS:02x}",
            frame[5]
        ));
    }
    if frame[5] & FLAG_RESERVED_MASK != 0 {
        return Err("NTP v0.7 reserved flag bits non-zero".to_string());
    }
    if frame[5] & FLAG_MERA_16X == 0 {
        return Err("NTP v0.7 missing required FLAG_MERA_16X".to_string());
    }
    let session_id = u16::from_le_bytes([frame[6], frame[7]]);
    if u16::from_le_bytes([frame[8], frame[9]]) != 64
        || u16::from_le_bytes([frame[10], frame[11]]) != 4
    {
        return Err("NTP v0.7 dimension mismatch".to_string());
    }
    let epoch_seq = u64::from_le_bytes([
        frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
    ]);
    let (epoch, seq) = unpack_epoch_seq(epoch_seq);
    if seq == 0 {
        return Err("NTP v0.7 seq=0 is invalid".to_string());
    }
    let basis_id = u64::from_le_bytes([
        frame[20], frame[21], frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    ]);
    let commitment = parse_commitment(&frame[28..60])?;
    let proof_len = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
    if proof_len == 0 || proof_len > MAX_NTP07_PROOF_BYTES {
        return Err(format!("NTP v0.7 proof length {proof_len} is invalid/bounded out"));
    }
    let expected_len = NTP07_FRAME_HEADER_LEN
        .checked_add(proof_len)
        .and_then(|v| v.checked_add(NTP07_TRAILER_LEN))
        .ok_or_else(|| "NTP v0.7 frame length overflow".to_string())?;
    if frame.len() != expected_len {
        return Err(format!(
            "NTP v0.7 frame length {} != {expected_len}",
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
        frame[NTP07_FRAME_HEADER_LEN..NTP07_FRAME_HEADER_LEN + proof_len].to_vec(),
    ))
}

impl Ntp04Session {
    /// Pack a raw 64-coordinate thought into a v0.7 frame. The tail is replaced by the fixed SSPJ
    /// mask (as in v0.6); the payload is the public linear projection of the sanitized vector.
    pub fn pack_v07(&mut self, raw_vector: &[f64; 64]) -> Result<Vec<u8>, String> {
        if self.send_seq >= SEQ48_MASK {
            return Err("NTP v0.7 send_seq exhausted for current epoch".to_string());
        }
        let vector = ntp06_sanitize_vector(raw_vector)?;
        let words = canonical_words(&vector)?;
        let (mask, _) = ntp06_sspj_mask();
        let payload = ntp07_payload_words(&words);
        let next_seq = self.send_seq + 1;
        let epoch_seq = pack_epoch_seq(self.epoch, next_seq)?;
        let context = Ntp05Context {
            session_id: self.session_id,
            basis_id: self.basis_id,
            epoch: self.epoch,
            seq: next_seq,
        };
        let (commitment, proof) =
            prove_opening_with_mask_and_linear(&vector, &context, mask, payload)?;
        let proof_bytes = proof.as_bytes();
        let mut pt = [0u8; 16];
        for (idx, word) in payload.iter().enumerate() {
            pt[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        let mut aad = Vec::with_capacity(NTP07_FRAME_HEADER_LEN + proof_bytes.len());
        aad.extend_from_slice(&NTP2_MAGIC);
        aad.push(NTP07_WIRE_VERSION);
        aad.push(NTP07_FLAGS);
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
        let mut frame = Vec::with_capacity(aad.len() + NTP07_TRAILER_LEN);
        frame.extend_from_slice(&aad);
        frame.extend_from_slice(&ct);
        frame.extend_from_slice(&tag);
        self.send_seq = next_seq;
        Ok(frame)
    }

    /// Verify a v0.7 frame: header/AEAD/payload canonicality, linear+SSPJ proof, then replay state.
    pub fn verify_v07(&mut self, frame: &[u8]) -> Result<Ntp07UnpackedFrame, String> {
        let (context, commitment, proof_bytes) = parse_header(frame)?;
        if context.session_id != self.session_id {
            return Err("NTP v0.7 session_id mismatch".to_string());
        }
        if context.epoch != self.epoch {
            return Err("NTP v0.7 epoch mismatch".to_string());
        }
        if context.basis_id != self.basis_id {
            return Err("NTP v0.7 basis_id mismatch".to_string());
        }
        let proof_len = proof_bytes.len();
        let aad_end = NTP07_FRAME_HEADER_LEN + proof_len;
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
            return Err("NTP v0.7 payload field word is not canonical BabyBear".to_string());
        }
        let (mask, _) = ntp06_sspj_mask();
        let proof = Ntp05Proof::from_bytes(proof_bytes)?;
        verify_opening_with_mask_and_linear(&commitment, &context, &proof, mask, payload)?;
        self.recv_window.check_fresh(context.seq)?;
        self.recv_window.accept(context.seq);
        Ok(Ntp07UnpackedFrame {
            version: NTP07_WIRE_VERSION,
            flags: NTP07_FLAGS,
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
        let psk = b"ntp07-unit-test-psk";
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
    fn v07_frame_roundtrip_binds_projection_and_rejects_wrong_payload_proof() {
        let (mut cli, mut srv) = pair();
        let vector = vector();
        let frame = cli.pack_v07(&vector).expect("pack v0.7");
        assert_eq!(frame[4], NTP07_WIRE_VERSION);
        assert_eq!(frame[5], NTP07_FLAGS);
        let unp = srv.verify_v07(&frame).expect("verify v0.7");
        let words = canonical_words(&vector).unwrap();
        assert_eq!(
            ntp07_payload_words(&words),
            [248348048, 375345159, 502342270, 629339381],
            "v0.7 payload vector must match Python conformance"
        );
        assert_eq!(unp.bulk_projection, ntp07_payload_words(&words));
        assert!(srv.verify_v07(&frame).is_err(), "replay must fail");

        let (mask, _) = ntp06_sspj_mask();
        let (commitment, proof) =
            prove_opening_with_mask_and_linear(&vector, &context(), mask, ntp07_payload_words(&words))
                .unwrap();
        verify_opening_with_mask_and_linear(
            &commitment,
            &context(),
            &proof,
            mask,
            ntp07_payload_words(&words),
        )
        .unwrap();
        let mut wrong = ntp07_payload_words(&words);
        wrong[0] ^= 1;
        assert!(
            verify_opening_with_mask_and_linear(&commitment, &context(), &proof, mask, wrong).is_err(),
            "wrong payload must fail"
        );
        // Tampered/truncated frames fail.
        let mut tampered = frame.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(srv.verify_v07(&tampered).is_err());
        assert!(srv.verify_v07(&frame[..frame.len() - 1]).is_err());
        // Non-canonical first coordinate is rejected by the sanitizer's canonical check.
        let mut bad = vector;
        bad[0] += 1e-9;
        assert!(cli.pack_v07(&bad).is_err());
    }
}
