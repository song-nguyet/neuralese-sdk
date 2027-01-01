//! NTP Frame v0.6 (`wire version = 0x07`) — **opt-in** SSPJ-canonical opening proof.
//!
//! v0.6 keeps the v0.5 frame geometry byte-for-byte (`96 + proof_len`, `NTP05_FLAGS`) and adds a
//! *stronger statement*: the hidden canonical 64-coordinate vector must additionally satisfy the
//! deterministic SSPJ contract, i.e.
//!
//! * coordinates `0..32` are unconstrained (the sanitizer copies them unchanged);
//! * coordinates `32..63` must equal the public constant seed-derived vector
//!   `sspj_sanitize_vector(zero64, r_cut = 32, sigma_perp = 0.02, seed = 20261216)[32..64]`.
//!
//! The mask is a **protocol constant**, not sender-chosen, so a v0.6 proof proves that the committed
//! vector is canonical with respect to the fixed NTP SSPJ sanitizer default. It still does **not**
//! prove that a particular raw 64-D input was sanitized: any vector whose tail already equals the
//! mask satisfies it. It does not tie the encrypted MERA payload to the hidden coordinates either.
//!
//! Frame AEAD, replay-window handling, bounded proof decoding, and the Poseidon2 commitment are
//! shared with v0.5; only the AIR gains 32 fixed-limb constraints and the wire version differs.
//! v0.4 (`0x05`) and v0.5 (`0x06`) bytes and behaviour are unchanged.

use crate::ntp_v05::{
    coordinate_to_f64, parse_commitment, prove_opening_with_sspj_mask,
    verify_opening_with_sspj_mask, Commitment, Ntp05Context, Ntp05Proof, Ntp05UnpackedFrame,
    MAX_NTP05_PROOF_BYTES, NTP05_FRAME_HEADER_LEN, NTP05_TRAILER_LEN,
};
use crate::ntp_v04::{make_nonce, pack_epoch_seq, unpack_epoch_seq, Ntp04Session, SEQ48_MASK};
use crate::ntp_v03::{chacha20_poly1305_open, chacha20_poly1305_seal};
use crate::ntp2_protocol::{
    FLAG_LINDBLAD, FLAG_MERA_16X, FLAG_RESERVED_MASK, FLAG_SPLIT_PRIVACY, FLAG_SSPJ,
    FLAG_TOPOS_SHEAF, NTP2_MAGIC,
};
use crate::decalogy_ext::mera_isometric_compress_16x;

/// v0.6 wire version.
pub const NTP06_WIRE_VERSION: u8 = 0x07;

/// v0.6 flags: v0.5's flags plus `FLAG_SSPJ`, indicating that the fixed SSPJ-mask constraint is
/// part of the proven statement. Exact equality is required on decode.
pub const NTP06_FLAGS: u8 =
    FLAG_SSPJ | FLAG_LINDBLAD | FLAG_MERA_16X | FLAG_TOPOS_SHEAF | FLAG_SPLIT_PRIVACY;

/// v0.6 frame geometry is identical to v0.5.
pub const NTP06_FRAME_HEADER_LEN: usize = NTP05_FRAME_HEADER_LEN;
pub const NTP06_TRAILER_LEN: usize = NTP05_TRAILER_LEN;
pub const NTP06_COORDS: usize = 64;
pub const MAX_NTP06_PROOF_BYTES: usize = MAX_NTP05_PROOF_BYTES;

/// SSPJ parameters bound by the v0.6 statement.
pub const NTP06_SSPJ_R_CUT: usize = 32;
pub const NTP06_SSPJ_SIGMA_PERP: f64 = 0.02;
pub const NTP06_SSPJ_SEED: u64 = 20261216;

/// Pinned public tail of `sspj_sanitize_vector(zero64, 32, 0.02, 20261216)` quantized to
/// canonical 2^-28-grid words for coordinates `32..63`. These literals are the protocol
/// constants used by the AIR (never recomputed from floating point during proving/verifying);
/// the unit test checks their derivation against the sanitizer implementation.
pub const NTP06_SSPJ_MASK_WORDS: [u32; 32] = [
    6852173, 9498775, 4289239067, 4291065249, 4291241876, 4292206420, 1897271, 4292921137,
    4294199835, 4290372545, 4286418728, 4282936929, 4292369287, 4293330404, 4293196708, 6615797,
    5329845, 4290874999, 4291139851, 4290346444, 4293670984, 7978511, 4290825543, 6196154,
    4290783889, 4291853065, 1459753, 4293502254, 1824528, 4294329955, 4940969, 2463218,
];

/// The fixed public tail words plus their exact `f64` 2^-28-grid values.
pub fn ntp06_sspj_mask() -> ([u32; 32], [f64; 32]) {
    let words = NTP06_SSPJ_MASK_WORDS;
    let values = core::array::from_fn(|k| coordinate_to_f64(words[k]));
    (words, values)
}

#[cfg(test)]
mod mask_derivation {
    use super::*;

    pub(super) fn canonical_mask_word(x: f64) -> Option<u32> {

    let scaled = x * ((1u64 << 28) as f64);
    let rounded = if scaled >= 0.0 {
        (scaled + 0.5).floor()
    } else {
        (scaled - 0.5).ceil()
    };
    if rounded < -((1u64 << 30) as f64) || rounded > ((1u64 << 30) as f64) {
        return None;
    }
    Some((rounded as i64) as i32 as u32)
    }
}

/// A concrete 64-coordinate vector that satisfies the v0.6 SSPJ contract: zeros on `0..32` and the
/// fixed mask on `32..63`. This is also exactly `sspj_sanitize_vector(zero64, ...)`.
pub fn ntp06_canonical_sspj_vector() -> [f64; 64] {
    let (_, values) = ntp06_sspj_mask();
    let mut vector = [0.0f64; 64];
    vector[NTP06_SSPJ_R_CUT..].copy_from_slice(&values);
    vector
}

fn check_sspj_contract(vector: &[f64; 64]) -> Result<(), String> {
    let (_, values) = ntp06_sspj_mask();
    for k in 0..32usize {
        if vector[NTP06_SSPJ_R_CUT + k] != values[k] {
            return Err(format!(
                "NTP v0.6 coordinate {} does not equal the fixed SSPJ mask value",
                NTP06_SSPJ_R_CUT + k
            ));
        }
    }
    Ok(())
}

/// Apply the v0.6 fixed SSPJ tail mask: validate that all 64 inputs are finite, require the
/// retained first 32 coordinates to be canonical 2^-28-grid values (|x| <= 4), and replace
/// coordinates 32..63 with the fixed public quantized SSPJ noise mask.
pub fn ntp06_sanitize_vector(raw: &[f64; 64]) -> Result<[f64; 64], String> {
    for (idx, value) in raw.iter().enumerate() {
        if !value.is_finite() {
            return Err(format!("NTP v0.6 non-finite input value at index {idx}"));
        }
    }
    let (_, values) = ntp06_sspj_mask();
    let mut vector = *raw;
    vector[NTP06_SSPJ_R_CUT..].copy_from_slice(&values);
    // canonical_words validates finite/on-grid/range for the committed vector (first 32 raw + mask).
    crate::ntp_v05::canonical_words(&vector)?;
    Ok(vector)
}

fn parse_public_header(frame: &[u8]) -> Result<(Ntp05Context, Commitment, Vec<u8>), String> {
    if frame.len() < NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN {
        return Err("NTP v0.6 frame too short".to_string());
    }
    if frame[0..4] != NTP2_MAGIC {
        return Err("Invalid NTP magic bytes".to_string());
    }
    if frame[4] != NTP06_WIRE_VERSION {
        return Err(format!("Unsupported NTP v0.6 wire version 0x{:02x}", frame[4]));
    }
    let flags = frame[5];
    if (flags & FLAG_RESERVED_MASK) != 0 {
        return Err(format!("NTP v0.6 reserved flag bits non-zero: 0x{flags:02x}"));
    }
    if (flags & FLAG_MERA_16X) == 0 {
        return Err("NTP v0.6 missing required FLAG_MERA_16X (0x04)".to_string());
    }
    if flags != NTP06_FLAGS {
        return Err(format!(
            "NTP v0.6 flags mismatch: got 0x{flags:02x}, expected 0x{NTP06_FLAGS:02x}"
        ));
    }
    let session_id = u16::from_le_bytes([frame[6], frame[7]]);
    let boundary_dim = u16::from_le_bytes([frame[8], frame[9]]);
    let bulk_ir_dim = u16::from_le_bytes([frame[10], frame[11]]);
    if (boundary_dim, bulk_ir_dim) != (64, 4) {
        return Err(format!(
            "NTP v0.6 dimension mismatch ({boundary_dim}, {bulk_ir_dim})"
        ));
    }
    let epoch_seq = u64::from_le_bytes([
        frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18], frame[19],
    ]);
    let (epoch, seq) = unpack_epoch_seq(epoch_seq);
    if seq == 0 {
        return Err("NTP v0.6 seq=0 is invalid".to_string());
    }
    let basis_id = u64::from_le_bytes([
        frame[20], frame[21], frame[22], frame[23], frame[24], frame[25], frame[26], frame[27],
    ]);
    let commitment = parse_commitment(&frame[28..60])?;
    let proof_len = u32::from_le_bytes([frame[60], frame[61], frame[62], frame[63]]) as usize;
    if proof_len == 0 {
        return Err("NTP v0.6 proof is empty".to_string());
    }
    if proof_len > MAX_NTP05_PROOF_BYTES {
        return Err(format!(
            "NTP v0.6 proof length {proof_len} exceeds the {MAX_NTP05_PROOF_BYTES}-byte cap"
        ));
    }
    let expected_len = NTP05_FRAME_HEADER_LEN
        .checked_add(proof_len)
        .and_then(|v| v.checked_add(NTP05_TRAILER_LEN))
        .ok_or_else(|| "NTP v0.6 frame length overflow".to_string())?;
    if frame.len() != expected_len {
        return Err(format!(
            "NTP v0.6 frame length {} != {expected_len} for proof_len {proof_len}",
            frame.len()
        ));
    }
    let context = Ntp05Context {
        session_id,
        basis_id,
        epoch,
        seq,
    };
    let proof = frame[NTP05_FRAME_HEADER_LEN..NTP05_FRAME_HEADER_LEN + proof_len].to_vec();
    Ok((context, commitment, proof))
}

/// Prove knowledge of a canonical opening whose coordinates `32..63` equal the fixed SSPJ mask.
pub fn ntp06_prove_opening(
    vector: &[f64; 64],
    context: &Ntp05Context,
) -> Result<(Commitment, Ntp05Proof), String> {
    let (mask, _) = ntp06_sspj_mask();
    prove_opening_with_sspj_mask(vector, context, mask)
}

/// Verify a v0.6 opening proof against the public commitment and fixed SSPJ mask.
pub fn ntp06_verify_opening(
    commitment: &Commitment,
    context: &Ntp05Context,
    proof: &Ntp05Proof,
) -> Result<(), String> {
    let (mask, _) = ntp06_sspj_mask();
    verify_opening_with_sspj_mask(commitment, context, proof, mask)
}

/// Verified public fields of a v0.6 frame (no witness or payload bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ntp06PublicFrame {
    pub version: u8,
    pub flags: u8,
    pub context: Ntp05Context,
    pub commitment: Commitment,
    pub proof_len: usize,
}

/// Parses a v0.6 frame header and verifies its SSPJ-constrained proof without AEAD/replay state.
pub fn verify_v06_frame_public(frame: &[u8]) -> Result<Ntp06PublicFrame, String> {
    let (context, commitment, proof_bytes) = parse_public_header(frame)?;
    let proof_len = proof_bytes.len();
    let proof = Ntp05Proof::from_bytes(proof_bytes)?;
    ntp06_verify_opening(&commitment, &context, &proof)?;
    Ok(Ntp06PublicFrame {
        version: NTP06_WIRE_VERSION,
        flags: NTP06_FLAGS,
        context,
        commitment,
        proof_len,
    })
}

/// Verify only the public SSPJ-constrained proof and framing of a v0.6 frame.
pub fn verify_v06_frame_proof(frame: &[u8]) -> Result<(), String> {
    verify_v06_frame_public(frame).map(|_| ())
}

impl Ntp04Session {
    /// Packs a 64-coordinate raw thought into a v0.6 (`0x07`) SSPJ-mask frame.
    ///
    /// The retained first 32 coordinates must be canonical; coordinates 32..63 of the input are
    /// finite-checked and then replaced by the fixed quantized SSPJ mask before committing/proving.
    pub fn pack_v06(&mut self, raw_vector: &[f64; 64]) -> Result<Vec<u8>, String> {
        if self.send_seq >= SEQ48_MASK {
            return Err("NTP v0.6 send_seq exhausted for current epoch; call rotate()".to_string());
        }
        let vector = ntp06_sanitize_vector(raw_vector)?;
        check_sspj_contract(&vector)?;
        let next_seq = self.send_seq + 1;
        let epoch_seq = pack_epoch_seq(self.epoch, next_seq)?;
        let context = Ntp05Context {
            session_id: self.session_id,
            basis_id: self.basis_id,
            epoch: self.epoch,
            seq: next_seq,
        };
        let (commitment, proof) = ntp06_prove_opening(&vector, &context)?;
        let proof_bytes = proof.as_bytes();
        let (bulk_ir, _) = mera_isometric_compress_16x(&vector);
        let mut pt = [0u8; 16];
        for idx in 0..4 {
            let value = bulk_ir.get(idx).copied().unwrap_or(0.0) as f32;
            if !value.is_finite() {
                return Err(format!(
                    "v0.6 MERA compression produced non-finite value at {idx}"
                ));
            }
            pt[idx * 4..(idx + 1) * 4].copy_from_slice(&value.to_le_bytes());
        }
        let mut aad = Vec::with_capacity(NTP05_FRAME_HEADER_LEN + proof_bytes.len());
        aad.extend_from_slice(&NTP2_MAGIC);
        aad.push(NTP06_WIRE_VERSION);
        aad.push(NTP06_FLAGS);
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
        let mut frame = Vec::with_capacity(aad.len() + NTP05_TRAILER_LEN);
        frame.extend_from_slice(&aad);
        frame.extend_from_slice(&ct);
        frame.extend_from_slice(&tag);
        self.send_seq = next_seq;
        Ok(frame)
    }

    /// Verifies a v0.6 (`0x07`) frame: header, AEAD, SSPJ-constrained proof, then replay freshness.
    pub fn verify_v06(&mut self, frame: &[u8]) -> Result<Ntp05UnpackedFrame, String> {
        let (context, commitment, proof_bytes) = parse_public_header(frame)?;
        if context.session_id != self.session_id {
            return Err(format!(
                "NTP v0.6 session_id mismatch: got {}, expected {}",
                context.session_id, self.session_id
            ));
        }
        if context.epoch != self.epoch {
            return Err(format!(
                "NTP v0.6 epoch mismatch: got {}, active {}",
                context.epoch, self.epoch
            ));
        }
        if context.basis_id != self.basis_id {
            return Err("NTP v0.6 basis_id mismatch".to_string());
        }
        let proof_len = proof_bytes.len();
        let aad_end = NTP05_FRAME_HEADER_LEN + proof_len;
        let aad = &frame[..aad_end];
        let ct = &frame[aad_end..aad_end + 16];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&frame[aad_end + 16..aad_end + 32]);
        let epoch_seq = ((context.epoch as u64) << 48) | context.seq;
        let nonce = make_nonce(&self.recv_keys.nonce_iv, epoch_seq);
        let pt = chacha20_poly1305_open(&self.recv_keys.aead_key, &nonce, aad, ct, &tag)?;
        let mut bulk_ir_state = [0.0f32; 4];
        for idx in 0..4 {
            let off = idx * 4;
            let value = f32::from_le_bytes([pt[off], pt[off + 1], pt[off + 2], pt[off + 3]]);
            if !value.is_finite() {
                return Err(format!(
                    "NTP v0.6 decrypted non-finite payload float at index {idx}"
                ));
            }
            bulk_ir_state[idx] = value;
        }
        let proof = Ntp05Proof::from_bytes(proof_bytes)?;
        ntp06_verify_opening(&commitment, &context, &proof)?;
        self.recv_window.check_fresh(context.seq)?;
        self.recv_window.accept(context.seq);
        Ok(Ntp05UnpackedFrame {
            version: NTP06_WIRE_VERSION,
            flags: NTP06_FLAGS,
            context,
            commitment,
            bulk_ir_state,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntp_v02::DEFAULT_BASIS_DESCRIPTOR;
    use crate::ntp_v04::Role;
    use crate::heptalogy_pipeline::sspj_sanitize_vector;
    use crate::x25519::x25519_public_key;
    use super::mask_derivation::canonical_mask_word;

    fn context() -> Ntp05Context {
        Ntp05Context {
            session_id: 0xC6A2,
            basis_id: 0x4627_5B69_C895_0CB6,
            epoch: 3,
            seq: 9,
        }
    }

    fn session_pair() -> (Ntp04Session, Ntp04Session) {
        let c_priv = [0x31u8; 32];
        let s_priv = [0x32u8; 32];
        let c_nonce = [0x33u8; 32];
        let s_nonce = [0x34u8; 32];
        let psk = b"ntp06-unit-test-psk";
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

    #[test]
    fn sspj_mask_is_fixed_and_canonical() {
        let (words, values) = ntp06_sspj_mask();
        let (words2, values2) = ntp06_sspj_mask();
        assert_eq!(words, words2);
        assert_eq!(values, values2);
        // Known leading mask values from the deterministic SSPJ seed (2^-28 grid).
        assert_eq!(words[0], 6_852_173);
        assert_eq!(words[1], 9_498_775);
        assert_eq!(words[2] as i32, -5_728_229);
        let vector = ntp06_canonical_sspj_vector();
        assert!(vector[..32].iter().all(|v| *v == 0.0));
        assert_eq!(vector[32], values[0]);
        let sanitized = sspj_sanitize_vector(
            &[0.0; 64],
            NTP06_SSPJ_R_CUT,
            NTP06_SSPJ_SIGMA_PERP,
            NTP06_SSPJ_SEED,
        )
        .0;
        for k in 0..32usize {
            assert_eq!(canonical_mask_word(sanitized[32 + k]), Some(words[k]));
            assert_eq!(vector[32 + k], coordinate_to_f64(words[k]));
        }
    }

    #[test]
    fn v06_commitment_matches_python_conformance_vector() {
        let mut vector = ntp06_canonical_sspj_vector();
        for i in 0..32 {
            vector[i] = (i as f64 - 16.0) * 0.03125;
        }
        let words = crate::ntp_v05::ntp05_commitment(&vector, &context()).unwrap();
        assert_eq!(
            words,
            [
                1313528107, 216133193, 769623564, 869039398, 1865226793, 684030931, 1101937594,
                1670391600
            ]
        );
    }

    #[test]
    fn v06_frame_roundtrip_and_rejections() {
        let (mut cli, mut srv) = session_pair();
        let mut vector = ntp06_canonical_sspj_vector();
        for i in 0..32 {
            vector[i] = (i as f64 - 16.0) * 0.03125;
        }
        let frame = cli.pack_v06(&vector).expect("pack v0.6");
        assert_eq!(frame[4], NTP06_WIRE_VERSION);
        assert_eq!(frame[5], NTP06_FLAGS);
        assert!(frame.len() > NTP05_FRAME_HEADER_LEN + NTP05_TRAILER_LEN);
        let unp = srv.verify_v06(&frame).expect("verify v0.6");
        assert_eq!(unp.version, NTP06_WIRE_VERSION);
        assert_eq!(unp.context.seq, 1);
        // Replay is rejected.
        assert!(srv.verify_v06(&frame).is_err());

        // v0.5 rejects a v0.6 frame (version) and v0.6 rejects a v0.5 frame.
        let v05 = cli.pack_v05(&vector).expect("pack v0.5");
        assert!(srv.verify_v06(&v05).is_err());
        let _ = srv.verify_v05(&v05).expect("v0.5 still valid on the same session");

        // Strict proof API rejects coordinates 32..63 that differ from the mask; pack_v06
        // sanitizes/replaces the tail first (like v0.4 SSPJ sanitization).
        let mut bad = vector;
        bad[40] += 1.0 / ((1u64 << 28) as f64);
        assert!(ntp06_prove_opening(&bad, &context()).is_err());
        assert!(ntp06_sanitize_vector(&bad).is_ok());

        // Tampered frame bytes fail AEAD.
        let mut tampered = frame.clone();
        let idx = 30;
        tampered[idx] ^= 1;
        assert!(srv.verify_v06(&tampered).is_err());
        // Truncated frame is rejected.
        assert!(srv.verify_v06(&frame[..frame.len() - 1]).is_err());
    }

    #[test]
    fn v06_proof_binds_sspj_mask_and_rejects_plain_v05_proof() {
        let vector = ntp06_canonical_sspj_vector();
        let (commitment, proof) = ntp06_prove_opening(&vector, &context()).unwrap();
        ntp06_verify_opening(&commitment, &context(), &proof).unwrap();
        // A v0.5 proof for a vector whose tail is an arbitrary (canonical) value verifies under
        // v0.5 but must be rejected by the v0.6 mask constraints.
        let mut arbitrary = vector;
        arbitrary[63] = 0.25;
        let (commitment_a, proof_a) =
            crate::ntp_v05::prove_opening(&arbitrary, &context()).unwrap();
        crate::ntp_v05::verify_opening(&commitment_a, &context(), &proof_a).unwrap();
        assert!(ntp06_verify_opening(&commitment_a, &context(), &proof_a).is_err());
        // Context binding still holds.
        let mut other = context();
        other.seq += 1;
        assert!(ntp06_verify_opening(&commitment, &other, &proof).is_err());
    }
}
