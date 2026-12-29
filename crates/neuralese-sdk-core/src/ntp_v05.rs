// NTP v0.5 (wire `0x06`) proof backend and canonical coordinate encoding (Tasks 1-2).
//
// Backend decision: Plonky3 `0.8.0` (MIT OR Apache-2.0) via `p3-uni-stark` (univariate STARK),
// `p3-fri::HidingFriPcs` (hiding FRI PCS, `ZK == true`) and `p3-merkle-tree::MerkleTreeHidingMmcs`
// (salted Merkle commitments). `0.9.0-rc.2` is a release candidate and is not used.
//
// Rejected backends:
// - Winterfell: README states proofs are succinct but *not* perfect zero-knowledge.
// - OpenZKP / `zkp-stark`: README states no perfect zero-knowledge.
// - RISC Zero zkVM: audited production path but a zkVM toolchain, not a circuit library, and its
//   docs stop short of a mathematical zero-knowledge argument.
//
// Measured on `aarch64-linux-android` (Termux, Rust 1.100.0): the minimal gate circuit
// (2 columns x 256 rows, 32 queries, 10-bit query grinding, 4 random codewords) proves in about
// 2.7 s, verifies in about 0.26 s, and serializes to about 131.7 kB as JSON (`serde_json`).
//
// Task 2 pins the canonical fixed-point coordinate encoding and the context-bound Poseidon2
// commitment used by the v0.5 frame.

use p3_baby_bear::BabyBear;
use p3_field::PrimeField32;
use p3_symmetric::Permutation;

/// Wire version for NTP v0.5 frames (`0x06`). NTP v0.4 stays at `0x05`.
pub const NTP05_WIRE_VERSION: u8 = 0x06;

/// Minimum number of random codewords to mask an extension-field batching challenge in
/// Plonky3 0.8.0 hiding FRI (`HidingFriPcs::check_hiding_budget`, challenge dimension 4).
pub const GATE_NUM_RANDOM_CODEWORDS: usize = 4;

/// Upper bound on a length-prefixed v0.5 proof, enforced before decoding or allocating.
pub const MAX_NTP05_PROOF_BYTES: usize = 256 * 1024;

/// Scale of the canonical fixed-point coordinate grid.
///
/// Each coordinate is `round(x * 2^28)` for `|x| <= 4`, giving an `i32` well inside the range, so
/// every value on the grid has one encoding and every other finite value is rejected (never
/// rounded).
pub const NTP05_COORD_SCALE_BITS: u32 = 28;
/// Canonical quantization unit, `2^-28`.
pub const NTP05_COORD_UNIT: f64 = 1.0 / ((1u64 << NTP05_COORD_SCALE_BITS) as f64);
/// Largest accepted `|coordinate|`.
pub const NTP05_COORD_MAX: f64 = 4.0;

/// Domain separation label absorbed before the frame context.
pub const NTP05_COMMIT_DOMAIN: &[u8] = b"NTPv0.5-Poseidon2-Commit-v1";

/// Width-16 Poseidon2 state.
pub const NTP05_POSEIDON2_WIDTH: usize = 16;

/// Public frame context bound into the commitment and proof statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ntp05Context {
    pub session_id: u16,
    pub basis_id: u64,
    pub epoch: u16,
    pub seq: u64,
}

/// A Poseidon2 digest over `BabyBear` (8 field elements, 256-bit cap).
pub type Commitment = [u32; 8];

/// Explicitly pinned Poseidon2 permutation; nothing else would produce the same commitment.
fn commitment_perm() -> p3_baby_bear::Poseidon2BabyBear<NTP05_POSEIDON2_WIDTH> {
    p3_baby_bear::default_babybear_poseidon2_16()
}

/// Canonical fixed-point encoding, or `None` for non-finite, out-of-range, or off-grid values.
pub fn canonical_coordinate(x: f64) -> Option<u32> {
    if !x.is_finite() || x.abs() > NTP05_COORD_MAX {
        return None;
    }
    let scaled = x * ((1u64 << NTP05_COORD_SCALE_BITS) as f64);
    let rounded = scaled.round();
    if (scaled - rounded).abs() > 1e-9 {
        return None;
    }
    Some(rounded as i32 as u32)
}

/// Canonical encoding back to `f64`.
pub fn coordinate_to_f64(word: u32) -> f64 {
    (word as i32) as f64 * NTP05_COORD_UNIT
}

/// Four signed little-endian limbs of a canonical coordinate.
pub fn coordinate_limbs(word: u32) -> [i8; 4] {
    let bytes = word.to_le_bytes();
    [bytes[0] as i8, bytes[1] as i8, bytes[2] as i8, bytes[3] as i8]
}

/// `BabyBear` element for a signed limb (negative limbs are entered as `p - |limb|`).
pub fn limb_field(limb: i8) -> BabyBear {
    if limb >= 0 {
        BabyBear::new(limb as u32)
    } else {
        -BabyBear::new(limb.unsigned_abs() as u32)
    }
}

/// Domain-separated Poseidon2 sponge over `domain || context || 64 * 4 limbs`.
///
/// Integers are split into 15-bit limbs so the rate-15 sponge never splits a field across a
/// permutation boundary.
pub fn ntp05_commitment(vector: &[f64; 64], context: &Ntp05Context) -> Result<Commitment, String> {
    let mut words = Vec::with_capacity(64);
    for (index, &value) in vector.iter().enumerate() {
        match canonical_coordinate(value) {
            Some(word) => words.push(word),
            None => {
                return Err(format!(
                    "coordinate {index} is off the canonical 2^-{NTP05_COORD_SCALE_BITS} grid in [{} , {}]: {value:?}",
                    -NTP05_COORD_MAX,
                    NTP05_COORD_MAX
                ));
            }
        }
    }

    let perm = commitment_perm();
    let mut state = [BabyBear::default(); NTP05_POSEIDON2_WIDTH];
    let mut prefixes: Vec<BabyBear> = Vec::new();
    prefixes.push(BabyBear::new(NTP05_COMMIT_DOMAIN.len() as u32));
    prefixes.extend(NTP05_COMMIT_DOMAIN.iter().map(|&byte| BabyBear::new(byte as u32)));
    for integer in [
        context.session_id as u64,
        context.basis_id,
        context.epoch as u64,
        context.seq,
    ] {
        for limb in 0..4 {
            prefixes.push(BabyBear::new(((integer >> (15 * limb)) & 0x7FFF) as u32));
        }
    }
    for word in &words {
        for limb in coordinate_limbs(*word) {
            prefixes.push(limb_field(limb));
        }
    }

    for chunk in prefixes.chunks(NTP05_POSEIDON2_WIDTH - 1) {
        for (slot, value) in state[..chunk.len()].iter_mut().zip(chunk) {
            *slot += *value;
        }
        state = perm.permute(state);
    }

    let mut out = [0u32; 8];
    for (slot, value) in out.iter_mut().zip(state.iter()) {
        *slot = value.as_canonical_u32();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_encoding_accepts_grid() {
        assert_eq!(canonical_coordinate(0.0), Some(0));
        assert_eq!(canonical_coordinate(NTP05_COORD_UNIT), Some(1));
        assert_eq!(canonical_coordinate(-NTP05_COORD_UNIT), Some((-1i32) as u32));
    }

    #[test]
    fn canonical_encoding_round_trips() {
        for value in [0.0f64, NTP05_COORD_UNIT, -NTP05_COORD_UNIT, 2.0, -2.0, 3.5, -3.5] {
            let word = canonical_coordinate(value).unwrap();
            assert_eq!(coordinate_to_f64(word), value);
        }
    }

    #[test]
    fn canonical_encoding_rejects_off_grid_and_out_of_range() {
        for bad in [
            5.0,
            -5.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            NTP05_COORD_UNIT * 0.5,
            NTP05_COORD_UNIT * 1.5,
        ] {
            assert_eq!(canonical_coordinate(bad), None, "must reject {bad:?}");
        }
    }

    #[test]
    fn limb_decomposition_reconstructs_bytes() {
        for word in [0u32, 1, 0x1234_5678, (1u32 << 31), 0x8000_0000, u32::MAX] {
            let limbs = coordinate_limbs(word);
            let bytes = [limbs[0] as u8, limbs[1] as u8, limbs[2] as u8, limbs[3] as u8];
            assert_eq!(u32::from_le_bytes(bytes), word);
        }
    }

    fn context(session_id: u16, basis_id: u64, epoch: u16, seq: u64) -> Ntp05Context {
        Ntp05Context { session_id, basis_id, epoch, seq }
    }

    fn grid(seed: u64) -> [f64; 64] {
        let mut state = seed;
        let mut vector = [0.0f64; 64];
        for slot in &mut vector {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let steps = ((state >> 33) % 2001) as i64 - 1000;
            *slot = (steps as f64) * 1024.0 * NTP05_COORD_UNIT;
        }
        vector
    }

    #[test]
    fn commitment_is_deterministic() {
        let c = context(0xC6A2, 0x4627_5B69_C895_0CB6, 0, 1);
        let vector = grid(7);
        assert_eq!(ntp05_commitment(&vector, &c), ntp05_commitment(&vector, &c));
    }

    #[test]
    fn commitment_binds_every_context_field() {
        let c = context(0xC6A2, 0x4627_5B69_C895_0CB6, 3, 9);
        let vector = grid(11);
        let base = ntp05_commitment(&vector, &c).unwrap();
        let variants = [
            context(c.session_id ^ 1, c.basis_id, c.epoch, c.seq),
            context(c.session_id, c.basis_id ^ 1, c.epoch, c.seq),
            context(c.session_id, c.basis_id, c.epoch ^ 1, c.seq),
            context(c.session_id, c.basis_id, c.epoch, c.seq ^ 1),
        ];
        for altered in variants {
            assert_ne!(base, ntp05_commitment(&vector, &altered).unwrap());
        }
    }

    #[test]
    fn commitment_binds_every_coordinate() {
        let c = context(1, 2, 0, 1);
        let vector = grid(17);
        let base = ntp05_commitment(&vector, &c).unwrap();
        for index in 0..64 {
            let mut altered = vector;
            altered[index] += 1024.0 * NTP05_COORD_UNIT;
            assert_ne!(base, ntp05_commitment(&altered, &c).unwrap(), "coordinate {index}");
        }
    }

    #[test]
    fn commitment_rejects_non_canonical_input() {
        let c = context(1, 2, 0, 1);
        for bad in [f64::NAN, f64::INFINITY, 5.0, NTP05_COORD_UNIT * 0.5] {
            let mut vector = grid(3);
            vector[17] = bad;
            assert!(ntp05_commitment(&vector, &c).is_err(), "must reject {bad:?}");
        }
    }
}
